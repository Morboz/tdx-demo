from __future__ import annotations

import base64
import json
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from client_sdk.secure_enclave import PhoneSecureEnclaveSim
from crypto_core.hpke import decrypt_response, hpke_seal, zeroize
from crypto_core.quote import (
    compute_report_data_kbs_cluster,
    compute_report_data_single_node,
    verify_hardware_quote,
)
from crypto_core.sigstore import verify_transparency_proof
from crypto_core.tuf import TufClientVerifier, TufRepository
from proto.schemas import AttestationBundle, EncryptedVoiceEnvelope, HpkePlaintextPayload, TrustedRoot
from services.ingress_lb.service import IngressError
from services.relay_ohttp.service import OhttpRelayService


class FailClosedSecurityError(Exception):
    """Raised immediately whenever any of the 4 Fail-Closed attestation layers fails."""


@dataclass
class VerifiedTeeKey:
    key_id: str
    pk_tee_raw: bytes
    issued_at: int
    expires_at: int
    mode: Literal["single_node", "kbs_cluster"]
    node_id: Optional[str] = None


class PhonePrivacySDK:
    """
    Phone App Privacy SDK implementing the strict 4-Layer Fail-Closed Verification Chain:
      Layer 1: TUF freshness (timestamp -> snapshot -> targets -> trusted_root.json)
      Layer 2: Hardware authenticity (Chip Root CA -> PCK -> CRL -> TCB Info -> Quote ECDSA -> debug_flag=False)
      Layer 3: Strong key binding (issued_at <= now <= expires_at, exact 64B report_data match)
      Layer 4: Sigstore transparency log (Fulcio cert + OIDC SAN/Issuer + DSSE + RFC 6962 Merkle + Rekor checkpoint + MRTD/RTMR3 + worker_policy_hash)
    """

    def __init__(
        self,
        arch_mode: Literal["single_node", "kbs_cluster"],
        account_token: str,
        ble_session_key: bytes,
        tuf_repo: TufRepository,
        ohttp_relay: OhttpRelayService,
        client_ip: str = "203.0.113.42",
    ) -> None:
        self.arch_mode = arch_mode
        self.account_token = account_token
        self._ble_key = ble_session_key
        self._tuf_repo = tuf_repo
        self._relay = ohttp_relay
        self._client_ip = client_ip

        self.secure_enclave = PhoneSecureEnclaveSim()
        self.tuf_verifier = TufClientVerifier(
            public_keys_pem=tuf_repo.public_keys_pem,
            threshold=tuf_repo.threshold,
        )

        # Verified keys cached in Phone RAM:
        # Mode B: single active cluster key
        self._verified_cluster_key: Optional[VerifiedTeeKey] = None
        # Mode A: node_id -> VerifiedTeeKey (allows instant failover without unverified fallback)
        self._verified_node_keys: Dict[str, VerifiedTeeKey] = {}

    def sync_tuf_root(self, tuf_bundle_override: Optional[Dict[str, dict]] = None, now: Optional[int] = None) -> TrustedRoot:
        """Layer 1: Fetch and verify TUF metadata chain (timestamp -> snapshot -> targets -> trusted_root)."""
        bundle = tuf_bundle_override if tuf_bundle_override is not None else self._tuf_repo.export_bundle()
        try:
            return self.tuf_verifier.update_and_verify(bundle, now=now)
        except Exception as exc:
            raise FailClosedSecurityError(f"[Fail-Closed] {exc}") from exc

    def verify_attestation_bundle(
        self,
        bundle: AttestationBundle,
        expected_nonce_b64: Optional[str] = None,
        node_id: Optional[str] = None,
        now: Optional[int] = None,
    ) -> VerifiedTeeKey:
        """
        Execute all 4 Fail-Closed verification layers in strict order.
        Any failure immediately raises FailClosedSecurityError (never degrades to plaintext).
        """
        ts_now = now if now is not None else int(time.time())

        # === Layer 1: TUF Root Freshness ===
        trusted_root = self.sync_tuf_root(now=ts_now)

        if bundle.mode != self.arch_mode:
            raise FailClosedSecurityError(
                f"[Fail-Closed] Bundle mode mismatch ({bundle.mode} != {self.arch_mode})"
            )

        # === Layer 2: Hardware Authenticity ===
        try:
            quote_body = verify_hardware_quote(
                cpu_quote_b64=bundle.evidence.cpu_quote,
                collateral=bundle.collateral,
                chip_root_ca_pem=trusted_root.certificate_authorities.chip_root_ca_pem,
            )
        except Exception as exc:
            raise FailClosedSecurityError(f"[Fail-Closed] {exc}") from exc

        # === Layer 3: Public Key Strong Binding ===
        tk = bundle.tee_key
        if not (tk.issued_at <= ts_now <= tk.expires_at):
            raise FailClosedSecurityError(
                f"[Fail-Closed] Layer 3 FAIL: tee_key validity [{tk.issued_at}, {tk.expires_at}] does not cover now={ts_now}"
            )
        pk_raw = base64.b64decode(tk.pk_tee)
        if len(pk_raw) != 32:
            raise FailClosedSecurityError(f"[Fail-Closed] Layer 3 FAIL: pk_tee must be 32 bytes, got {len(pk_raw)}")

        if bundle.mode == "single_node":
            if not expected_nonce_b64 or bundle.nonce != expected_nonce_b64:
                raise FailClosedSecurityError("[Fail-Closed] Layer 3 FAIL: single_node nonce missing or mismatched")
            expected_rd = compute_report_data_single_node(pk_raw, base64.b64decode(expected_nonce_b64))
        else:
            if not bundle.worker_policy_hash:
                raise FailClosedSecurityError("[Fail-Closed] Layer 3 FAIL: kbs_cluster missing worker_policy_hash")
            expected_rd = compute_report_data_kbs_cluster(pk_raw, bundle.worker_policy_hash, tk.expires_at)

        actual_rd = base64.b64decode(quote_body["report_data"])
        if actual_rd != expected_rd:
            raise FailClosedSecurityError(
                "[Fail-Closed] Layer 3 FAIL: cpu_quote.report_data mismatch (possible pk_tee tampering!)"
            )

        # === Layer 4: Sigstore Transparency Log ===
        try:
            verify_transparency_proof(
                proof=bundle.transparency_proof,
                fulcio_root_ca_pem=trusted_root.certificate_authorities.fulcio_root_ca_pem,
                tlogs=trusted_root.tlogs,
                oidc_policy=trusted_root.oidc_policy,
                quote_mrtd=quote_body["mrtd"],
                quote_rtmr3=quote_body["rtmr3"],
                mode=bundle.mode,
                worker_policy_hash=bundle.worker_policy_hash,
            )
        except Exception as exc:
            raise FailClosedSecurityError(f"[Fail-Closed] {exc}") from exc

        return VerifiedTeeKey(
            key_id=tk.key_id,
            pk_tee_raw=pk_raw,
            issued_at=tk.issued_at,
            expires_at=tk.expires_at,
            mode=bundle.mode,
            node_id=node_id,
        )

    def attest_cluster(self, now: Optional[int] = None) -> VerifiedTeeKey:
        """Mode B: Fetch CDN-cached AttestationBundle (no nonce) and run 4-layer verification."""
        bundle = self._relay.relay_attestation(nonce_b64=None, node_id=None)
        vk = self.verify_attestation_bundle(bundle, expected_nonce_b64=None, node_id=None, now=now)
        self._verified_cluster_key = vk
        return vk

    def attest_node(self, node_id: str, now: Optional[int] = None) -> VerifiedTeeKey:
        """Mode A: Generate 32B dynamic nonce, fetch node's AttestationBundle, and run 4-layer verification."""
        nonce_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
        bundle = self._relay.relay_attestation(nonce_b64=nonce_b64, node_id=node_id)
        vk = self.verify_attestation_bundle(bundle, expected_nonce_b64=nonce_b64, node_id=node_id, now=now)
        self._verified_node_keys[node_id] = vk
        return vk

    def _decrypt_ble_frame(self, ble_frame: Dict[str, bytes]) -> str:
        plain = AESGCM(self._ble_key).decrypt(
            ble_frame["ble_nonce"], ble_frame["ble_ciphertext"], b"even-g2-ble-5.4"
        )
        return plain.decode("utf-8")

    def _send_encrypted_with_key(
        self,
        vk: VerifiedTeeKey,
        audio_text: str,
        session_id: str,
    ) -> Dict[str, Any]:
        mk_user_buf = self.secure_enclave.unwrap_mk_user()
        try:
            payload = HpkePlaintextPayload(
                account_token=self.account_token,
                mk_user=base64.b64encode(bytes(mk_user_buf)).decode("ascii"),
                audio_text=audio_text,
                session_id=session_id,
            )
            aad_str = f"key_id={vk.key_id};mode={vk.mode}"
            enc, ct, resp_key = hpke_seal(
                vk.pk_tee_raw,
                payload.model_dump_json().encode("utf-8"),
                aad=aad_str.encode("utf-8"),
            )
            envelope = EncryptedVoiceEnvelope(
                enc=base64.b64encode(enc).decode("ascii"),
                ciphertext=base64.b64encode(ct).decode("ascii"),
                aad=aad_str,
            )
            headers: Dict[str, str] = {
                "X-Key-ID": vk.key_id,
                "X-Privacy-Pass-Token": f"anon-pass-{uuid.uuid4().hex[:12]}",
                # Simulated client IP header attached before OHTTP Relay strips it
                "X-Forwarded-For": self._client_ip,
            }
            if vk.mode == "single_node" and vk.node_id:
                headers["X-Target-Node-ID"] = vk.node_id

            enc_resp = self._relay.relay_voice(
                incoming_headers=headers,
                envelope=envelope,
                client_ip=self._client_ip,
            )
            resp_bytes = decrypt_response(
                resp_key, enc_resp.nonce, enc_resp.ciphertext, aad=b"even-voice-response"
            )
            result = json.loads(resp_bytes.decode("utf-8"))
            result["handled_by_node"] = enc_resp.handled_by_node
            result["used_key_id"] = enc_resp.used_key_id
            return result
        finally:
            zeroize(mk_user_buf)

    def send_voice_from_glasses(
        self,
        ble_frame: Dict[str, bytes],
        session_id: str = "sess_001",
        preferred_node_id: Optional[str] = None,
        refresh_key_if_expired: bool = True,
    ) -> Dict[str, Any]:
        """
        End-to-end encrypted voice pipeline from Even G2 Glasses BLE frame -> Phone RAM ->
        HPKE -> OHTTP Relay -> Ingress LB -> Tier 1 TEE -> Tier 2 GPU TEE -> Encrypted DB -> Response.
        In Mode A (single_node), automatically fails over and re-encrypts to another verified node
        if the target node returns TARGET_NODE_UNAVAILABLE (503).
        """
        audio_text = self._decrypt_ble_frame(ble_frame)

        if self.arch_mode == "kbs_cluster":
            now = int(time.time())
            if self._verified_cluster_key is None or (
                refresh_key_if_expired and now >= self._verified_cluster_key.expires_at
            ):
                self.attest_cluster(now=now)
            assert self._verified_cluster_key is not None
            return self._send_encrypted_with_key(self._verified_cluster_key, audio_text, session_id)

        # Mode A (single_node): try preferred node first, then failover across other verified nodes
        if not self._verified_node_keys:
            raise FailClosedSecurityError("[Fail-Closed] No attested nodes available in single_node mode")

        candidate_ids: List[str] = []
        if preferred_node_id and preferred_node_id in self._verified_node_keys:
            candidate_ids.append(preferred_node_id)
        for nid in self._verified_node_keys:
            if nid not in candidate_ids:
                candidate_ids.append(nid)

        last_err: Optional[Exception] = None
        for idx, nid in enumerate(candidate_ids):
            vk = self._verified_node_keys[nid]
            try:
                res = self._send_encrypted_with_key(vk, audio_text, session_id)
                res["failover_attempts"] = idx
                return res
            except IngressError as exc:
                if exc.error_code == "TARGET_NODE_UNAVAILABLE":
                    last_err = exc
                    continue
                raise

        raise FailClosedSecurityError(f"[Fail-Closed] All attested nodes unavailable: {last_err}")
