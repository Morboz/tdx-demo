from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from crypto_core.envelope import derive_opaque_user_id, envelope_decrypt_memory, envelope_encrypt_memory
from crypto_core.hpke import (
    decrypt_response,
    encrypt_response,
    generate_x25519_keypair,
    hpke_open,
    hpke_seal,
    zeroize,
)
from crypto_core.quote import (
    ChipAuthority,
    compute_report_data_single_node,
    verify_hardware_quote,
)
from proto.schemas import (
    AttestationBundle,
    EncryptedVoiceEnvelope,
    EncryptedVoiceResponse,
    Evidence,
    HpkePlaintextPayload,
    TeeKey,
    TransparencyProof,
)
from services.pccs.service import PccsService
from services.tier2_gpu.service import Tier2GpuWorker
from services.untrusted_db.service import UntrustedCiphertextDB


class Tier1WorkerNode:
    """
    Tier 1 Ingress & Orchestration Pool Worker (CPU TEE):
      - Mode A (single_node): generates its own (PK_node, SK_node) inside TEE memory (SK never leaves).
      - Mode B (kbs_cluster): receives SK_cluster from KBS TEE into an in-memory key_ring
        supporting Dual-Key Overlap ({active_key_id: SK_new, previous_key_id: SK_old}).
      - Decrypts HPKE request, unwraps history memories from UntrustedCiphertextDB using MK_user,
        calls Tier 2 GPU TEE over Mutual RA-TLS, envelope-encrypts new memory, and zeroizes all
        plaintext / MK_user before returning HPKE-encrypted response.
    """

    def __init__(
        self,
        node_id: str,
        image_digest: str,
        mrtd: str,
        rtmr3: str,
        chip_authority: ChipAuthority,
        pccs: PccsService,
        untrusted_db: UntrustedCiphertextDB,
        tier2_gpu: Tier2GpuWorker,
        allowed_tier2_measurements: Set[Tuple[str, str]],
        transparency_proof: Optional[TransparencyProof] = None,
        debug_flag: bool = False,
    ) -> None:
        self.node_id = node_id
        self.image_digest = image_digest
        self.mrtd = mrtd
        self.rtmr3 = rtmr3
        self.debug_flag = debug_flag
        self.alive: bool = True

        self._chip_authority = chip_authority
        self._pccs = pccs
        self._db = untrusted_db
        self._tier2 = tier2_gpu
        self._allowed_tier2_measurements = allowed_tier2_measurements
        self._transparency_proof = transparency_proof

        # Ephemeral Mutual RA-TLS identity key (used both with KBS and Tier 2)
        self._ra_sk, self._ra_pk = generate_x25519_keypair()

        # In-memory key_ring: key_id -> mutable bytearray(32)
        self._key_lock = threading.RLock()
        self._key_ring: Dict[str, bytearray] = {}

        # Mode A standalone keypair (generated inside this worker TEE, never exported)
        sk_node, pk_node = generate_x25519_keypair()
        self._node_key_id = f"{node_id}-key-1"
        self._node_pk = pk_node
        self._key_ring[self._node_key_id] = sk_node

        # Audit counters
        self.handled_requests: int = 0
        self.zeroized_secrets_count: int = 0

    def get_ra_identity_for_kbs(self) -> Dict[str, Any]:
        """Mutual RA-TLS identity presented to KBS TEE before receiving SK_cluster."""
        rd = hashlib.sha512(self._ra_pk + self.image_digest.encode("utf-8")).digest()
        quote_b64 = self._chip_authority.sign_tdx_quote(
            self.mrtd, self.rtmr3, rd, debug_flag=self.debug_flag
        )
        return {
            "node_id": self.node_id,
            "image_digest": self.image_digest,
            "pk_ra": base64.b64encode(self._ra_pk).decode("ascii"),
            "cpu_quote": quote_b64,
            "collateral": self._pccs.get_collateral(),
        }

    def receive_cluster_key_over_ra_tls(self, key_id: str, enc_b64: str, wrapped_sk_b64: str) -> None:
        """Decrypt SK_cluster injected by KBS TEE over Mutual RA-TLS and store in key_ring."""
        sk_buf, _ = hpke_open(
            self._ra_sk,
            base64.b64decode(enc_b64),
            base64.b64decode(wrapped_sk_b64),
            info=b"kbs-to-tier1-sk-cluster",
        )
        with self._key_lock:
            self._key_ring[key_id] = sk_buf

    def evict_and_zeroize_key(self, key_id: str) -> bool:
        """Zeroize and remove an expired SK_old from memory after the Dual-Key grace period."""
        with self._key_lock:
            buf = self._key_ring.pop(key_id, None)
            if buf is not None:
                zeroize(buf)
                self.zeroized_secrets_count += 1
                return True
            return False

    def active_key_ids(self) -> List[str]:
        with self._key_lock:
            return list(self._key_ring.keys())

    def build_single_node_attestation_bundle(self, nonce_b64: str, ttl_seconds: int = 600) -> AttestationBundle:
        """Mode A: build per-node AttestationBundle binding SHA-512(PK_node || nonce)."""
        if not self.alive:
            raise RuntimeError(f"Worker {self.node_id} is offline")
        if self._transparency_proof is None:
            raise RuntimeError("Worker transparency_proof not configured")

        nonce_raw = base64.b64decode(nonce_b64)
        now = int(time.time())
        rd = compute_report_data_single_node(self._node_pk, nonce_raw)
        quote_b64 = self._chip_authority.sign_tdx_quote(
            self.mrtd, self.rtmr3, rd, debug_flag=self.debug_flag
        )
        return AttestationBundle(
            version="1.0",
            mode="single_node",
            tee_key=TeeKey(
                key_id=self._node_key_id,
                algorithm="HPKE-X25519-HKDF-SHA256-AES256GCM",
                pk_tee=base64.b64encode(self._node_pk).decode("ascii"),
                issued_at=now - 5,
                expires_at=now + ttl_seconds,
            ),
            nonce=nonce_b64,
            worker_policy_hash=None,
            evidence=Evidence(cpu_tee_type="INTEL_TDX_V4", cpu_quote=quote_b64, gpu_quote=None),
            collateral=self._pccs.get_collateral(),
            transparency_proof=self._transparency_proof,
        )

    def _call_tier2_over_mutual_ra_tls(self, audio_text: str, history_memories: List[str]) -> Dict[str, Any]:
        # 1. Verify Tier 2 GPU TEE hardware quote before sending any user context
        t2_hs = self._tier2.get_ra_tls_handshake()
        t2_body = verify_hardware_quote(
            t2_hs["cpu_quote"], t2_hs["collateral"], self._chip_authority.root_ca_pem
        )
        t2_meas = (t2_body["mrtd"], t2_body["rtmr3"])
        if t2_meas not in self._allowed_tier2_measurements:
            raise ValueError(f"Tier 1 -> Tier 2 Mutual RA-TLS FAIL: untrusted Tier 2 measurement {t2_meas}")

        t2_pk_raw = base64.b64decode(t2_hs["pk_ra"])
        expected_t2_rd = hashlib.sha512(t2_pk_raw + b"mutual-ra-tls-tier2").digest()
        if base64.b64decode(t2_body["report_data"]) != expected_t2_rd:
            raise ValueError("Tier 1 -> Tier 2 Mutual RA-TLS FAIL: Tier 2 quote does not bind pk_ra")

        # 2. Prepare Tier 1's own quote for Mutual RA-TLS
        t1_rd = hashlib.sha512(self._ra_pk + b"mutual-ra-tls-tier1").digest()
        t1_quote_b64 = self._chip_authority.sign_tdx_quote(
            self.mrtd, self.rtmr3, t1_rd, debug_flag=self.debug_flag
        )

        # 3. HPKE-encrypt inference context to Tier 2's attested RA-TLS public key
        req_bytes = json.dumps(
            {"audio_text": audio_text, "history_memories": history_memories}, ensure_ascii=False
        ).encode("utf-8")
        enc, ct, resp_key = hpke_seal(t2_pk_raw, req_bytes, info=b"mutual-ra-tls-t1-t2")

        enc_resp = self._tier2.infer_over_mutual_ra_tls(
            tier1_quote_b64=t1_quote_b64,
            tier1_collateral=self._pccs.get_collateral(),
            tier1_pk_ra_b64=base64.b64encode(self._ra_pk).decode("ascii"),
            enc_b64=base64.b64encode(enc).decode("ascii"),
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
        )
        plain_resp = decrypt_response(resp_key, enc_resp["nonce"], enc_resp["ciphertext"], aad=b"mutual-ra-tls-resp")
        return json.loads(plain_resp.decode("utf-8"))

    def handle_encrypted_voice(
        self,
        key_id: str,
        envelope: EncryptedVoiceEnvelope,
    ) -> EncryptedVoiceResponse:
        if not self.alive:
            raise RuntimeError(f"Worker {self.node_id} is offline")

        # Snapshot key bytes under lock so concurrent rotation cannot corrupt mid-decrypt
        with self._key_lock:
            sk_ref = self._key_ring.get(key_id)
            if sk_ref is None:
                raise KeyError(f"Unknown or evicted key_id={key_id} on worker {self.node_id}")
            sk_copy = bytearray(sk_ref)

        pt_buf: Optional[bytearray] = None
        mk_user_buf: Optional[bytearray] = None
        try:
            # 1. Decrypt HPKE payload inside Tier 1 TEE memory
            pt_buf, resp_key = hpke_open(
                sk_copy,
                base64.b64decode(envelope.enc),
                base64.b64decode(envelope.ciphertext),
                aad=envelope.aad.encode("utf-8"),
            )
            payload = HpkePlaintextPayload(**json.loads(pt_buf.decode("utf-8")))
            mk_user_buf = bytearray(base64.b64decode(payload.mk_user))

            # 2. Fetch encrypted history memories from Untrusted DB & temporarily unwrap inside TEE
            user_id_hash = derive_opaque_user_id(payload.account_token)
            records = self._db.list_memories(user_id_hash)
            decrypted_history: List[str] = []
            for rec in records:
                if rec.wrapped_dek and rec.dek_nonce:
                    try:
                        decrypted_history.append(
                            envelope_decrypt_memory(
                                rec.ciphertext_mem,
                                rec.mem_nonce,
                                rec.wrapped_dek,
                                rec.dek_nonce,
                                mk_user_buf,
                            )
                        )
                    except Exception:
                        # Skip corrupted or unrecoverable records safely
                        continue

            # 3. Call Tier 2 GPU TEE over Mutual RA-TLS
            t2_out = self._call_tier2_over_mutual_ra_tls(payload.audio_text, decrypted_history)
            reply_text = t2_out["reply"]
            new_memory_plain = t2_out["new_memory"]

            # 4. Envelope-encrypt new memory with fresh CSPRNG DEK_new & store in Untrusted DB
            ct_mem, mem_nonce, wrapped_dek, dek_nonce = envelope_encrypt_memory(
                new_memory_plain, mk_user_buf
            )
            saved_rec = self._db.insert_memory(
                user_id_hash=user_id_hash,
                ciphertext_mem=ct_mem,
                mem_nonce=mem_nonce,
                wrapped_dek=wrapped_dek,
                dek_nonce=dek_nonce,
            )

            # 5. Encrypt response back to phone using HPKE response_key
            response_plain = json.dumps(
                {
                    "reply": reply_text,
                    "memory_id": saved_rec.memory_id,
                    "history_count": len(decrypted_history),
                    "session_id": payload.session_id,
                    "tier1_node": self.node_id,
                    "tier2_node": t2_out["tier2_node"],
                },
                ensure_ascii=False,
            ).encode("utf-8")
            r_nonce, r_ct = encrypt_response(resp_key, response_plain, aad=b"even-voice-response")
            self.handled_requests += 1

            return EncryptedVoiceResponse(
                nonce=r_nonce,
                ciphertext=r_ct,
                handled_by_node=self.node_id,
                used_key_id=key_id,
            )
        finally:
            zeroize(sk_copy)
            if pt_buf is not None:
                zeroize(pt_buf)
                self.zeroized_secrets_count += 1
            if mk_user_buf is not None:
                zeroize(mk_user_buf)
                self.zeroized_secrets_count += 1
