from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Dict, List, Set, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_core.hpke import (
    decrypt_response,
    encrypt_response,
    generate_x25519_keypair,
    hpke_open,
    hpke_seal,
    zeroize,
)
from crypto_core.quote import ChipAuthority, verify_hardware_quote
from services.kms_verifier.service import KmsVerifierService
from services.pccs.service import PccsService


class Tier2GpuWorker:
    """
    Tier 2 Model Inference Warm Pool (CPU TEE + Confidential GPU):
      - Boots warm: attests to Verifier -> obtains JWT Passport -> fetches HPKE-wrapped K_model from KMS
        -> decrypts encrypted model weights strictly inside TEE/GPU memory.
      - Accepts inference traffic ONLY over Mutual RA-TLS (verifies Tier 1 Quote & binds ephemeral channel key).
      - Runs simulated ASR + LLM inference and returns (reply_text, new_memory_summary).
    """

    def __init__(
        self,
        node_id: str,
        mrtd: str,
        rtmr3: str,
        chip_authority: ChipAuthority,
        pccs: PccsService,
        kms_verifier: KmsVerifierService,
        encrypted_model_blob: Tuple[bytes, bytes],  # (nonce_12B, ciphertext)
        allowed_tier1_measurements: Set[Tuple[str, str]],
    ) -> None:
        self.node_id = node_id
        self.mrtd = mrtd
        self.rtmr3 = rtmr3
        self._chip_authority = chip_authority
        self._pccs = pccs
        self._kms_verifier = kms_verifier
        self._allowed_tier1_measurements = allowed_tier1_measurements

        # Ephemeral X25519 key for Mutual RA-TLS with Tier 1
        self._ra_sk, self._ra_pk = generate_x25519_keypair()

        # Warm-pool boot: fetch K_model via Passport mode and decrypt model weights in TEE memory
        self._model_weights_loaded: Dict[str, Any] = self._boot_load_encrypted_model(encrypted_model_blob)

    def _boot_load_encrypted_model(self, encrypted_model_blob: Tuple[bytes, bytes]) -> Dict[str, Any]:
        sk_sess, pk_sess = generate_x25519_keypair()
        try:
            rd = hashlib.sha512(pk_sess + b"tier2-kms-passport").digest()
            quote_b64 = self._chip_authority.sign_tdx_quote(self.mrtd, self.rtmr3, rd, debug_flag=False)
            collateral = self._pccs.get_collateral()
            jwt_passport = self._kms_verifier.issue_passport_jwt(
                quote_b64, collateral, base64.b64encode(pk_sess).decode("ascii")
            )
            wrapped = self._kms_verifier.release_k_model(jwt_passport)
            k_model_buf, _ = hpke_open(
                sk_sess,
                base64.b64decode(wrapped["enc"]),
                base64.b64decode(wrapped["wrapped_k_model"]),
                info=b"kms-k-model-release",
            )
            try:
                nonce, ct = encrypted_model_blob
                plain_weights = AESGCM(bytes(k_model_buf)).decrypt(nonce, ct, b"even-llm-weights")
                return json.loads(plain_weights.decode("utf-8"))
            finally:
                zeroize(k_model_buf)
        finally:
            zeroize(sk_sess)

    def get_ra_tls_handshake(self) -> Dict[str, Any]:
        """Expose Tier 2's Mutual RA-TLS identity (pk_ra bound into TDX Quote)."""
        rd = hashlib.sha512(self._ra_pk + b"mutual-ra-tls-tier2").digest()
        quote_b64 = self._chip_authority.sign_tdx_quote(self.mrtd, self.rtmr3, rd, debug_flag=False)
        return {
            "node_id": self.node_id,
            "pk_ra": base64.b64encode(self._ra_pk).decode("ascii"),
            "cpu_quote": quote_b64,
            "collateral": self._pccs.get_collateral(),
        }

    def infer_over_mutual_ra_tls(
        self,
        tier1_quote_b64: str,
        tier1_collateral,
        tier1_pk_ra_b64: str,
        enc_b64: str,
        ciphertext_b64: str,
    ) -> Dict[str, str]:
        """
        Verify Tier 1's hardware Quote (Mutual RA-TLS), decrypt context with Tier 2's RA key,
        run simulated ASR+LLM inference, and return HPKE-response-encrypted reply + extracted memory.
        """
        t1_body = verify_hardware_quote(
            tier1_quote_b64, tier1_collateral, self._chip_authority.root_ca_pem
        )
        t1_meas = (t1_body["mrtd"], t1_body["rtmr3"])
        if t1_meas not in self._allowed_tier1_measurements:
            raise ValueError(f"Mutual RA-TLS FAIL: Tier 1 measurement {t1_meas} not trusted")

        expected_rd = hashlib.sha512(base64.b64decode(tier1_pk_ra_b64) + b"mutual-ra-tls-tier1").digest()
        if base64.b64decode(t1_body["report_data"]) != expected_rd:
            raise ValueError("Mutual RA-TLS FAIL: Tier 1 quote does not bind its RA-TLS key")

        pt_buf, resp_key = hpke_open(
            self._ra_sk,
            base64.b64decode(enc_b64),
            base64.b64decode(ciphertext_b64),
            info=b"mutual-ra-tls-t1-t2",
        )
        try:
            req = json.loads(pt_buf.decode("utf-8"))
            audio_text: str = req["audio_text"]
            history: List[str] = req.get("history_memories", [])
            model_name = self._model_weights_loaded.get("model_name", "even-llm-7b")

            # Simulated ASR + LLM response referencing decrypted history memories
            if history:
                reply = (
                    f"[{model_name}] 已结合 {len(history)} 条历史记忆"
                    f"（最近记忆：{history[-1]}）回复：{audio_text}"
                )
            else:
                reply = f"[{model_name}] 已收到并记住：{audio_text}"

            new_memory = f"用户记录：{audio_text}"
            resp_payload = json.dumps(
                {"reply": reply, "new_memory": new_memory, "tier2_node": self.node_id},
                ensure_ascii=False,
            ).encode("utf-8")
            nonce_b64, ct_b64 = encrypt_response(resp_key, resp_payload, aad=b"mutual-ra-tls-resp")
            return {"nonce": nonce_b64, "ciphertext": ct_b64}
        finally:
            zeroize(pt_buf)


def encrypt_mock_model_weights(k_model: bytes, model_name: str = "even-g2-whisper-llm-v1") -> Tuple[bytes, bytes]:
    nonce = os.urandom(12)
    weights = json.dumps({"model_name": model_name, "version": "1.0", "weights_checksum": "sha256:demo"}).encode(
        "utf-8"
    )
    ct = AESGCM(k_model).encrypt(nonce, weights, b"even-llm-weights")
    return nonce, ct
