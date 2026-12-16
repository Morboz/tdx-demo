from __future__ import annotations

import base64
import hashlib
import json
import os
import time
from typing import Dict, Set, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from crypto_core.hpke import hpke_seal
from crypto_core.quote import canonical_json, verify_hardware_quote
from proto.schemas import Collateral


class KmsVerifierService:
    """
    Passport-Mode Verifier + Third-Party Model KMS:
      1. Verifier validates Tier 2 GPU TEE hardware quote & MRTD/RTMR3 and verifies
         report_data == SHA-512(pk_session || b"tier2-kms-passport"), then issues a signed JWT.
      2. Third-Party KMS validates the Verifier JWT and releases K_model HPKE-encrypted to pk_session.
      3. Third-Party KMS NEVER touches MK_user or any user data.
    """

    def __init__(
        self,
        chip_root_ca_pem: str,
        allowed_tier2_measurements: Set[Tuple[str, str]],
        k_model: bytes | None = None,
    ) -> None:
        self.chip_root_ca_pem = chip_root_ca_pem
        self.allowed_tier2_measurements = allowed_tier2_measurements
        self._k_model = k_model or os.urandom(32)
        self._verifier_key = ec.generate_private_key(ec.SECP256R1())
        self.issued_passports: int = 0
        self.released_k_model_count: int = 0

    def get_model_key_for_offline_encryption(self) -> bytes:
        """Used only during offline build/packaging to encrypt model weights before deployment."""
        return self._k_model

    def issue_passport_jwt(
        self,
        cpu_quote_b64: str,
        collateral: Collateral,
        pk_session_b64: str,
    ) -> str:
        """Step 1 (Verifier): verify Tier 2 Quote & bind pk_session into signed JWT."""
        quote_body = verify_hardware_quote(cpu_quote_b64, collateral, self.chip_root_ca_pem)
        meas = (quote_body["mrtd"], quote_body["rtmr3"])
        if meas not in self.allowed_tier2_measurements:
            raise ValueError(f"KMS Verifier FAIL: Tier 2 measurement {meas} not in allowlist")

        pk_session_raw = base64.b64decode(pk_session_b64)
        expected_rd = hashlib.sha512(pk_session_raw + b"tier2-kms-passport").digest()
        actual_rd = base64.b64decode(quote_body["report_data"])
        if actual_rd != expected_rd:
            raise ValueError("KMS Verifier FAIL: Tier 2 quote report_data does not bind pk_session")

        now = int(time.time())
        header = {"alg": "ES256", "typ": "JWT"}
        payload = {
            "iss": "even-tee-verifier",
            "sub": f"tier2:{quote_body['mrtd'][:16]}",
            "pk_session": pk_session_b64,
            "mrtd": quote_body["mrtd"],
            "rtmr3": quote_body["rtmr3"],
            "iat": now,
            "exp": now + 300,
        }
        h_b64 = base64.urlsafe_b64encode(canonical_json(header)).decode("ascii").rstrip("=")
        p_b64 = base64.urlsafe_b64encode(canonical_json(payload)).decode("ascii").rstrip("=")
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = self._verifier_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        self.issued_passports += 1
        return f"{h_b64}.{p_b64}.{s_b64}"

    def release_k_model(self, passport_jwt: str) -> Dict[str, str]:
        """Step 2 (Third-Party KMS): validate Verifier JWT and wrap K_model to pk_session via HPKE."""
        parts = passport_jwt.split(".")
        if len(parts) != 3:
            raise ValueError("KMS FAIL: malformed passport JWT")
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        try:
            self._verifier_key.public_key().verify(sig, signing_input, ec.ECDSA(hashes.SHA256()))
        except Exception as exc:
            raise ValueError(f"KMS FAIL: invalid passport JWT signature: {exc}") from exc

        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)).decode("utf-8"))
        if int(time.time()) > int(payload["exp"]):
            raise ValueError("KMS FAIL: passport JWT expired")

        pk_session_raw = base64.b64decode(payload["pk_session"])
        enc, ct, _ = hpke_seal(pk_session_raw, self._k_model, info=b"kms-k-model-release")
        self.released_k_model_count += 1
        return {
            "enc": base64.b64encode(enc).decode("ascii"),
            "wrapped_k_model": base64.b64encode(ct).decode("ascii"),
        }
