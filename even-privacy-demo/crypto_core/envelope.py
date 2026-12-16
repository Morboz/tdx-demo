from __future__ import annotations

import base64
import hashlib
import hmac
import os
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_core.hpke import zeroize


def derive_opaque_user_id(account_token: str, salt: bytes = b"even-user-id-salt-v1") -> str:
    """Derive an opaque HMAC user_id_hash so the untrusted DB never sees plaintext account tokens."""
    return hmac.new(salt, account_token.encode("utf-8"), hashlib.sha256).hexdigest()


def envelope_encrypt_memory(
    plaintext_memory: str,
    mk_user: bytes | bytearray,
) -> Tuple[str, str, str, str]:
    """
    Application-layer Envelope Encryption:
      1. Generate 256-bit random DEK_new via CSPRNG.
      2. Ciphertext_Mem = AES-256-GCM(mem_plain, DEK_new)
      3. Wrapped_DEK    = AES-256-GCM(DEK_new, MK_user)
      4. Zeroize DEK_new in memory immediately.
    Returns (ciphertext_mem_b64, mem_nonce_b64, wrapped_dek_b64, dek_nonce_b64).
    """
    dek = bytearray(os.urandom(32))
    try:
        mem_nonce = os.urandom(12)
        ct_mem = AESGCM(bytes(dek)).encrypt(mem_nonce, plaintext_memory.encode("utf-8"), b"user-memory")

        dek_nonce = os.urandom(12)
        wrapped_dek = AESGCM(bytes(mk_user)).encrypt(dek_nonce, bytes(dek), b"wrapped-dek")

        return (
            base64.b64encode(ct_mem).decode("ascii"),
            base64.b64encode(mem_nonce).decode("ascii"),
            base64.b64encode(wrapped_dek).decode("ascii"),
            base64.b64encode(dek_nonce).decode("ascii"),
        )
    finally:
        zeroize(dek)


def envelope_decrypt_memory(
    ciphertext_mem_b64: str,
    mem_nonce_b64: str,
    wrapped_dek_b64: str | None,
    dek_nonce_b64: str | None,
    mk_user: bytes | bytearray,
) -> str:
    """
    Unwrap DEK with MK_user, decrypt Ciphertext_Mem, and zeroize DEK immediately.
    Raises ValueError if wrapped_dek has been crypto-shredded.
    """
    if not wrapped_dek_b64 or not dek_nonce_b64:
        raise ValueError("Crypto-shredded: wrapped_dek is destroyed; ciphertext cannot be recovered.")

    dek_bytes = AESGCM(bytes(mk_user)).decrypt(
        base64.b64decode(dek_nonce_b64),
        base64.b64decode(wrapped_dek_b64),
        b"wrapped-dek",
    )
    dek = bytearray(dek_bytes)
    try:
        pt = AESGCM(bytes(dek)).decrypt(
            base64.b64decode(mem_nonce_b64),
            base64.b64decode(ciphertext_mem_b64),
            b"user-memory",
        )
        return pt.decode("utf-8")
    finally:
        zeroize(dek)
