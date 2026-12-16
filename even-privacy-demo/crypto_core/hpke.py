from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# RFC 9180 HPKE Suite Constants:
# KEM: DHKEM(X25519, HKDF-SHA256) = 0x0020
# KDF: HKDF-SHA256                = 0x0001
# AEAD: AES-256-GCM               = 0x0002
KEM_ID = 0x0020
KDF_ID = 0x0001
AEAD_ID = 0x0002
MODE_BASE = 0x00
N_SECRET = 32
N_K = 32  # AES-256 key length
N_N = 12  # AES-GCM nonce length

KEM_SUITE_ID = b"KEM" + struct.pack(">H", KEM_ID)
HPKE_SUITE_ID = b"HPKE" + struct.pack(">HHH", KEM_ID, KDF_ID, AEAD_ID)


def zeroize(buf: bytearray) -> None:
    """Overwrite a mutable bytearray in memory with zeros."""
    for i in range(len(buf)):
        buf[i] = 0


def generate_x25519_keypair() -> Tuple[bytearray, bytes]:
    """Return (sk_bytes_mutable, pk_bytes_32)."""
    sk = X25519PrivateKey.generate()
    sk_raw = bytearray(
        sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pk_raw = sk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return sk_raw, pk_raw


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * hashlib.sha256().digest_size
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    t = b""
    okm = bytearray()
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def _labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    labeled_ikm = b"HPKE-v1" + suite_id + label + ikm
    return _hkdf_extract(salt, labeled_ikm)


def _labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    labeled_info = struct.pack(">H", length) + b"HPKE-v1" + suite_id + label + info
    return _hkdf_expand(prk, labeled_info, length)


def _extract_and_expand(dh: bytes, kem_context: bytes) -> bytes:
    eae_prk = _labeled_extract(KEM_SUITE_ID, b"", b"eae_prk", dh)
    return _labeled_expand(KEM_SUITE_ID, eae_prk, b"shared_secret", kem_context, N_SECRET)


def _key_schedule_base(shared_secret: bytes, info: bytes) -> Tuple[bytes, bytes, bytes]:
    """RFC 9180 KeySchedule for Mode Base -> (key, base_nonce, exporter_secret)."""
    psk_id_hash = _labeled_extract(HPKE_SUITE_ID, b"", b"psk_id_hash", b"")
    info_hash = _labeled_extract(HPKE_SUITE_ID, b"", b"info_hash", info)
    ks_context = bytes([MODE_BASE]) + psk_id_hash + info_hash

    secret = _labeled_extract(HPKE_SUITE_ID, shared_secret, b"secret", b"")
    key = _labeled_expand(HPKE_SUITE_ID, secret, b"key", ks_context, N_K)
    base_nonce = _labeled_expand(HPKE_SUITE_ID, secret, b"base_nonce", ks_context, N_N)
    exporter_secret = _labeled_expand(HPKE_SUITE_ID, secret, b"exp", ks_context, N_SECRET)
    return key, base_nonce, exporter_secret


def hpke_seal(
    pk_r_bytes: bytes,
    plaintext: bytes,
    info: bytes = b"even-privacy-hpke-v1",
    aad: bytes = b"",
) -> Tuple[bytes, bytes, bytes]:
    """
    RFC 9180 HPKE Base Mode single-shot seal.
    Returns (enc_32B, ciphertext, response_key_32B).
    The response_key is derived from the HPKE exporter_secret so the TEE can encrypt
    the response back to the client over the same E2E channel.
    """
    pk_r = X25519PublicKey.from_public_bytes(pk_r_bytes)
    sk_e = X25519PrivateKey.generate()
    enc = sk_e.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    dh = sk_e.exchange(pk_r)
    shared_secret = _extract_and_expand(dh, enc + pk_r_bytes)
    key, base_nonce, exporter_secret = _key_schedule_base(shared_secret, info)
    ct = AESGCM(key).encrypt(base_nonce, plaintext, aad)
    response_key = _labeled_expand(HPKE_SUITE_ID, exporter_secret, b"sec", b"response-key", N_K)
    return enc, ct, response_key


def hpke_open(
    sk_r_bytes: bytes | bytearray,
    enc: bytes,
    ciphertext: bytes,
    info: bytes = b"even-privacy-hpke-v1",
    aad: bytes = b"",
) -> Tuple[bytearray, bytes]:
    """
    RFC 9180 HPKE Base Mode single-shot open.
    Returns (plaintext_mutable_bytearray, response_key_32B).
    """
    sk_r = X25519PrivateKey.from_private_bytes(bytes(sk_r_bytes))
    pk_r_bytes = sk_r.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pk_e = X25519PublicKey.from_public_bytes(enc)
    dh = sk_r.exchange(pk_e)
    shared_secret = _extract_and_expand(dh, enc + pk_r_bytes)
    key, base_nonce, exporter_secret = _key_schedule_base(shared_secret, info)
    pt = bytearray(AESGCM(key).decrypt(base_nonce, ciphertext, aad))
    response_key = _labeled_expand(HPKE_SUITE_ID, exporter_secret, b"sec", b"response-key", N_K)
    return pt, response_key


def encrypt_response(response_key: bytes, plaintext: bytes, aad: bytes = b"") -> Tuple[str, str]:
    nonce = os.urandom(12)
    ct = AESGCM(response_key).encrypt(nonce, plaintext, aad)
    return base64.b64encode(nonce).decode("ascii"), base64.b64encode(ct).decode("ascii")


def decrypt_response(response_key: bytes, nonce_b64: str, ct_b64: str, aad: bytes = b"") -> bytes:
    nonce = base64.b64decode(nonce_b64)
    ct = base64.b64decode(ct_b64)
    return AESGCM(response_key).decrypt(nonce, ct, aad)
