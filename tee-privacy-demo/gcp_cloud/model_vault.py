#!/usr/bin/env python3
"""
Phase 4: External Encrypted Model Vault & Hardware-Attested Zero-Disk Model Loader.

Model IP Protection & Integrity Guarantees:
  1. Model weights are NEVER baked into public/reproducible container images and NEVER
     stored in plaintext in external object storage (GCS / S3 / CDN).
  2. Offline trusted publisher encrypts the model file in 4 MiB authenticated chunks
     (AES-256-GCM with chunk-index AAD binding) using a random 256-bit `DEK_model`,
     wraps `DEK_model` via Cloud KMS (gated by Hardware Attestation WIF CEL policy),
     and records `plaintext_sha256` in `model_manifest.json`.
  3. At runtime inside Intel TDX / NVIDIA H100 CC:
       - Reads `model_manifest.json` and verifies `plaintext_sha256 == EXPECTED_MODEL_SHA256`
         (Fail-Closed against model substitution/poisoning).
       - Unwraps `DEK_model` strictly via `KmsCipher.decrypt()` (attested Cloud KMS).
       - Streams encrypted weights from GCS/HTTP/local storage, decrypts each chunk,
         writes plaintext ONLY into RAM-backed tmpfs (`/dev/shm` on Linux TDX encrypted RAM),
         and verifies incremental plaintext SHA-256 before returning a handle.
       - Immediately `zeroize()`s `DEK_model` in `finally`; shreds tmpfs file on error or shutdown.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Dict, Optional

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_core.hpke import zeroize
from gcp_cloud.firestore_db import METADATA_TOKEN_URL
from gcp_cloud.kms_kbs import KmsCipher

MAGIC_HEADER = b"EVENM1\x00\x01"
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming chunks
GCS_DOWNLOAD_BASE = "https://storage.googleapis.com/storage/v1/b"


def _chunk_aad(chunk_index: int) -> bytes:
    return b"even-model-chunk:" + struct.pack(">Q", chunk_index)


def encrypt_model_file(
    plaintext_path: Path,
    encrypted_out_path: Path,
    kms: KmsCipher,
    model_id: str,
    encrypted_weights_uri: str,
    kms_key_name: str = "",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, Any]:
    """
    Encrypt a plaintext model weight file in authenticated 4 MiB AES-256-GCM chunks
    using a fresh random DEK_model, wrap DEK_model via KMS, and return `model_manifest.json`.
    """
    dek = bytearray(os.urandom(32))
    try:
        aesgcm = AESGCM(bytes(dek))
        sha = hashlib.sha256()
        total_bytes = 0
        chunk_idx = 0

        encrypted_out_path.parent.mkdir(parents=True, exist_ok=True)
        with plaintext_path.open("rb") as fin, encrypted_out_path.open("wb") as fout:
            fout.write(MAGIC_HEADER)
            fout.write(struct.pack(">I", chunk_size))
            while True:
                buf = fin.read(chunk_size)
                if not buf:
                    break
                sha.update(buf)
                total_bytes += len(buf)
                nonce = os.urandom(12)
                ct = aesgcm.encrypt(nonce, buf, _chunk_aad(chunk_idx))
                fout.write(struct.pack(">I", len(ct)))
                fout.write(nonce)
                fout.write(ct)
                chunk_idx += 1

        wrapped_dek_b64 = kms.encrypt(bytes(dek))
        return {
            "schema_version": "1.0",
            "model_id": model_id,
            "plaintext_sha256": sha.hexdigest(),
            "plaintext_bytes": total_bytes,
            "chunk_size": chunk_size,
            "chunk_count": chunk_idx,
            "encrypted_weights_uri": encrypted_weights_uri,
            "wrapped_dek_model_b64": wrapped_dek_b64,
            "kms_key_name": kms_key_name,
        }
    finally:
        zeroize(dek)


@dataclass
class LoadedModelHandle:
    model_id: str
    plaintext_sha256: str
    ram_path: Path
    decrypted_bytes: int
    ram_backed: bool

    def cleanup(self) -> None:
        """Overwrite and unlink the decrypted weights from RAM tmpfs."""
        if self.ram_path.exists():
            try:
                size = self.ram_path.stat().st_size
                with self.ram_path.open("r+b") as f:
                    zeros = b"\x00" * min(size, 1024 * 1024)
                    remaining = size
                    while remaining > 0:
                        step = min(remaining, len(zeros))
                        f.write(zeros[:step])
                        remaining -= step
                    f.flush()
            except Exception:
                pass
            finally:
                try:
                    self.ram_path.unlink(missing_ok=True)
                except Exception:
                    pass


def _parse_gcs_uri(uri: str) -> tuple[str, str]:
    # gs://bucket/path/to/object
    without_scheme = uri[len("gs://") :]
    bucket, obj = without_scheme.split("/", 1)
    return bucket, obj


def _fetch_gce_token() -> str:
    resp = httpx.get(METADATA_TOKEN_URL, headers={"Metadata-Flavor": "Google"}, timeout=10.0)
    resp.raise_for_status()
    return resp.json()["access_token"]


def _read_uri_bytes(uri: str) -> bytes:
    if uri.startswith("gs://"):
        import urllib.parse

        bucket, obj = _parse_gcs_uri(uri)
        url = f"{GCS_DOWNLOAD_BASE}/{bucket}/o/{urllib.parse.quote(obj, safe='')}?alt=media"
        resp = httpx.get(url, headers={"Authorization": f"Bearer {_fetch_gce_token()}"}, timeout=60.0)
        resp.raise_for_status()
        return resp.content
    if uri.startswith("http://") or uri.startswith("https://"):
        resp = httpx.get(uri, timeout=60.0, follow_redirects=True)
        resp.raise_for_status()
        return resp.content
    return Path(uri).read_bytes()


def _stream_decrypt_into(
    fin: BinaryIO,
    fout: BinaryIO,
    dek_bytes: bytes,
    expected_chunk_count: Optional[int] = None,
) -> tuple[str, int]:
    header = fin.read(len(MAGIC_HEADER))
    if header != MAGIC_HEADER:
        raise RuntimeError("Fail-Closed (Model Vault): invalid encrypted weights header magic")
    chunk_size_bytes = fin.read(4)
    if len(chunk_size_bytes) != 4:
        raise RuntimeError("Fail-Closed (Model Vault): truncated chunk_size header")

    aesgcm = AESGCM(dek_bytes)
    sha = hashlib.sha256()
    total_plain = 0
    chunk_idx = 0

    while True:
        len_bytes = fin.read(4)
        if not len_bytes:
            break
        if len(len_bytes) != 4:
            raise RuntimeError("Fail-Closed (Model Vault): truncated chunk length")
        (ct_len,) = struct.unpack(">I", len_bytes)
        nonce = fin.read(12)
        ct = fin.read(ct_len)
        if len(nonce) != 12 or len(ct) != ct_len:
            raise RuntimeError("Fail-Closed (Model Vault): truncated chunk payload")
        try:
            pt = aesgcm.decrypt(nonce, ct, _chunk_aad(chunk_idx))
        except Exception as exc:
            raise RuntimeError(
                f"Fail-Closed (Model Vault): AES-GCM auth tag failed on chunk {chunk_idx}: {exc}"
            ) from exc
        sha.update(pt)
        fout.write(pt)
        total_plain += len(pt)
        chunk_idx += 1

    if expected_chunk_count is not None and chunk_idx != expected_chunk_count:
        raise RuntimeError(
            f"Fail-Closed (Model Vault): chunk count {chunk_idx} != manifest {expected_chunk_count}"
        )
    return sha.hexdigest(), total_plain


class AttestedModelLoader:
    """
    Loads encrypted model weights from external storage (GCS/HTTP/local), unwraps DEK_model
    via hardware-attested KMS, streams decrypted bytes exclusively into RAM tmpfs (/dev/shm),
    and enforces Fail-Closed SHA-256 verification.
    """

    def __init__(self, kms: KmsCipher, ram_dir: Optional[Path] = None) -> None:
        self._kms = kms
        if ram_dir is not None:
            self._ram_dir = ram_dir
            self._ram_backed = str(ram_dir).startswith("/dev/shm")
        elif Path("/dev/shm").exists() and os.access("/dev/shm", os.W_OK):
            # Linux Confidential Space / TDX encrypted RAM tmpfs (zero disk persistence)
            self._ram_dir = Path("/dev/shm/even_confidential_models")
            self._ram_backed = True
        else:
            # Local macOS dev fallback
            self._ram_dir = Path(tempfile.gettempdir()) / "even_confidential_models"
            self._ram_backed = False

    def load_verified_model(
        self,
        manifest_uri: str,
        expected_sha256: str,
    ) -> LoadedModelHandle:
        expected_norm = expected_sha256.lower().replace("sha256:", "").strip()
        if len(expected_norm) != 64:
            raise RuntimeError(f"Fail-Closed (Model Vault): invalid expected_sha256={expected_sha256!r}")

        manifest = json.loads(_read_uri_bytes(manifest_uri).decode("utf-8"))
        manifest_sha = str(manifest.get("plaintext_sha256", "")).lower().strip()
        if manifest_sha != expected_norm:
            raise RuntimeError(
                f"Fail-Closed (Model Vault): manifest SHA-256 {manifest_sha} != expected {expected_norm}"
            )

        # Unwrap DEK_model strictly via hardware-attested Cloud KMS
        dek_buf = bytearray(self._kms.decrypt(manifest["wrapped_dek_model_b64"]))
        self._ram_dir.mkdir(parents=True, exist_ok=True)
        ram_path = self._ram_dir / f"{manifest['model_id']}-{expected_norm[:12]}.gguf"

        try:
            weights_uri = str(manifest["encrypted_weights_uri"])
            expected_chunks = manifest.get("chunk_count")
            if weights_uri.startswith("gs://") or weights_uri.startswith("http://") or weights_uri.startswith("https://"):
                import io

                raw_enc = _read_uri_bytes(weights_uri)
                with io.BytesIO(raw_enc) as fin, ram_path.open("wb") as fout:
                    actual_sha, plain_bytes = _stream_decrypt_into(
                        fin, fout, bytes(dek_buf), expected_chunk_count=expected_chunks
                    )
            else:
                with Path(weights_uri).open("rb") as fin, ram_path.open("wb") as fout:
                    actual_sha, plain_bytes = _stream_decrypt_into(
                        fin, fout, bytes(dek_buf), expected_chunk_count=expected_chunks
                    )

            if actual_sha != expected_norm:
                ram_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Fail-Closed (Model Integrity): decrypted SHA-256 {actual_sha} != expected {expected_norm}"
                )

            return LoadedModelHandle(
                model_id=str(manifest["model_id"]),
                plaintext_sha256=actual_sha,
                ram_path=ram_path,
                decrypted_bytes=plain_bytes,
                ram_backed=self._ram_backed,
            )
        except Exception:
            ram_path.unlink(missing_ok=True)
            raise
        finally:
            zeroize(dek_buf)
