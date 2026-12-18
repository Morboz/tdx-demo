#!/usr/bin/env python3
"""
Phase 3: Hardware-Attested Cloud KMS Envelope & Shared KBS Cluster Keyring.

Security Model:
  - No VM Service Account is granted Cloud KMS decrypt permissions.
  - Instead, a Confidential Space Intel TDX VM presents its hardware-signed
    attestation JWT (from /run/container_launcher/attestation_verifier_claims_token
    or teeserver.sock) to Google STS (`sts.googleapis.com/v1/token`).
  - The Workload Identity Pool Provider enforces a strict CEL policy:
      assertion.swname == 'CONFIDENTIAL_SPACE' &&
      assertion.hwmodel == 'GCP_INTEL_TDX' &&
      assertion.dbgstat == 'disabled-since-boot' &&
      assertion.secboot == true &&
      assertion.submods.container.image_digest == '<APPROVED_DIGEST>'
  - Only a live, unmodified TDX container matching that exact digest obtains a
    short-lived federated access token authorized to call Cloud KMS :encrypt/:decrypt.
  - All workers in `kbs_cluster` mode share the same KMS-wrapped X25519 keyring
    stored in Firestore (`even_kbs_cluster_keys/active_keyring`) and unwrap `SK_cluster`
    strictly inside TDX encrypted RAM.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol, Tuple

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_core.hpke import generate_x25519_keypair, zeroize
from gcp_cloud.firestore_db import FIRESTORE_API_BASE, METADATA_PROJECT_URL, METADATA_TOKEN_URL

DEFAULT_ATTESTATION_TOKEN_PATH = "/run/container_launcher/attestation_verifier_claims_token"
STS_TOKEN_URL = "https://sts.googleapis.com/v1/token"
CLOUDKMS_API_BASE = "https://cloudkms.googleapis.com/v1"


class KmsCipher(Protocol):
    def encrypt(self, plaintext: bytes) -> str:
        """Encrypt bytes and return base64-encoded KMS ciphertext."""
        ...

    def decrypt(self, ciphertext_b64: str) -> bytes:
        """Decrypt base64-encoded KMS ciphertext and return raw plaintext bytes."""
        ...


class ClusterKeyStore(Protocol):
    def get_keyring_doc(self) -> Optional[Dict[str, Any]]:
        """Read the shared KMS-wrapped keyring document, or None if not yet initialized."""
        ...

    def put_keyring_doc(self, doc: Dict[str, Any]) -> None:
        """Persist the shared KMS-wrapped keyring document."""
        ...


class GcpAttestedKmsCipher:
    """
    Pure-REST Cloud KMS client authenticated strictly via Confidential Space
    hardware attestation JWT -> Google STS -> Federated Access Token.
    """

    def __init__(
        self,
        kms_key_name: str,
        wif_audience: str,
        attestation_token_reader: Optional[Callable[[], str]] = None,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.kms_key_name = kms_key_name.strip("/")
        self.wif_audience = wif_audience
        self._token_reader = attestation_token_reader or self._read_default_attestation_token
        self._client = http_client or httpx.Client(timeout=20.0)
        self._lock = threading.Lock()
        self._cached_access_token: Optional[str] = None
        self._token_expiry: float = 0.0

    @staticmethod
    def _read_default_attestation_token() -> str:
        p = Path(DEFAULT_ATTESTATION_TOKEN_PATH)
        if not p.exists():
            raise RuntimeError(
                f"Confidential Space attestation token not found at {DEFAULT_ATTESTATION_TOKEN_PATH}"
            )
        return p.read_text(encoding="utf-8").strip()

    def _get_attested_access_token(self) -> str:
        with self._lock:
            now = time.time()
            if self._cached_access_token and now < self._token_expiry - 60:
                return self._cached_access_token

            subject_token = self._token_reader()
            sts_payload = {
                "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
                "audience": self.wif_audience,
                "scope": "https://www.googleapis.com/auth/cloud-platform",
                "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
                "subjectToken": subject_token,
                "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
            }
            resp = self._client.post(STS_TOKEN_URL, json=sts_payload)
            if resp.status_code != 200:
                raise RuntimeError(
                    f"Fail-Closed (Attested KMS STS): token exchange rejected "
                    f"(HTTP {resp.status_code}): {resp.text}"
                )
            data = resp.json()
            self._cached_access_token = data["access_token"]
            self._token_expiry = now + int(data.get("expires_in", 3600))
            return self._cached_access_token

    def encrypt(self, plaintext: bytes) -> str:
        token = self._get_attested_access_token()
        url = f"{CLOUDKMS_API_BASE}/{self.kms_key_name}:encrypt"
        resp = self._client.post(
            url,
            headers={"Authorization": f"Bearer {token}"},
            json={"plaintext": base64.b64encode(plaintext).decode("ascii")},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Fail-Closed (Cloud KMS encrypt): HTTP {resp.status_code}: {resp.text}")
        return resp.json()["ciphertext"]

    def decrypt(self, ciphertext_b64: str) -> bytes:
        token = self._get_attested_access_token()
        url = f"{CLOUDKMS_API_BASE}/{self.kms_key_name}:decrypt"
        resp = self._client.post(
            url,
            headers={"Authorization": f"Bearer {token}"},
            json={"ciphertext": ciphertext_b64},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Fail-Closed (Cloud KMS decrypt): HTTP {resp.status_code}: {resp.text}")
        return base64.b64decode(resp.json()["plaintext"])


class LocalAesGcmKmsCipher:
    """In-memory AES-256-GCM stand-in for Cloud KMS used in local unit/integration tests."""

    def __init__(self, key: Optional[bytes] = None, allow_access: bool = True) -> None:
        self._key = key or os.urandom(32)
        self.allow_access = allow_access
        self.encrypt_calls = 0
        self.decrypt_calls = 0

    def encrypt(self, plaintext: bytes) -> str:
        if not self.allow_access:
            raise RuntimeError("Fail-Closed (Attested KMS): hardware attestation policy denied encrypt")
        self.encrypt_calls += 1
        nonce = os.urandom(12)
        ct = AESGCM(self._key).encrypt(nonce, plaintext, b"even-kbs-kms-wrap")
        return base64.b64encode(nonce + ct).decode("ascii")

    def decrypt(self, ciphertext_b64: str) -> bytes:
        if not self.allow_access:
            raise RuntimeError("Fail-Closed (Attested KMS): hardware attestation policy denied decrypt")
        self.decrypt_calls += 1
        raw = base64.b64decode(ciphertext_b64)
        return AESGCM(self._key).decrypt(raw[:12], raw[12:], b"even-kbs-kms-wrap")


class InMemoryClusterKeyStore:
    """Thread-safe in-memory ClusterKeyStore for multi-node local tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._doc: Optional[Dict[str, Any]] = None

    def get_keyring_doc(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            return json.loads(json.dumps(self._doc)) if self._doc is not None else None

    def put_keyring_doc(self, doc: Dict[str, Any]) -> None:
        with self._lock:
            self._doc = json.loads(json.dumps(doc))


class FirestoreClusterKeyStore:
    """
    Stores the Cloud KMS-wrapped `kbs_cluster` keyring in Firestore Native via REST API v1.
    Firestore only ever stores KMS-encrypted ciphertexts; raw `SK_cluster` never touches disk.
    """

    def __init__(
        self,
        project_id: Optional[str] = None,
        collection_name: str = "even_kbs_cluster_keys",
        doc_id: str = "active_keyring",
    ) -> None:
        self._lock = threading.Lock()
        self._client = httpx.Client(timeout=15.0)
        self._access_token: str = ""
        self._token_expires_at: float = 0.0
        self.project_id = project_id or self._detect_project_id()
        self.collection_name = collection_name
        self.doc_id = doc_id
        self._doc_url = (
            f"{FIRESTORE_API_BASE}/projects/{self.project_id}/databases/(default)"
            f"/documents/{self.collection_name}/{self.doc_id}"
        )

    def _detect_project_id(self) -> str:
        env_proj = os.environ.get("GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT")
        if env_proj:
            return env_proj
        resp = self._client.get(METADATA_PROJECT_URL, headers={"Metadata-Flavor": "Google"})
        resp.raise_for_status()
        return resp.text.strip()

    def _headers(self) -> Dict[str, str]:
        with self._lock:
            now = time.time()
            if not self._access_token or now >= self._token_expires_at - 60:
                resp = self._client.get(METADATA_TOKEN_URL, headers={"Metadata-Flavor": "Google"})
                resp.raise_for_status()
                data = resp.json()
                self._access_token = data["access_token"]
                self._token_expires_at = now + float(data.get("expires_in", 3600))
            return {
                "Authorization": f"Bearer {self._access_token}",
                "Content-Type": "application/json",
            }

    def get_keyring_doc(self) -> Optional[Dict[str, Any]]:
        resp = self._client.get(self._doc_url, headers=self._headers())
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        fields = resp.json().get("fields", {})
        blob = fields.get("payload_json", {}).get("stringValue")
        if not blob:
            return None
        return json.loads(blob)

    def put_keyring_doc(self, doc: Dict[str, Any]) -> None:
        body = {
            "fields": {
                "payload_json": {"stringValue": json.dumps(doc, sort_keys=True)},
                "updated_at": {"integerValue": str(int(time.time()))},
            }
        }
        resp = self._client.patch(self._doc_url, headers=self._headers(), json=body)
        resp.raise_for_status()


class KbsClusterKeyManager:
    """
    Manages the shared X25519 cluster keyring across multiple Intel TDX workers:
      - `bootstrap_or_sync()`: loads existing KMS-wrapped keyring from store and unwraps
        keys into TDX RAM; if none exists, creates `kbs-gcp-k-01`, wraps via KMS, and publishes.
      - `rotate()`: generates next `kbs-gcp-k-NN`, keeps previous key for Dual-Key Overlap,
        wraps both via KMS, and updates the shared store.
      - `sync_from_store()`: refreshes local TDX RAM keyring (called lazily on unknown key_id
        or periodically).
    """

    def __init__(self, kms: KmsCipher, store: ClusterKeyStore) -> None:
        self._kms = kms
        self._store = store
        self._lock = threading.RLock()

    def _unwrap_doc(self, doc: Dict[str, Any]) -> Tuple[int, str, bytes, int, int, Dict[str, bytearray]]:
        ring: Dict[str, bytearray] = {}
        for kid, wrapped_b64 in doc["wrapped_keys"].items():
            raw_sk = self._kms.decrypt(wrapped_b64)
            ring[kid] = bytearray(raw_sk)
        seq = int(doc["seq"])
        active_kid = str(doc["active_key_id"])
        active_pk = base64.b64decode(doc["active_pk_b64"])
        issued_at = int(doc["issued_at"])
        expires_at = int(doc["expires_at"])
        return seq, active_kid, active_pk, issued_at, expires_at, ring

    def bootstrap_or_sync(self, ttl_seconds: int = 600) -> Tuple[int, str, bytes, int, int, Dict[str, bytearray]]:
        with self._lock:
            existing = self._store.get_keyring_doc()
            if existing is not None:
                return self._unwrap_doc(existing)

            # Initialize first cluster keypair inside TDX RAM and wrap SK via attested KMS
            seq = 1
            kid = f"kbs-gcp-k-{seq:02d}"
            sk_new, pk_new = generate_x25519_keypair()
            now = int(time.time())
            try:
                wrapped_sk = self._kms.encrypt(bytes(sk_new))
                doc = {
                    "seq": seq,
                    "active_key_id": kid,
                    "active_pk_b64": base64.b64encode(pk_new).decode("ascii"),
                    "issued_at": now - 5,
                    "expires_at": now + ttl_seconds,
                    "wrapped_keys": {kid: wrapped_sk},
                }
                self._store.put_keyring_doc(doc)
                # Re-read to converge cleanly in case two workers bootstrapped concurrently
                canonical = self._store.get_keyring_doc() or doc
                return self._unwrap_doc(canonical)
            finally:
                zeroize(sk_new)

    def sync_from_store(self) -> Optional[Tuple[int, str, bytes, int, int, Dict[str, bytearray]]]:
        with self._lock:
            doc = self._store.get_keyring_doc()
            if doc is None:
                return None
            return self._unwrap_doc(doc)

    def rotate(self, ttl_seconds: int = 600) -> Tuple[int, str, bytes, int, int, Dict[str, bytearray]]:
        with self._lock:
            existing = self._store.get_keyring_doc()
            prev_seq = int(existing["seq"]) if existing else 0
            prev_active_kid = str(existing["active_key_id"]) if existing else None
            prev_wrapped = dict(existing.get("wrapped_keys", {})) if existing else {}

            new_seq = prev_seq + 1
            new_kid = f"kbs-gcp-k-{new_seq:02d}"
            sk_new, pk_new = generate_x25519_keypair()
            now = int(time.time())
            try:
                new_wrapped_keys: Dict[str, str] = {new_kid: self._kms.encrypt(bytes(sk_new))}
                # Dual-Key Overlap: retain previous active key so in-flight client ciphertexts succeed
                if prev_active_kid and prev_active_kid in prev_wrapped:
                    new_wrapped_keys[prev_active_kid] = prev_wrapped[prev_active_kid]

                doc = {
                    "seq": new_seq,
                    "active_key_id": new_kid,
                    "active_pk_b64": base64.b64encode(pk_new).decode("ascii"),
                    "issued_at": now - 5,
                    "expires_at": now + ttl_seconds,
                    "wrapped_keys": new_wrapped_keys,
                }
                self._store.put_keyring_doc(doc)
                return self._unwrap_doc(doc)
            finally:
                zeroize(sk_new)
