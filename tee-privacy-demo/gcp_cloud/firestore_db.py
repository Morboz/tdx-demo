from __future__ import annotations

import os
import threading
import time
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional

import httpx

from proto.schemas import UserMemoryRecord

METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
)
METADATA_PROJECT_URL = (
    "http://metadata.google.internal/computeMetadata/v1/project/project-id"
)
FIRESTORE_API_BASE = "https://firestore.googleapis.com/v1"


def _to_firestore_fields(record: UserMemoryRecord) -> Dict[str, Any]:
    return {
        "memory_id": {"stringValue": record.memory_id},
        "user_id_hash": {"stringValue": record.user_id_hash},
        "ciphertext_mem": {"stringValue": record.ciphertext_mem},
        "mem_nonce": {"stringValue": record.mem_nonce},
        "wrapped_dek": (
            {"stringValue": record.wrapped_dek} if record.wrapped_dek is not None else {"nullValue": None}
        ),
        "dek_nonce": (
            {"stringValue": record.dek_nonce} if record.dek_nonce is not None else {"nullValue": None}
        ),
        "created_at": {"integerValue": str(record.created_at)},
    }


def _from_firestore_doc(doc: Dict[str, Any]) -> UserMemoryRecord:
    fields = doc.get("fields", {})

    def _str(key: str) -> Optional[str]:
        v = fields.get(key)
        if not v or "nullValue" in v:
            return None
        return str(v.get("stringValue", ""))

    return UserMemoryRecord(
        memory_id=_str("memory_id") or "",
        user_id_hash=_str("user_id_hash") or "",
        ciphertext_mem=_str("ciphertext_mem") or "",
        mem_nonce=_str("mem_nonce") or "",
        wrapped_dek=_str("wrapped_dek"),
        dek_nonce=_str("dek_nonce"),
        created_at=int(fields.get("created_at", {}).get("integerValue", "0")),
    )


class FirestoreCiphertextDB:
    """
    Untrusted External Ciphertext Database backed by Google Cloud Firestore REST API v1.
      - Uses the GCP default `(default)` database (permanent free tier: 1 GiB, 50k reads/day).
      - Authenticates via GCE Metadata Server OAuth2 token (no grpcio/proto-plus dependency,
        avoiding top-level `proto` package name collision with this repo's `proto/` module).
      - Stores ONLY opaque user_id_hash, ciphertext_mem, mem_nonce, wrapped_dek, dek_nonce.
      - Enforces user ownership check (`user_id_hash`) on Crypto-Shredding.
    """

    def __init__(
        self,
        project_id: Optional[str] = None,
        collection_name: str = "even_untrusted_memories",
        database: str = "(default)",
    ) -> None:
        self._lock = threading.Lock()
        self._client = httpx.Client(timeout=15.0)
        self._collection_name = collection_name
        self._database = database
        self._access_token: str = ""
        self._token_expires_at: float = 0.0
        self._project_id = project_id or self._detect_project_id()
        self._docs_base = (
            f"{FIRESTORE_API_BASE}/projects/{self._project_id}"
            f"/databases/{self._database}/documents"
        )

    def _detect_project_id(self) -> str:
        env_proj = os.environ.get("GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT")
        if env_proj:
            return env_proj
        resp = self._client.get(METADATA_PROJECT_URL, headers={"Metadata-Flavor": "Google"})
        resp.raise_for_status()
        return resp.text.strip()

    def _auth_headers(self) -> Dict[str, str]:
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

    def insert_memory(
        self,
        user_id_hash: str,
        ciphertext_mem: str,
        mem_nonce: str,
        wrapped_dek: str,
        dek_nonce: str,
        memory_id: Optional[str] = None,
    ) -> UserMemoryRecord:
        mid = memory_id or f"mem_{uuid.uuid4().hex[:8]}"
        ts = int(time.time())
        rec = UserMemoryRecord(
            memory_id=mid,
            user_id_hash=user_id_hash,
            ciphertext_mem=ciphertext_mem,
            mem_nonce=mem_nonce,
            wrapped_dek=wrapped_dek,
            dek_nonce=dek_nonce,
            created_at=ts,
        )
        url = f"{self._docs_base}/{self._collection_name}/{urllib.parse.quote(mid, safe='')}"
        resp = self._client.patch(url, headers=self._auth_headers(), json={"fields": _to_firestore_fields(rec)})
        resp.raise_for_status()
        return rec

    def list_memories(self, user_id_hash: str) -> List[UserMemoryRecord]:
        url = f"{self._docs_base}:runQuery"
        body = {
            "structuredQuery": {
                "from": [{"collectionId": self._collection_name}],
                "where": {
                    "fieldFilter": {
                        "field": {"fieldPath": "user_id_hash"},
                        "op": "EQUAL",
                        "value": {"stringValue": user_id_hash},
                    }
                },
            }
        }
        resp = self._client.post(url, headers=self._auth_headers(), json=body)
        resp.raise_for_status()
        records: List[UserMemoryRecord] = []
        for item in resp.json():
            doc = item.get("document")
            if doc and doc.get("fields"):
                records.append(_from_firestore_doc(doc))
        records.sort(key=lambda r: r.created_at)
        return records

    def get_memory(self, memory_id: str) -> Optional[UserMemoryRecord]:
        url = f"{self._docs_base}/{self._collection_name}/{urllib.parse.quote(memory_id, safe='')}"
        resp = self._client.get(url, headers=self._auth_headers())
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return _from_firestore_doc(resp.json())

    def shred_memory(self, memory_id: str, expected_user_id_hash: Optional[str] = None) -> bool:
        """
        Crypto-shredding: wipe wrapped_dek and dek_nonce while keeping ciphertext_mem intact.
        If expected_user_id_hash is provided, enforces strict ownership verification.
        """
        rec = self.get_memory(memory_id)
        if rec is None:
            return False
        if expected_user_id_hash is not None and rec.user_id_hash != expected_user_id_hash:
            raise PermissionError("Crypto-shredding denied: memory does not belong to this user")

        url = (
            f"{self._docs_base}/{self._collection_name}/{urllib.parse.quote(memory_id, safe='')}"
            "?updateMask.fieldPaths=wrapped_dek&updateMask.fieldPaths=dek_nonce"
        )
        body = {
            "fields": {
                "wrapped_dek": {"nullValue": None},
                "dek_nonce": {"nullValue": None},
            }
        }
        resp = self._client.patch(url, headers=self._auth_headers(), json=body)
        resp.raise_for_status()
        return True

    def dump_raw_records(self, limit: int = 50) -> List[Dict[str, Any]]:
        url = f"{self._docs_base}/{self._collection_name}?pageSize={limit}"
        resp = self._client.get(url, headers=self._auth_headers())
        resp.raise_for_status()
        docs = resp.json().get("documents", [])
        records = [_from_firestore_doc(d).model_dump() for d in docs if d.get("fields")]
        records.sort(key=lambda r: r.get("created_at", 0))
        return records
