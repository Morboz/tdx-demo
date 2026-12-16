from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import threading
import time
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, HTTPException, Query, Request

from crypto_core.envelope import derive_opaque_user_id, envelope_decrypt_memory, envelope_encrypt_memory
from crypto_core.hpke import (
    encrypt_response,
    generate_x25519_keypair,
    hpke_open,
    zeroize,
)
from proto.schemas import (
    EncryptedVoiceEnvelope,
    EncryptedVoiceResponse,
    HpkePlaintextPayload,
    TeeKey,
)
from services.untrusted_db.service import UntrustedCiphertextDB

TEE_SOCKET_PATH = "/run/container_launcher/teeserver.sock"
ATTEST_AUDIENCE = os.environ.get("ATTEST_AUDIENCE", "https://even-privacy-demo.local")
ARCH_MODE = os.environ.get("ARCH_MODE", "kbs_cluster")  # single_node or kbs_cluster
DB_PATH = os.environ.get("DB_PATH", "/tmp/untrusted_memories.sqlite")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: int = 15):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def fetch_gcp_tdx_token(audience: str, nonces: List[str]) -> str:
    """Request a real Google Cloud Attestation OIDC JWT from Confidential Space Launcher."""
    if not os.path.exists(TEE_SOCKET_PATH):
        raise RuntimeError(f"{TEE_SOCKET_PATH} not found (must run inside GCP Confidential Space)")
    payload = {
        "audience": audience,
        "token_type": "OIDC",
        "nonces": nonces,
    }
    body = json.dumps(payload).encode("utf-8")
    conn = UnixHTTPConnection(TEE_SOCKET_PATH, timeout=15)
    try:
        conn.request("POST", "/v1/token", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        if resp.status != 200:
            raise RuntimeError(f"Launcher HTTP {resp.status}: {raw}")
        return raw.strip()
    finally:
        conn.close()


def compute_gcp_key_binding_nonce(
    pk_tee_raw: bytes,
    client_nonce_raw: Optional[bytes],
    expires_at: Optional[int],
) -> str:
    """
    Bind TEE X25519 public key into a 64-byte hex SHA-256 digest passed as `eat_nonce`
    to Google Cloud Attestation (fits within GCP's 10-74 byte nonce limit).
    """
    h = hashlib.sha256()
    h.update(pk_tee_raw)
    if client_nonce_raw is not None:
        h.update(client_nonce_raw)
    if expires_at is not None:
        h.update(str(expires_at).encode("ascii"))
    return h.hexdigest()  # 64 ASCII bytes


class CloudTeeState:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._seq = 0
        self._key_ring: Dict[str, bytearray] = {}
        self._active_key_id: str = ""
        self._active_pk: bytes = b""
        self._issued_at: int = 0
        self._expires_at: int = 0
        self.db = UntrustedCiphertextDB(db_path=DB_PATH)
        self.handled_requests: int = 0
        self.zeroized_secrets_count: int = 0
        self.rotate_key(ttl_seconds=600)

    def rotate_key(self, ttl_seconds: int = 600) -> Dict[str, Any]:
        """Generate a new X25519 keypair inside TDX RAM while keeping the previous key in Dual-Key Overlap."""
        with self._lock:
            self._seq += 1
            prefix = "kbs-gcp" if ARCH_MODE == "kbs_cluster" else "node-gcp"
            new_kid = f"{prefix}-k-{self._seq:02d}"
            sk_new, pk_new = generate_x25519_keypair()
            now = int(time.time())

            old_kid = self._active_key_id or None
            self._key_ring[new_kid] = sk_new
            self._active_key_id = new_kid
            self._active_pk = pk_new
            self._issued_at = now - 5
            self._expires_at = now + ttl_seconds

            # Keep at most 2 keys (active + previous) for Dual-Key Overlap; zeroize older ones
            for kid in list(self._key_ring.keys()):
                if kid not in (new_kid, old_kid):
                    buf = self._key_ring.pop(kid)
                    zeroize(buf)
                    self.zeroized_secrets_count += 1

            print(
                f"[TEE-KEY] Rotated key -> active={new_kid}, active_ring={list(self._key_ring.keys())}",
                flush=True,
            )
            return {
                "active_key_id": new_kid,
                "previous_key_id": old_kid,
                "key_ring_ids": list(self._key_ring.keys()),
            }

    def get_active_key_info(self) -> tuple[str, bytes, int, int]:
        with self._lock:
            return self._active_key_id, self._active_pk, self._issued_at, self._expires_at

    def snapshot_sk(self, key_id: str) -> Optional[bytearray]:
        with self._lock:
            ref = self._key_ring.get(key_id)
            return bytearray(ref) if ref is not None else None

    def active_key_ids(self) -> List[str]:
        with self._lock:
            return list(self._key_ring.keys())


state = CloudTeeState()
app = FastAPI(title="Even AI Glasses Privacy Demo (GCP Intel TDX Confidential Space)")


@app.on_event("startup")
def on_startup():
    print(f"=== Even Privacy Demo starting inside GCP TDX (ARCH_MODE={ARCH_MODE}) ===", flush=True)
    if os.path.exists(TEE_SOCKET_PATH):
        try:
            kid, pk_raw, _, exp = state.get_active_key_info()
            binding = compute_gcp_key_binding_nonce(pk_raw, None, exp)
            token = fetch_gcp_tdx_token(ATTEST_AUDIENCE, [binding])
            parts = token.split(".")
            padded = parts[1] + "=" * (-len(parts[1]) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            print(
                f"[OK] Real GCP TDX Attestation ready! key_id={kid} "
                f"hwmodel={claims.get('hwmodel')} dbgstat={claims.get('dbgstat')} "
                f"image_digest={claims.get('submods', {}).get('container', {}).get('image_digest')}",
                flush=True,
            )
        except Exception as exc:
            print(f"[WARN] Startup TDX self-check error: {exc}", flush=True)
    else:
        print(f"[WARN] {TEE_SOCKET_PATH} not found (running outside Confidential Space)", flush=True)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "arch_mode": ARCH_MODE,
        "tee_socket_present": os.path.exists(TEE_SOCKET_PATH),
        "active_key_ids": state.active_key_ids(),
        "handled_requests": state.handled_requests,
        "zeroized_secrets_count": state.zeroized_secrets_count,
    }


@app.get("/v1/attestation")
def get_attestation(nonce: Optional[str] = Query(default=None)):
    """
    Returns TEE X25519 public key + real Google Cloud Attestation OIDC JWT
    whose `eat_nonce` cryptographically binds `pk_tee` (and client `nonce` in single_node mode).
    """
    kid, pk_raw, issued_at, expires_at = state.get_active_key_info()
    client_nonce_raw = base64.b64decode(nonce) if nonce else None
    binding_nonce = compute_gcp_key_binding_nonce(
        pk_tee_raw=pk_raw,
        client_nonce_raw=client_nonce_raw,
        expires_at=expires_at if ARCH_MODE == "kbs_cluster" else None,
    )
    try:
        attestation_jwt = fetch_gcp_tdx_token(ATTEST_AUDIENCE, [binding_nonce])
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to fetch GCP TDX token: {exc}")

    return {
        "version": "1.0",
        "mode": ARCH_MODE,
        "audience": ATTEST_AUDIENCE,
        "tee_key": TeeKey(
            key_id=kid,
            pk_tee=base64.b64encode(pk_raw).decode("ascii"),
            issued_at=issued_at,
            expires_at=expires_at,
        ).model_dump(),
        "nonce": nonce,
        "binding_nonce": binding_nonce,
        "gcp_attestation_jwt": attestation_jwt,
    }


@app.post("/v1/voice", response_model=EncryptedVoiceResponse)
def process_encrypted_voice(
    envelope: EncryptedVoiceEnvelope,
    request: Request,
    x_key_id: str = Header(..., alias="X-Key-ID"),
    x_privacy_pass_token: Optional[str] = Header(default=None, alias="X-Privacy-Pass-Token"),
):
    # Enforce zero plaintext token in HTTP headers
    if "authorization" in {k.lower() for k in request.headers.keys()}:
        raise HTTPException(status_code=400, detail="Plaintext Authorization header forbidden")

    sk_copy = state.snapshot_sk(x_key_id)
    if sk_copy is None:
        raise HTTPException(status_code=400, detail=f"Unknown or evicted key_id={x_key_id}")

    pt_buf: Optional[bytearray] = None
    mk_user_buf: Optional[bytearray] = None
    try:
        # 1. Decrypt HPKE payload strictly inside Intel TDX encrypted RAM
        pt_buf, resp_key = hpke_open(
            sk_copy,
            base64.b64decode(envelope.enc),
            base64.b64decode(envelope.ciphertext),
            aad=envelope.aad.encode("utf-8"),
        )
        payload = HpkePlaintextPayload(**json.loads(pt_buf.decode("utf-8")))
        mk_user_buf = bytearray(base64.b64decode(payload.mk_user))

        # 2. Fetch ciphertext history from SQLite DB & temporarily unwrap inside TDX RAM
        user_id_hash = derive_opaque_user_id(payload.account_token)
        records = state.db.list_memories(user_id_hash)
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
                    continue

        # 3. Simulated ASR + LLM response inside TEE
        if decrypted_history:
            reply_text = (
                f"[GCP-TDX-TEE] 已结合 {len(decrypted_history)} 条历史记忆"
                f"（最近：{decrypted_history[-1]}）回复：{payload.audio_text}"
            )
        else:
            reply_text = f"[GCP-TDX-TEE] 已在 Intel TDX 机密内存中收到并记住：{payload.audio_text}"

        # 4. Envelope-encrypt new memory with fresh CSPRNG DEK_new & store in SQLite DB
        ct_mem, mem_nonce, wrapped_dek, dek_nonce = envelope_encrypt_memory(
            f"用户记录：{payload.audio_text}", mk_user_buf
        )
        saved = state.db.insert_memory(
            user_id_hash=user_id_hash,
            ciphertext_mem=ct_mem,
            mem_nonce=mem_nonce,
            wrapped_dek=wrapped_dek,
            dek_nonce=dek_nonce,
        )

        # 5. Encrypt response back to Phone SDK using HPKE response_key
        resp_plain = json.dumps(
            {
                "reply": reply_text,
                "memory_id": saved.memory_id,
                "history_count": len(decrypted_history),
                "session_id": payload.session_id,
                "privacy_pass_seen": bool(x_privacy_pass_token),
            },
            ensure_ascii=False,
        ).encode("utf-8")
        r_nonce, r_ct = encrypt_response(resp_key, resp_plain, aad=b"even-voice-response")
        state.handled_requests += 1

        print(
            f"[TEE-VOICE] Processed encrypted request key_id={x_key_id} "
            f"memory_id={saved.memory_id} history_count={len(decrypted_history)} (plaintext zeroized)",
            flush=True,
        )
        return EncryptedVoiceResponse(
            nonce=r_nonce,
            ciphertext=r_ct,
            handled_by_node="gcp-tdx-worker-1",
            used_key_id=x_key_id,
        )
    finally:
        zeroize(sk_copy)
        if pt_buf is not None:
            zeroize(pt_buf)
            state.zeroized_secrets_count += 1
        if mk_user_buf is not None:
            zeroize(mk_user_buf)
            state.zeroized_secrets_count += 1


@app.delete("/v1/memories/{memory_id}/shred")
def shred_memory(memory_id: str):
    """Crypto-shredding: destroy wrapped_dek while leaving ciphertext_mem intact."""
    ok = state.db.shred_memory(memory_id)
    if not ok:
        raise HTTPException(status_code=404, detail="memory not found")
    print(f"[TEE-SHRED] Crypto-shredded wrapped_dek for memory_id={memory_id}", flush=True)
    return {"memory_id": memory_id, "shredded": True}


@app.post("/admin/rotate-key")
def admin_rotate_key():
    """Observability endpoint: trigger live Dual-Key Overlap rotation inside GCP TDX."""
    return state.rotate_key(ttl_seconds=600)


@app.get("/admin/db-dump")
def admin_db_dump():
    """Observability endpoint: inspect raw ciphertext records stored in SQLite (zero plaintext)."""
    rows = state.db._conn.execute("SELECT * FROM user_memories ORDER BY created_at ASC").fetchall()
    return {"record_count": len(rows), "records": [dict(r) for r in rows]}
