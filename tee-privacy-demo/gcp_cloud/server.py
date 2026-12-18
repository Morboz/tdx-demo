from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from fastapi import FastAPI, Header, HTTPException, Query, Request

from crypto_core.envelope import derive_opaque_user_id, envelope_decrypt_memory, envelope_encrypt_memory
from crypto_core.hpke import (
    encrypt_response,
    generate_x25519_keypair,
    hpke_open,
    zeroize,
)
from gcp_cloud.confidential_llm import (
    GpuCcStatus,
    LlamaCppConfidentialLlmEngine,
    MockConfidentialLlmEngine,
    probe_gpu_cc_status,
)
from gcp_cloud.encrypted_rag import (
    RetrievedMemory,
    pack_memory_with_embedding,
    rank_decrypted_memories,
    unpack_memory_with_embedding,
)
from gcp_cloud.model_vault import AttestedModelLoader, LoadedModelHandle
from proto.schemas import (
    EncryptedVoiceEnvelope,
    EncryptedVoiceResponse,
    HpkePlaintextPayload,
    HpkeShredPayload,
    TeeKey,
)
from services.untrusted_db.service import UntrustedCiphertextDB

TEE_SOCKET_PATH = "/run/container_launcher/teeserver.sock"
ATTEST_AUDIENCE = os.environ.get("ATTEST_AUDIENCE", "https://even-privacy-demo.local")
ARCH_MODE = os.environ.get("ARCH_MODE", "single_node")  # single_node (Phase 1 default) or kbs_cluster
NODE_ID = os.environ.get("NODE_ID") or socket.gethostname()
DB_BACKEND = os.environ.get("DB_BACKEND", "sqlite")  # deploy_gcp.sh explicitly sets DB_BACKEND=firestore on GCP
DB_PATH = os.environ.get("DB_PATH", "/tmp/untrusted_memories.sqlite")
GCP_PROJECT = os.environ.get("GCP_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT") or None
FIRESTORE_COLLECTION = os.environ.get("FIRESTORE_COLLECTION", "even_untrusted_memories")
KBS_FIRESTORE_COLLECTION = os.environ.get("KBS_FIRESTORE_COLLECTION", "even_kbs_cluster_keys")
KMS_KEY_NAME = os.environ.get("KMS_KEY_NAME", "").strip()
KMS_WIF_AUDIENCE = os.environ.get("KMS_WIF_AUDIENCE", "").strip()
ENABLE_ADMIN_ENDPOINTS = os.environ.get("ENABLE_ADMIN_ENDPOINTS", "false").lower() == "true"
KEY_ROTATION_INTERVAL_SEC = int(os.environ.get("KEY_ROTATION_INTERVAL_SEC", "300"))
KEY_TTL_SEC = int(os.environ.get("KEY_TTL_SEC", "600"))

# Phase 4: Confidential LLM + Encrypted Model Vault + In-TEE Vector RAG
LLM_BACKEND = os.environ.get("LLM_BACKEND", "mock").strip().lower()
MODEL_MANIFEST_URI = os.environ.get("MODEL_MANIFEST_URI", "").strip()
EXPECTED_MODEL_SHA256 = os.environ.get("EXPECTED_MODEL_SHA256", "").strip()
RAG_TOP_K = int(os.environ.get("RAG_TOP_K", "3"))
REQUIRE_GPU_CC = os.environ.get("REQUIRE_GPU_CC", "false").lower() == "true"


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


def _build_db(backend: str) -> Any:
    if backend == "firestore":
        from gcp_cloud.firestore_db import FirestoreCiphertextDB

        return FirestoreCiphertextDB(
            project_id=GCP_PROJECT,
            collection_name=FIRESTORE_COLLECTION,
        )
    if backend == "sqlite":
        return UntrustedCiphertextDB(db_path=DB_PATH)
    raise ValueError(f"Unsupported DB_BACKEND={backend!r} (expected 'firestore' or 'sqlite')")


def _build_kbs_manager(arch_mode: str) -> Any:
    if arch_mode != "kbs_cluster" or not KMS_KEY_NAME or not KMS_WIF_AUDIENCE:
        return None
    from gcp_cloud.kms_kbs import (
        FirestoreClusterKeyStore,
        GcpAttestedKmsCipher,
        KbsClusterKeyManager,
    )

    kms = GcpAttestedKmsCipher(
        kms_key_name=KMS_KEY_NAME,
        wif_audience=KMS_WIF_AUDIENCE,
    )
    store = FirestoreClusterKeyStore(
        project_id=GCP_PROJECT,
        collection_name=KBS_FIRESTORE_COLLECTION,
    )
    return KbsClusterKeyManager(kms=kms, store=store)


def _build_llm_engine(
    llm_backend: str,
    model_manifest_uri: str,
    expected_model_sha256: str,
    require_gpu_cc: bool,
    gpu_cc_probe: Callable[[], GpuCcStatus],
    model_kms: Any = None,
) -> Any:
    gpu_status = gpu_cc_probe()
    if require_gpu_cc and gpu_status.cc_mode != "ON":
        raise RuntimeError(
            f"Fail-Closed (GPU CC): REQUIRE_GPU_CC=true but GPU CC mode is {gpu_status.cc_mode!r} "
            f"(gpu={gpu_status.gpu_name})"
        )

    model_handle: Optional[LoadedModelHandle] = None
    if model_manifest_uri:
        if not expected_model_sha256:
            raise RuntimeError(
                "Fail-Closed (Model Vault): EXPECTED_MODEL_SHA256 is required when MODEL_MANIFEST_URI is set"
            )
        kms = model_kms
        if kms is None:
            if not KMS_KEY_NAME or not KMS_WIF_AUDIENCE:
                raise RuntimeError(
                    "Fail-Closed (Model Vault): KMS_KEY_NAME and KMS_WIF_AUDIENCE are required to unwrap DEK_model"
                )
            from gcp_cloud.kms_kbs import GcpAttestedKmsCipher

            kms = GcpAttestedKmsCipher(
                kms_key_name=KMS_KEY_NAME,
                wif_audience=KMS_WIF_AUDIENCE,
            )
        loader = AttestedModelLoader(kms=kms)
        model_handle = loader.load_verified_model(
            manifest_uri=model_manifest_uri,
            expected_sha256=expected_model_sha256,
        )
        print(
            f"[TEE-MODEL] Loaded KMS-attested model into RAM tmpfs: "
            f"model_id={model_handle.model_id} bytes={model_handle.decrypted_bytes} "
            f"sha256={model_handle.plaintext_sha256[:16]}... ram_backed={model_handle.ram_backed}",
            flush=True,
        )

    if llm_backend == "llama_cpp":
        if model_handle is None:
            raise RuntimeError(
                "Fail-Closed (LLM): LLM_BACKEND=llama_cpp requires MODEL_MANIFEST_URI + EXPECTED_MODEL_SHA256"
            )
        return LlamaCppConfidentialLlmEngine(model_handle=model_handle, gpu_cc_status=gpu_status)
    if llm_backend == "mock":
        return MockConfidentialLlmEngine(gpu_cc_status=gpu_status, model_handle=model_handle)
    raise ValueError(f"Unsupported LLM_BACKEND={llm_backend!r} (expected 'mock' or 'llama_cpp')")


class CloudTeeState:
    def __init__(
        self,
        arch_mode: str = ARCH_MODE,
        db_backend: str = DB_BACKEND,
        token_fetcher: Callable[[str, List[str]], str] = fetch_gcp_tdx_token,
        db_override: Any = None,
        node_id: Optional[str] = None,
        kbs_manager: Any = None,
        llm_engine: Any = None,
        llm_backend: str = LLM_BACKEND,
        model_manifest_uri: str = MODEL_MANIFEST_URI,
        expected_model_sha256: str = EXPECTED_MODEL_SHA256,
        rag_top_k: int = RAG_TOP_K,
        require_gpu_cc: bool = REQUIRE_GPU_CC,
        gpu_cc_probe: Callable[[], GpuCcStatus] = probe_gpu_cc_status,
        model_kms: Any = None,
    ) -> None:
        self._lock = threading.RLock()
        self.arch_mode = arch_mode
        self.node_id = node_id or NODE_ID
        self.db_backend = db_backend
        self.rag_top_k = rag_top_k
        self._token_fetcher = token_fetcher
        self._kbs_manager = kbs_manager if kbs_manager is not None else _build_kbs_manager(arch_mode)
        self._seq = 0
        self._key_ring: Dict[str, bytearray] = {}
        self._active_key_id: str = ""
        self._active_pk: bytes = b""
        self._issued_at: int = 0
        self._expires_at: int = 0
        # Cached bundle for kbs_cluster mode (no per-request client nonce)
        self._cached_cluster_bundle: Optional[Dict[str, Any]] = None
        self._cached_bundle_key_id: str = ""
        self._cached_bundle_fetched_at: int = 0

        self.llm_engine = (
            llm_engine
            if llm_engine is not None
            else _build_llm_engine(
                llm_backend=llm_backend,
                model_manifest_uri=model_manifest_uri,
                expected_model_sha256=expected_model_sha256,
                require_gpu_cc=require_gpu_cc,
                gpu_cc_probe=gpu_cc_probe,
                model_kms=model_kms,
            )
        )
        self.db = db_override if db_override is not None else _build_db(db_backend)

        # Whitelisted observability counters (strictly metadata, zero user plaintext)
        self.handled_requests: int = 0
        self.ephemeral_requests: int = 0
        self.memory_requests: int = 0
        self.rag_retrievals_count: int = 0
        self.shredded_count: int = 0
        self.zeroized_secrets_count: int = 0
        self._stop_event = threading.Event()
        self._rotator_thread: Optional[threading.Thread] = None

        if self._kbs_manager is not None:
            self.sync_cluster_keyring(bootstrap=True, ttl_seconds=KEY_TTL_SEC)
        else:
            self.rotate_key(ttl_seconds=KEY_TTL_SEC)

    def _apply_keyring(
        self,
        seq: int,
        active_kid: str,
        active_pk: bytes,
        issued_at: int,
        expires_at: int,
        new_ring: Dict[str, bytearray],
    ) -> None:
        """Replace in-RAM keyring and zeroize any evicted private key buffers."""
        with self._lock:
            old_ring = self._key_ring
            self._seq = seq
            self._key_ring = new_ring
            self._active_key_id = active_kid
            self._active_pk = active_pk
            self._issued_at = issued_at
            self._expires_at = expires_at
            self._cached_cluster_bundle = None
            self._cached_bundle_key_id = ""
            for old_kid, buf in old_ring.items():
                if old_kid not in new_ring or new_ring[old_kid] is not buf:
                    zeroize(buf)
                    self.zeroized_secrets_count += 1

    def sync_cluster_keyring(self, bootstrap: bool = False, ttl_seconds: int = KEY_TTL_SEC) -> bool:
        """Sync (or bootstrap) shared KMS-wrapped SK_cluster keyring into TDX RAM."""
        if self._kbs_manager is None:
            return False
        res = (
            self._kbs_manager.bootstrap_or_sync(ttl_seconds=ttl_seconds)
            if bootstrap
            else self._kbs_manager.sync_from_store()
        )
        if res is None:
            return False
        seq, active_kid, active_pk, issued_at, expires_at, ring = res
        self._apply_keyring(seq, active_kid, active_pk, issued_at, expires_at, ring)
        print(
            f"[TEE-KBS][{self.node_id}] Synced KMS-attested cluster keyring -> "
            f"active={active_kid}, ring={list(ring.keys())}",
            flush=True,
        )
        return True

    def rotate_key(self, ttl_seconds: int = KEY_TTL_SEC) -> Dict[str, Any]:
        """Generate a new X25519 keypair inside TDX RAM while keeping the previous key in Dual-Key Overlap."""
        with self._lock:
            old_kid = self._active_key_id or None
            if self._kbs_manager is not None:
                seq, new_kid, pk_new, issued_at, expires_at, ring = self._kbs_manager.rotate(
                    ttl_seconds=ttl_seconds
                )
                self._apply_keyring(seq, new_kid, pk_new, issued_at, expires_at, ring)
                print(
                    f"[TEE-KBS][{self.node_id}] Rotated KMS-wrapped cluster key -> "
                    f"active={new_kid}, active_ring={list(self._key_ring.keys())}",
                    flush=True,
                )
                return {
                    "active_key_id": new_kid,
                    "previous_key_id": old_kid,
                    "key_ring_ids": list(self._key_ring.keys()),
                }

            self._seq += 1
            prefix = "kbs-gcp" if self.arch_mode == "kbs_cluster" else "node-gcp"
            new_kid = f"{prefix}-k-{self._seq:02d}"
            sk_new, pk_new = generate_x25519_keypair()
            now = int(time.time())

            self._key_ring[new_kid] = sk_new
            self._active_key_id = new_kid
            self._active_pk = pk_new
            self._issued_at = now - 5
            self._expires_at = now + ttl_seconds
            # Invalidate cached cluster bundle so next fetch signs the new key
            self._cached_cluster_bundle = None
            self._cached_bundle_key_id = ""

            # Keep at most 2 keys (active + previous) for Dual-Key Overlap; zeroize older ones
            for kid in list(self._key_ring.keys()):
                if kid not in (new_kid, old_kid):
                    buf = self._key_ring.pop(kid)
                    zeroize(buf)
                    self.zeroized_secrets_count += 1

            print(
                f"[TEE-KEY][{self.node_id}] Rotated key -> active={new_kid}, active_ring={list(self._key_ring.keys())}",
                flush=True,
            )
            return {
                "active_key_id": new_kid,
                "previous_key_id": old_kid,
                "key_ring_ids": list(self._key_ring.keys()),
            }

    def start_background_rotation(self, interval_sec: int = KEY_ROTATION_INTERVAL_SEC) -> None:
        if interval_sec <= 0:
            return
        if self._rotator_thread and self._rotator_thread.is_alive():
            return
        self._stop_event.clear()

        def _loop():
            while not self._stop_event.wait(interval_sec):
                self.rotate_key(ttl_seconds=KEY_TTL_SEC)

        self._rotator_thread = threading.Thread(target=_loop, daemon=True)
        self._rotator_thread.start()

    def stop_background_rotation(self) -> None:
        self._stop_event.set()

    def close(self) -> None:
        """Stop background rotation and zero-wipe decrypted RAM tmpfs model weights."""
        self.stop_background_rotation()
        if self.llm_engine is not None:
            self.llm_engine.close()

    def get_active_key_info(self) -> tuple[str, bytes, int, int]:
        with self._lock:
            return self._active_key_id, self._active_pk, self._issued_at, self._expires_at

    def get_attestation_bundle(self, audience: str, nonce_b64: Optional[str]) -> Dict[str, Any]:
        kid, pk_raw, issued_at, expires_at = self.get_active_key_info()
        now = int(time.time())

        if self.arch_mode == "kbs_cluster":
            # Mode B: global cacheable bundle with NO per-request client nonce
            with self._lock:
                if (
                    self._cached_cluster_bundle is not None
                    and self._cached_bundle_key_id == kid
                    and now < expires_at - 30
                ):
                    return dict(self._cached_cluster_bundle, cached=True)

            binding_nonce = compute_gcp_key_binding_nonce(
                pk_tee_raw=pk_raw,
                client_nonce_raw=None,
                expires_at=expires_at,
            )
            attestation_jwt = self._token_fetcher(audience, [binding_nonce])
            bundle = {
                "version": "1.0",
                "mode": "kbs_cluster",
                "audience": audience,
                "tee_key": TeeKey(
                    key_id=kid,
                    pk_tee=base64.b64encode(pk_raw).decode("ascii"),
                    issued_at=issued_at,
                    expires_at=expires_at,
                ).model_dump(),
                "nonce": None,
                "binding_nonce": binding_nonce,
                "gcp_attestation_jwt": attestation_jwt,
                "cached": False,
            }
            with self._lock:
                self._cached_cluster_bundle = bundle
                self._cached_bundle_key_id = kid
                self._cached_bundle_fetched_at = now
            return bundle

        # Mode A (single_node): fresh per-request attestation binding client_nonce
        if not nonce_b64:
            raise HTTPException(
                status_code=400,
                detail="single_node mode requires a base64 `nonce` query parameter for replay protection",
            )
        try:
            client_nonce_raw = base64.b64decode(nonce_b64, validate=True)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid base64 nonce: {exc}")
        if len(client_nonce_raw) < 16:
            raise HTTPException(status_code=400, detail="Client nonce must be at least 16 bytes")

        binding_nonce = compute_gcp_key_binding_nonce(
            pk_tee_raw=pk_raw,
            client_nonce_raw=client_nonce_raw,
            expires_at=None,
        )
        attestation_jwt = self._token_fetcher(audience, [binding_nonce])
        return {
            "version": "1.0",
            "mode": "single_node",
            "audience": audience,
            "tee_key": TeeKey(
                key_id=kid,
                pk_tee=base64.b64encode(pk_raw).decode("ascii"),
                issued_at=issued_at,
                expires_at=expires_at,
            ).model_dump(),
            "nonce": nonce_b64,
            "binding_nonce": binding_nonce,
            "gcp_attestation_jwt": attestation_jwt,
            "cached": False,
        }

    def snapshot_sk(self, key_id: str) -> Optional[bytearray]:
        with self._lock:
            ref = self._key_ring.get(key_id)
            if ref is not None:
                return bytearray(ref)
        # Lazy sync from KMS-backed cluster store in case a peer worker rotated the cluster key
        if self._kbs_manager is not None and self.sync_cluster_keyring(bootstrap=False):
            with self._lock:
                ref = self._key_ring.get(key_id)
                return bytearray(ref) if ref is not None else None
        return None

    def active_key_ids(self) -> List[str]:
        with self._lock:
            return list(self._key_ring.keys())


def create_app(
    tee_state: Optional[CloudTeeState] = None,
    enable_admin_endpoints: bool = ENABLE_ADMIN_ENDPOINTS,
    audience: str = ATTEST_AUDIENCE,
    start_rotator: bool = True,
) -> FastAPI:
    state = tee_state if tee_state is not None else CloudTeeState()
    application = FastAPI(title="Even AI Glasses Privacy Demo (GCP Intel TDX Confidential Space)")

    @application.on_event("startup")
    def on_startup():
        print(
            f"=== Even Privacy Demo starting (ARCH_MODE={state.arch_mode}, "
            f"DB_BACKEND={state.db_backend}, LLM={state.llm_engine.backend_name}, "
            f"GPU_CC={state.llm_engine.gpu_cc_status.cc_mode}, ADMIN={enable_admin_endpoints}) ===",
            flush=True,
        )
        if start_rotator:
            state.start_background_rotation()
        if os.path.exists(TEE_SOCKET_PATH):
            try:
                kid, pk_raw, _, exp = state.get_active_key_info()
                binding = compute_gcp_key_binding_nonce(pk_raw, None, exp)
                token = state._token_fetcher(audience, [binding])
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

    @application.on_event("shutdown")
    def on_shutdown():
        state.close()

    @application.get("/health")
    def health():
        return {
            "status": "ok",
            "node_id": state.node_id,
            "arch_mode": state.arch_mode,
            "kms_attested": state._kbs_manager is not None,
            "db_backend": state.db_backend,
            "llm_backend": state.llm_engine.backend_name,
            "model_id": state.llm_engine.model_id,
            "model_sha256": state.llm_engine.model_sha256,
            "gpu_cc_mode": state.llm_engine.gpu_cc_status.cc_mode,
            "gpu_name": state.llm_engine.gpu_cc_status.gpu_name,
            "rag_top_k": state.rag_top_k,
            "admin_endpoints_enabled": enable_admin_endpoints,
            "tee_socket_present": os.path.exists(TEE_SOCKET_PATH),
            "active_key_ids": state.active_key_ids(),
        }

    @application.get("/v1/metrics")
    def whitelisted_metrics():
        """Whitelisted observability metrics (Section 4.4: strictly metadata, zero user text)."""
        return {
            "node_id": state.node_id,
            "arch_mode": state.arch_mode,
            "kms_attested": state._kbs_manager is not None,
            "db_backend": state.db_backend,
            "llm_backend": state.llm_engine.backend_name,
            "model_id": state.llm_engine.model_id,
            "gpu_cc_mode": state.llm_engine.gpu_cc_status.cc_mode,
            "handled_requests": state.handled_requests,
            "ephemeral_requests": state.ephemeral_requests,
            "memory_requests": state.memory_requests,
            "rag_retrievals_count": state.rag_retrievals_count,
            "shredded_count": state.shredded_count,
            "zeroized_secrets_count": state.zeroized_secrets_count,
            "active_key_count": len(state.active_key_ids()),
        }

    @application.get("/v1/attestation")
    def get_attestation(nonce: Optional[str] = Query(default=None)):
        try:
            return state.get_attestation_bundle(audience=audience, nonce_b64=nonce)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Failed to fetch GCP TDX token: {exc}")

    @application.post("/v1/voice", response_model=EncryptedVoiceResponse)
    def process_encrypted_voice(
        envelope: EncryptedVoiceEnvelope,
        request: Request,
        x_key_id: str = Header(..., alias="X-Key-ID"),
        x_privacy_pass_token: Optional[str] = Header(default=None, alias="X-Privacy-Pass-Token"),
    ):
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

            decrypted_candidates: List[Tuple[str, str, List[float]]] = []
            rag_hits: List[RetrievedMemory] = []
            saved_memory_id: Optional[str] = None
            memory_mode = "ephemeral"

            # 2. On-demand MK_user: decrypt ciphertext memories + embeddings strictly inside TDX RAM
            if payload.mk_user:
                memory_mode = "persistent_envelope"
                mk_user_buf = bytearray(base64.b64decode(payload.mk_user))
                user_id_hash = derive_opaque_user_id(payload.account_token)
                records = state.db.list_memories(user_id_hash)
                for rec in records:
                    if rec.wrapped_dek and rec.dek_nonce:
                        try:
                            raw_pt = envelope_decrypt_memory(
                                rec.ciphertext_mem,
                                rec.mem_nonce,
                                rec.wrapped_dek,
                                rec.dek_nonce,
                                mk_user_buf,
                            )
                            mem_text, mem_emb = unpack_memory_with_embedding(raw_pt)
                            decrypted_candidates.append((rec.memory_id, mem_text, mem_emb))
                        except Exception:
                            continue

                # In-TEE Encrypted Vector RAG: cosine similarity Top-K retrieval
                rag_hits = rank_decrypted_memories(
                    query_text=payload.audio_text,
                    candidates=decrypted_candidates,
                    top_k=state.rag_top_k,
                )
                if rag_hits:
                    state.rag_retrievals_count += 1

                inf = state.llm_engine.generate(
                    user_query=payload.audio_text,
                    rag_hits=rag_hits,
                    memory_mode=memory_mode,
                )

                # Pack text + dense vector together inside the per-memory DEK AES-256-GCM envelope
                packed_memory = pack_memory_with_embedding(f"用户记录：{payload.audio_text}")
                ct_mem, mem_nonce, wrapped_dek, dek_nonce = envelope_encrypt_memory(
                    packed_memory, mk_user_buf
                )
                saved = state.db.insert_memory(
                    user_id_hash=user_id_hash,
                    ciphertext_mem=ct_mem,
                    mem_nonce=mem_nonce,
                    wrapped_dek=wrapped_dek,
                    dek_nonce=dek_nonce,
                )
                saved_memory_id = saved.memory_id
                state.memory_requests += 1
            else:
                # Stateless ephemeral mode: MK_user never left Phone Secure Enclave
                inf = state.llm_engine.generate(
                    user_query=payload.audio_text,
                    rag_hits=[],
                    memory_mode=memory_mode,
                )
                state.ephemeral_requests += 1

            # 3. Encrypt response back to Phone SDK using HPKE response_key
            resp_plain = json.dumps(
                {
                    "reply": inf.reply_text,
                    "memory_id": saved_memory_id,
                    "memory_mode": memory_mode,
                    "history_count": len(decrypted_candidates),
                    "rag_hits_count": len(rag_hits),
                    "rag_top_score": rag_hits[0].score if rag_hits else 0.0,
                    "llm_backend": inf.llm_backend,
                    "model_id": inf.model_id,
                    "model_sha256": inf.model_sha256,
                    "gpu_cc_mode": inf.gpu_cc_mode,
                    "inference_ms": inf.inference_ms,
                    "session_id": payload.session_id,
                    "privacy_pass_seen": bool(x_privacy_pass_token),
                },
                ensure_ascii=False,
            ).encode("utf-8")
            r_nonce, r_ct = encrypt_response(resp_key, resp_plain, aad=b"even-voice-response")
            state.handled_requests += 1

            print(
                f"[TEE-VOICE] key_id={x_key_id} mode={memory_mode} llm={inf.llm_backend} "
                f"gpu_cc={inf.gpu_cc_mode} memory_id={saved_memory_id} "
                f"history={len(decrypted_candidates)} rag_hits={len(rag_hits)} (zeroized)",
                flush=True,
            )
            return EncryptedVoiceResponse(
                nonce=r_nonce,
                ciphertext=r_ct,
                handled_by_node=state.node_id,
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

    @application.post("/v1/memories/shred", response_model=EncryptedVoiceResponse)
    def shred_memory_hpke(
        envelope: EncryptedVoiceEnvelope,
        request: Request,
        x_key_id: str = Header(..., alias="X-Key-ID"),
    ):
        """
        Authenticated HPKE Crypto-shredding:
          - account_token & memory_id travel strictly inside HPKE ciphertext.
          - TEE derives user_id_hash and verifies record ownership before wiping wrapped_dek.
          - Wiping wrapped_dek destroys BOTH memory text and its encrypted semantic vector.
        """
        if "authorization" in {k.lower() for k in request.headers.keys()}:
            raise HTTPException(status_code=400, detail="Plaintext Authorization header forbidden")

        sk_copy = state.snapshot_sk(x_key_id)
        if sk_copy is None:
            raise HTTPException(status_code=400, detail=f"Unknown or evicted key_id={x_key_id}")

        pt_buf: Optional[bytearray] = None
        try:
            pt_buf, resp_key = hpke_open(
                sk_copy,
                base64.b64decode(envelope.enc),
                base64.b64decode(envelope.ciphertext),
                aad=envelope.aad.encode("utf-8"),
            )
            shred_req = HpkeShredPayload(**json.loads(pt_buf.decode("utf-8")))
            user_id_hash = derive_opaque_user_id(shred_req.account_token)
            try:
                ok = state.db.shred_memory(shred_req.memory_id, expected_user_id_hash=user_id_hash)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=str(exc))
            if not ok:
                raise HTTPException(status_code=404, detail="memory not found")

            state.shredded_count += 1
            print(f"[TEE-SHRED] Authenticated crypto-shredded memory_id={shred_req.memory_id}", flush=True)
            resp_plain = json.dumps(
                {"memory_id": shred_req.memory_id, "shredded": True}, ensure_ascii=False
            ).encode("utf-8")
            r_nonce, r_ct = encrypt_response(resp_key, resp_plain, aad=b"even-shred-response")
            return EncryptedVoiceResponse(
                nonce=r_nonce,
                ciphertext=r_ct,
                handled_by_node=state.node_id,
                used_key_id=x_key_id,
            )
        finally:
            zeroize(sk_copy)
            if pt_buf is not None:
                zeroize(pt_buf)
                state.zeroized_secrets_count += 1

    if enable_admin_endpoints:
        @application.post("/admin/rotate-key")
        def admin_rotate_key():
            """Debug-only observability endpoint: trigger Dual-Key Overlap rotation."""
            return state.rotate_key(ttl_seconds=KEY_TTL_SEC)

        @application.get("/admin/db-dump")
        def admin_db_dump():
            """Debug-only observability endpoint: inspect raw ciphertext records (zero plaintext)."""
            rows = state.db.dump_raw_records(limit=50)
            return {"record_count": len(rows), "records": rows}

    return application


app = create_app()
