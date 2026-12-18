from __future__ import annotations

import base64
import hashlib
import threading
import time
from typing import Dict, List, Optional, Tuple

from crypto_core.hpke import generate_x25519_keypair, hpke_seal, zeroize
from crypto_core.quote import (
    ChipAuthority,
    compute_report_data_kbs_cluster,
    compute_worker_policy_hash,
    verify_hardware_quote,
)
from proto.schemas import AttestationBundle, Evidence, TeeKey, TransparencyProof
from services.pccs.service import PccsService
from services.tier1_worker.service import Tier1WorkerNode


class KbsTeeService:
    """
    Mode B: Key Broker Service (KBS TEE) with Dual-Key Overlap Rotation:
      - Generates (PK_cluster, SK_cluster) inside KBS TEE memory.
      - Authenticates Tier 1 Workers via Mutual RA-TLS (verifying hardware Quote + image_digest
        against allowed_worker_digests) before injecting SK_cluster.
      - Publishes cacheable AttestationBundle (no nonce, short TTL) to CDN / Ingress LB.
      - Supports Dual-Key Overlap:
          1. Pre-distribute SK_new to all Workers BEFORE publishing PK_new to CDN.
          2. Publish PK_new to CDN.
          3. After grace period, instruct Workers to zeroize & evict SK_old.
      - Supports background rotation thread AND explicit step control for deterministic tests.
    """

    def __init__(
        self,
        mrtd: str,
        rtmr3: str,
        allowed_worker_digests: List[str],
        chip_authority: ChipAuthority,
        pccs: PccsService,
        transparency_proof: TransparencyProof,
        rotation_period_sec: float = 30.0,
        pre_distribute_sec: float = 5.0,
        grace_period_sec: float = 10.0,
        bundle_ttl_sec: int = 600,
    ) -> None:
        self.mrtd = mrtd
        self.rtmr3 = rtmr3
        self.allowed_worker_digests = list(allowed_worker_digests)
        self.worker_policy_hash = compute_worker_policy_hash(self.allowed_worker_digests)
        self._chip_authority = chip_authority
        self._pccs = pccs
        self._transparency_proof = transparency_proof

        self.rotation_period_sec = rotation_period_sec
        self.pre_distribute_sec = pre_distribute_sec
        self.grace_period_sec = grace_period_sec
        self.bundle_ttl_sec = bundle_ttl_sec

        self._lock = threading.RLock()
        self._workers: List[Tier1WorkerNode] = []
        self._key_seq: int = 0

        # Active keys held in KBS TEE for immediate injection into newly scaled-out workers
        self._cluster_keys: Dict[str, bytearray] = {}
        self._active_key_id: Optional[str] = None
        self._previous_key_id: Optional[str] = None
        self._published_bundle: Optional[AttestationBundle] = None

        self._stop_event = threading.Event()
        self._rotator_thread: Optional[threading.Thread] = None
        self.rotation_count: int = 0

        # Bootstrap initial cluster key immediately
        self.rotate_now(evict_previous_immediately=False)

    def _verify_and_push_key(self, worker: Tier1WorkerNode, key_id: str, sk_bytes: bytearray) -> None:
        """Verify Worker's hardware Quote & digest against policy, then HPKE-wrap SK_cluster to Worker."""
        ident = worker.get_ra_identity_for_kbs()
        digest = ident["image_digest"]
        if digest not in self.allowed_worker_digests:
            raise ValueError(f"KBS FAIL: Worker {worker.node_id} digest {digest} not in allowed_worker_digests")

        quote_body = verify_hardware_quote(
            ident["cpu_quote"], ident["collateral"], self._chip_authority.root_ca_pem
        )
        pk_ra_raw = base64.b64decode(ident["pk_ra"])
        expected_rd = hashlib.sha512(pk_ra_raw + digest.encode("utf-8")).digest()
        if base64.b64decode(quote_body["report_data"]) != expected_rd:
            raise ValueError(f"KBS FAIL: Worker {worker.node_id} quote does not bind pk_ra || digest")

        enc, ct, _ = hpke_seal(pk_ra_raw, bytes(sk_bytes), info=b"kbs-to-tier1-sk-cluster")
        worker.receive_cluster_key_over_ra_tls(
            key_id=key_id,
            enc_b64=base64.b64encode(enc).decode("ascii"),
            wrapped_sk_b64=base64.b64encode(ct).decode("ascii"),
        )

    def register_worker(self, worker: Tier1WorkerNode) -> None:
        """
        Attest and onboard a Tier 1 Worker (initial boot OR horizontal scale-out).
        Injects BOTH active and previous (grace-period) cluster keys so the new worker
        immediately decrypts both in-flight and fresh traffic with 0% failure.
        """
        with self._lock:
            for kid, sk_buf in self._cluster_keys.items():
                self._verify_and_push_key(worker, kid, sk_buf)
            if worker not in self._workers:
                self._workers.append(worker)

    def _build_cluster_bundle(self, key_id: str, pk_raw: bytes) -> AttestationBundle:
        now = int(time.time())
        expires_at = now + self.bundle_ttl_sec
        rd = compute_report_data_kbs_cluster(pk_raw, self.worker_policy_hash, expires_at)
        quote_b64 = self._chip_authority.sign_tdx_quote(self.mrtd, self.rtmr3, rd, debug_flag=False)
        return AttestationBundle(
            version="1.0",
            mode="kbs_cluster",
            tee_key=TeeKey(
                key_id=key_id,
                algorithm="HPKE-X25519-HKDF-SHA256-AES256GCM",
                pk_tee=base64.b64encode(pk_raw).decode("ascii"),
                issued_at=now - 5,
                expires_at=expires_at,
            ),
            nonce=None,
            worker_policy_hash=self.worker_policy_hash,
            evidence=Evidence(cpu_tee_type="INTEL_TDX_V4", cpu_quote=quote_b64, gpu_quote=None),
            collateral=self._pccs.get_collateral(),
            transparency_proof=self._transparency_proof,
        )

    def rotate_now(
        self,
        pre_distribute_delay_sec: float = 0.0,
        evict_previous_immediately: bool = False,
    ) -> Tuple[str, Optional[str]]:
        """
        Execute Dual-Key Overlap rotation:
          1. Generate (PK_new, SK_new) and pre-distribute SK_new to all registered Workers.
          2. Optional pre-distribute wait, then atomically publish PK_new Bundle to CDN.
          3. Keep SK_old in key_ring during grace period (or evict later via evict_expired_key).
        Returns (new_key_id, old_key_id).
        """
        with self._lock:
            self._key_seq += 1
            new_key_id = f"kbs-k-20261216-{self._key_seq:02d}"
            sk_new, pk_new = generate_x25519_keypair()
            self._cluster_keys[new_key_id] = sk_new

            # Step 1: Pre-distribute SK_new to all healthy workers BEFORE CDN sees PK_new
            for w in list(self._workers):
                if w.alive:
                    self._verify_and_push_key(w, new_key_id, sk_new)

        if pre_distribute_delay_sec > 0:
            time.sleep(pre_distribute_delay_sec)

        with self._lock:
            old_key_id = self._active_key_id
            # Step 2: Publish new AttestationBundle to CDN cache
            self._published_bundle = self._build_cluster_bundle(new_key_id, pk_new)
            self._previous_key_id = old_key_id
            self._active_key_id = new_key_id
            self.rotation_count += 1

        if evict_previous_immediately and old_key_id:
            self.evict_expired_key(old_key_id)

        return new_key_id, old_key_id

    def evict_expired_key(self, key_id: str) -> None:
        """Step 4: After grace period, zeroize and remove SK_old from KBS and all Workers."""
        with self._lock:
            buf = self._cluster_keys.pop(key_id, None)
            if buf is not None:
                zeroize(buf)
            for w in list(self._workers):
                w.evict_and_zeroize_key(key_id)
            if self._previous_key_id == key_id:
                self._previous_key_id = None

    def get_cdn_attestation_bundle(self) -> AttestationBundle:
        with self._lock:
            assert self._published_bundle is not None
            return self._published_bundle.model_copy(deep=True)

    def start_background_rotation(self) -> None:
        """Start background thread running Dual-Key Overlap rotation every rotation_period_sec."""
        if self._rotator_thread and self._rotator_thread.is_alive():
            return
        self._stop_event.clear()

        def _loop():
            while not self._stop_event.wait(self.rotation_period_sec):
                _, old_kid = self.rotate_now(
                    pre_distribute_delay_sec=min(self.pre_distribute_sec, 0.05),
                    evict_previous_immediately=False,
                )
                if old_kid:
                    # Schedule grace-period eviction without blocking loop
                    t = threading.Timer(self.grace_period_sec, self.evict_expired_key, args=(old_kid,))
                    t.daemon = True
                    t.start()

        self._rotator_thread = threading.Thread(target=_loop, daemon=True)
        self._rotator_thread.start()

    def stop_background_rotation(self) -> None:
        self._stop_event.set()
        if self._rotator_thread:
            self._rotator_thread.join(timeout=2.0)
