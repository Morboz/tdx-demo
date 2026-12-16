from __future__ import annotations

import itertools
import threading
from typing import Dict, List, Literal, Optional, Tuple

from proto.schemas import AttestationBundle, EncryptedVoiceEnvelope, EncryptedVoiceResponse
from services.kbs_tee.service import KbsTeeService
from services.tier1_worker.service import Tier1WorkerNode


class IngressError(Exception):
    def __init__(self, status_code: int, error_code: str, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.error_code = error_code
        self.detail = detail


class IngressLBService:
    """
    Entrance L7 Gateway / Load Balancer (Untrusted: NEVER sees inner HPKE plaintext):
      - Mode A (single_node):
          * GET /v1/attestation?nonce=...&node_id=... -> forwards to target Worker.
          * POST /v1/voice -> routes strictly by X-Target-Node-ID; if target node is offline,
            returns IngressError(503, "TARGET_NODE_UNAVAILABLE") so client can failover & re-encrypt.
      - Mode B (kbs_cluster):
          * GET /v1/attestation -> serves cached AttestationBundle from KBS CDN (zero nonce).
          * POST /v1/voice -> standard round-robin / stateless load balancing across healthy Tier 1 Workers.
    """

    def __init__(
        self,
        arch_mode: Literal["single_node", "kbs_cluster"],
        workers: List[Tier1WorkerNode],
        kbs_tee: Optional[KbsTeeService] = None,
    ) -> None:
        self.arch_mode = arch_mode
        self._lock = threading.RLock()
        self._workers: Dict[str, Tier1WorkerNode] = {w.node_id: w for w in workers}
        self._kbs_tee = kbs_tee
        self._rr_counter = itertools.count()

        # Audit log of headers seen at LB (to verify zero client IP & zero plaintext token)
        self.observed_headers_log: List[Dict[str, str]] = []

    def add_worker(self, worker: Tier1WorkerNode) -> None:
        """Horizontal scale-out: add a new Tier 1 Worker to the LB pool."""
        with self._lock:
            self._workers[worker.node_id] = worker

    def list_node_ids(self) -> List[str]:
        with self._lock:
            return [nid for nid, w in self._workers.items() if w.alive]

    def get_attestation(self, nonce_b64: Optional[str] = None, node_id: Optional[str] = None) -> AttestationBundle:
        if self.arch_mode == "kbs_cluster":
            if self._kbs_tee is None:
                raise IngressError(500, "KBS_NOT_CONFIGURED", "KBS TEE not configured")
            return self._kbs_tee.get_cdn_attestation_bundle()

        # Mode A: single_node
        if not nonce_b64 or not node_id:
            raise IngressError(400, "MISSING_PARAMS", "single_node mode requires nonce and node_id")
        with self._lock:
            worker = self._workers.get(node_id)
        if worker is None or not worker.alive:
            raise IngressError(503, "TARGET_NODE_UNAVAILABLE", f"Target node {node_id} is unavailable")
        return worker.build_single_node_attestation_bundle(nonce_b64=nonce_b64)

    def forward_voice(
        self,
        headers: Dict[str, str],
        envelope: EncryptedVoiceEnvelope,
    ) -> EncryptedVoiceResponse:
        # Record sanitized headers observed at Ingress LB
        self.observed_headers_log.append(dict(headers))

        key_id = headers.get("X-Key-ID")
        if not key_id:
            raise IngressError(400, "MISSING_KEY_ID", "X-Key-ID header is required")

        if self.arch_mode == "single_node":
            target_id = headers.get("X-Target-Node-ID")
            if not target_id:
                raise IngressError(400, "MISSING_TARGET_NODE", "X-Target-Node-ID is required in single_node mode")
            with self._lock:
                worker = self._workers.get(target_id)
            if worker is None or not worker.alive:
                raise IngressError(
                    503,
                    "TARGET_NODE_UNAVAILABLE",
                    f"Target node {target_id} is offline; client must switch node and re-encrypt HPKE",
                )
            return worker.handle_encrypted_voice(key_id=key_id, envelope=envelope)

        # Mode B: kbs_cluster -> stateless round-robin across healthy Tier 1 Workers
        with self._lock:
            healthy = [w for w in self._workers.values() if w.alive]
        if not healthy:
            raise IngressError(503, "NO_HEALTHY_WORKERS", "No healthy Tier 1 workers available")
        chosen = healthy[next(self._rr_counter) % len(healthy)]
        return chosen.handle_encrypted_voice(key_id=key_id, envelope=envelope)
