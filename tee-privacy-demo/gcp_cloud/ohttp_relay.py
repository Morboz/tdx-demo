#!/usr/bin/env python3
"""
Phase 2+3: Stateless Third-Party OHTTP Relay with Multi-Node Round-Robin & Failover
(GCP Cloud Run Free Tier Ready).

Privacy & Anonymity Guarantees:
  1. Network-Layer Unlinkability:
     - Strips all client-IP and proxy-identifying headers (X-Forwarded-For, X-Real-IP,
       Forwarded, True-Client-IP, X-Cloud-Trace-Context, User-Agent, Cookie, etc.)
       before forwarding to upstream Confidential Space Intel TDX VMs.
     - Relay sees: client IP + opaque HPKE ciphertext (cannot decrypt).
     - TDX VM sees: Relay egress IP + HPKE plaintext inside TDX RAM (never sees client IP).
  2. Zero-Trust Plaintext Token Guard:
     - Rejects (HTTP 400) any request carrying plaintext `Authorization` or `X-Account-Token`
       headers so user identity strictly stays inside HPKE ciphertext.
  3. Multi-Node Cluster Load Balancing & Automatic Failover (Phase 3):
     - Supports `UPSTREAM_TDX_URLS` (comma-separated list) or single `UPSTREAM_TDX_URL`.
     - Distributes traffic round-robin across `kbs_cluster` TDX workers and automatically
       fails over to healthy peers on connection error or 502/503/504.
"""

from __future__ import annotations

import os
import threading
from typing import Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

UPSTREAM_TDX_URL = os.environ.get("UPSTREAM_TDX_URL", "").strip()
UPSTREAM_TDX_URLS = os.environ.get("UPSTREAM_TDX_URLS", "").strip()
UPSTREAM_TIMEOUT_SEC = float(os.environ.get("UPSTREAM_TIMEOUT_SEC", "25"))

# Headers that identify client IP, trace lineage, or browser/device fingerprints
STRIPPED_IDENTIFYING_HEADERS = frozenset(
    {
        "x-forwarded-for",
        "x-real-ip",
        "client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "forwarded",
        "via",
        "x-cloud-trace-context",
        "traceparent",
        "tracestate",
        "user-agent",
        "cookie",
        "referer",
        "origin",
    }
)

# Forbidden plaintext identity headers (must remain encrypted inside HPKE)
FORBIDDEN_PLAINTEXT_AUTH_HEADERS = frozenset(
    {
        "authorization",
        "x-account-token",
        "x-user-id",
    }
)

# Strict allowlist of request headers forwarded to upstream TDX VMs
ALLOWED_FORWARD_HEADERS = frozenset(
    {
        "content-type",
        "accept",
        "x-key-id",
        "x-privacy-pass-token",
        "x-target-node-id",
    }
)


def parse_upstream_urls(single_url: str = "", multi_urls: str = "") -> List[str]:
    raw = multi_urls.strip() or single_url.strip()
    if not raw:
        return []
    return [u.strip().rstrip("/") for u in raw.split(",") if u.strip()]


def sanitize_outbound_headers(incoming_headers: Dict[str, str]) -> tuple[Dict[str, str], List[str]]:
    """
    Validate zero-trust header policy and return (sanitized_headers, stripped_header_names).
    Raises HTTPException(400) if any forbidden plaintext auth header is present.
    """
    stripped: List[str] = []
    sanitized: Dict[str, str] = {}

    for raw_k, v in incoming_headers.items():
        lk = raw_k.lower()
        if lk in FORBIDDEN_PLAINTEXT_AUTH_HEADERS:
            raise HTTPException(
                status_code=400,
                detail=f"OHTTP Relay Policy Violation: plaintext header '{raw_k}' forbidden outside HPKE",
            )
        if lk in STRIPPED_IDENTIFYING_HEADERS:
            stripped.append(lk)
            continue
        if lk in ALLOWED_FORWARD_HEADERS:
            sanitized[raw_k] = v

    # Static non-identifying marker proving traffic transited the Relay
    sanitized["X-OHTTP-Relay"] = "even-stateless-relay-v1"
    return sanitized, sorted(set(stripped))


class RelayState:
    def __init__(
        self,
        upstream_urls: List[str],
        http_client: Optional[httpx.Client] = None,
        http_clients: Optional[Dict[str, httpx.Client]] = None,
    ) -> None:
        self.upstream_urls = [u.rstrip("/") for u in upstream_urls if u.strip()]
        self._default_client = http_client
        self._per_upstream_clients: Dict[str, httpx.Client] = {
            k.rstrip("/"): v for k, v in (http_clients or {}).items()
        }
        self._lock = threading.Lock()
        self._rr_index: int = 0
        self.relayed_attestations: int = 0
        self.relayed_voice_requests: int = 0
        self.relayed_shred_requests: int = 0
        self.stripped_ip_header_events: int = 0
        self.rejected_plaintext_auth_count: int = 0
        self.failover_events: int = 0
        self.last_forwarded_header_names: List[str] = []

    def get_client_for(self, upstream_base: str) -> httpx.Client:
        if upstream_base in self._per_upstream_clients:
            return self._per_upstream_clients[upstream_base]
        if self._default_client is None:
            self._default_client = httpx.Client(timeout=UPSTREAM_TIMEOUT_SEC)
        return self._default_client

    def ordered_candidates(self) -> List[str]:
        """Return upstream URLs starting from the next round-robin slot."""
        with self._lock:
            n = len(self.upstream_urls)
            if n == 0:
                return []
            start = self._rr_index % n
            self._rr_index += 1
            return self.upstream_urls[start:] + self.upstream_urls[:start]

    def record_forward(self, kind: str, forwarded_headers: Dict[str, str], stripped_names: List[str]) -> None:
        with self._lock:
            if kind == "attestation":
                self.relayed_attestations += 1
            elif kind == "voice":
                self.relayed_voice_requests += 1
            elif kind == "shred":
                self.relayed_shred_requests += 1
            if stripped_names:
                self.stripped_ip_header_events += 1
            self.last_forwarded_header_names = sorted(k.lower() for k in forwarded_headers.keys())

    def record_failover(self) -> None:
        with self._lock:
            self.failover_events += 1

    def record_auth_rejection(self) -> None:
        with self._lock:
            self.rejected_plaintext_auth_count += 1


def create_relay_app(
    upstream_url: Optional[str] = None,
    upstream_urls: Optional[List[str]] = None,
    http_client: Optional[httpx.Client] = None,
    http_clients: Optional[Dict[str, httpx.Client]] = None,
) -> FastAPI:
    if upstream_urls is not None:
        resolved = [u.rstrip("/") for u in upstream_urls if u.strip()]
    elif upstream_url is not None:
        resolved = parse_upstream_urls(single_url=upstream_url)
    else:
        resolved = parse_upstream_urls(single_url=UPSTREAM_TDX_URL, multi_urls=UPSTREAM_TDX_URLS)

    state = RelayState(upstream_urls=resolved, http_client=http_client, http_clients=http_clients)
    application = FastAPI(title="Even Privacy OHTTP Stateless Relay (Cloud Run)")

    def _forward(
        method: str,
        path: str,
        request: Request,
        kind: str,
        body: Optional[bytes] = None,
        params: Optional[Dict[str, str]] = None,
    ) -> Response:
        candidates = state.ordered_candidates()
        if not candidates:
            raise HTTPException(
                status_code=503,
                detail="UPSTREAM_TDX_URL / UPSTREAM_TDX_URLS is not configured on OHTTP Relay",
            )

        try:
            fwd_headers, stripped = sanitize_outbound_headers(dict(request.headers))
        except HTTPException:
            state.record_auth_rejection()
            raise

        state.record_forward(kind, fwd_headers, stripped)
        last_err: Optional[str] = None

        for idx, base in enumerate(candidates):
            if idx > 0:
                state.record_failover()
            try:
                resp = state.get_client_for(base).request(
                    method=method,
                    url=f"{base}{path}",
                    headers=fwd_headers,
                    params=params,
                    content=body,
                )
                if resp.status_code in (502, 503, 504) and idx + 1 < len(candidates):
                    last_err = f"HTTP {resp.status_code} from {base}"
                    continue
                return Response(
                    content=resp.content,
                    status_code=resp.status_code,
                    media_type=resp.headers.get("content-type", "application/json"),
                    headers={"X-OHTTP-Relay-Stripped-Headers": str(len(stripped))},
                )
            except httpx.HTTPError as exc:
                last_err = str(exc)
                continue

        raise HTTPException(status_code=502, detail=f"All upstream TDX workers unreachable via Relay: {last_err}")

    @application.get("/relay/health")
    def relay_health():
        return {
            "status": "ok",
            "role": "stateless_ohttp_relay",
            "upstream_configured": len(state.upstream_urls) > 0,
            "upstream_count": len(state.upstream_urls),
        }

    @application.get("/relay/metrics")
    def relay_metrics():
        """Non-PII observability counters (strictly zero client IP, zero plaintext)."""
        return {
            "role": "stateless_ohttp_relay",
            "upstream_count": len(state.upstream_urls),
            "relayed_attestations": state.relayed_attestations,
            "relayed_voice_requests": state.relayed_voice_requests,
            "relayed_shred_requests": state.relayed_shred_requests,
            "stripped_ip_header_events": state.stripped_ip_header_events,
            "rejected_plaintext_auth_count": state.rejected_plaintext_auth_count,
            "failover_events": state.failover_events,
            "last_forwarded_header_names": state.last_forwarded_header_names,
        }

    @application.get("/health")
    def proxy_health(request: Request):
        return _forward("GET", "/health", request, kind="health")

    @application.get("/v1/metrics")
    def proxy_metrics(request: Request):
        return _forward("GET", "/v1/metrics", request, kind="metrics")

    @application.get("/v1/attestation")
    def proxy_attestation(request: Request):
        params = dict(request.query_params)
        return _forward("GET", "/v1/attestation", request, kind="attestation", params=params)

    @application.post("/v1/voice")
    async def proxy_voice(request: Request):
        raw_body = await request.body()
        return _forward("POST", "/v1/voice", request, kind="voice", body=raw_body)

    @application.post("/v1/memories/shred")
    async def proxy_shred(request: Request):
        raw_body = await request.body()
        return _forward("POST", "/v1/memories/shred", request, kind="shred", body=raw_body)

    return application


app = create_relay_app()
