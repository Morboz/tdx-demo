#!/usr/bin/env python3
"""
Phase 2: Stateless Third-Party OHTTP Relay (GCP Cloud Run Free Tier Ready).

Privacy & Anonymity Guarantees:
  1. Network-Layer Unlinkability:
     - Strips all client-IP and proxy-identifying headers (X-Forwarded-For, X-Real-IP,
       Forwarded, True-Client-IP, X-Cloud-Trace-Context, User-Agent, Cookie, etc.)
       before forwarding to the upstream Confidential Space Intel TDX VM.
     - Relay sees: client IP + opaque HPKE ciphertext (cannot decrypt).
     - TDX VM sees: Relay egress IP + HPKE plaintext inside TDX RAM (never sees client IP).
  2. Zero-Trust Plaintext Token Guard:
     - Rejects (HTTP 400) any request carrying plaintext `Authorization` or `X-Account-Token`
       headers so user identity strictly stays inside HPKE ciphertext.
  3. Strict Route & Header Allowlist:
     - Only forwards safe privacy-preserving endpoints and headers.
     - Exposes non-PII counters at GET /relay/metrics (zero IP, zero plaintext).
"""

from __future__ import annotations

import os
import threading
from typing import Any, Callable, Dict, List, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request, Response

UPSTREAM_TDX_URL = os.environ.get("UPSTREAM_TDX_URL", "").rstrip("/")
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

# Strict allowlist of request headers forwarded to the upstream TDX VM
ALLOWED_FORWARD_HEADERS = frozenset(
    {
        "content-type",
        "accept",
        "x-key-id",
        "x-privacy-pass-token",
        "x-target-node-id",
    }
)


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
        upstream_url: str,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.upstream_url = upstream_url.rstrip("/")
        self._client = http_client
        self._lock = threading.Lock()
        self.relayed_attestations: int = 0
        self.relayed_voice_requests: int = 0
        self.relayed_shred_requests: int = 0
        self.stripped_ip_header_events: int = 0
        self.rejected_plaintext_auth_count: int = 0
        self.last_forwarded_header_names: List[str] = []

    def get_client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=UPSTREAM_TIMEOUT_SEC)
        return self._client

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

    def record_auth_rejection(self) -> None:
        with self._lock:
            self.rejected_plaintext_auth_count += 1


def create_relay_app(
    upstream_url: Optional[str] = None,
    http_client: Optional[httpx.Client] = None,
) -> FastAPI:
    resolved_upstream = (upstream_url if upstream_url is not None else UPSTREAM_TDX_URL).rstrip("/")
    state = RelayState(upstream_url=resolved_upstream, http_client=http_client)
    application = FastAPI(title="Even Privacy OHTTP Stateless Relay (Cloud Run)")

    def _require_upstream() -> str:
        if not state.upstream_url:
            raise HTTPException(
                status_code=503,
                detail="UPSTREAM_TDX_URL is not configured on OHTTP Relay",
            )
        return state.upstream_url

    def _forward(
        method: str,
        path: str,
        request: Request,
        kind: str,
        body: Optional[bytes] = None,
        params: Optional[Dict[str, str]] = None,
    ) -> Response:
        base = _require_upstream()
        try:
            fwd_headers, stripped = sanitize_outbound_headers(dict(request.headers))
        except HTTPException:
            state.record_auth_rejection()
            raise

        state.record_forward(kind, fwd_headers, stripped)
        try:
            resp = state.get_client().request(
                method=method,
                url=f"{base}{path}",
                headers=fwd_headers,
                params=params,
                content=body,
            )
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Upstream TDX unreachable via Relay: {exc}")

        return Response(
            content=resp.content,
            status_code=resp.status_code,
            media_type=resp.headers.get("content-type", "application/json"),
            headers={"X-OHTTP-Relay-Stripped-Headers": str(len(stripped))},
        )

    @application.get("/relay/health")
    def relay_health():
        return {
            "status": "ok",
            "role": "stateless_ohttp_relay",
            "upstream_configured": bool(state.upstream_url),
        }

    @application.get("/relay/metrics")
    def relay_metrics():
        """Non-PII observability counters (strictly zero client IP, zero plaintext)."""
        return {
            "role": "stateless_ohttp_relay",
            "relayed_attestations": state.relayed_attestations,
            "relayed_voice_requests": state.relayed_voice_requests,
            "relayed_shred_requests": state.relayed_shred_requests,
            "stripped_ip_header_events": state.stripped_ip_header_events,
            "rejected_plaintext_auth_count": state.rejected_plaintext_auth_count,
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
