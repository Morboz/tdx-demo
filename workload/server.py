from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

TEE_SOCKET_PATH = "/run/container_launcher/teeserver.sock"
DEFAULT_AUDIENCE = os.environ.get("ATTEST_AUDIENCE", "https://tdx-demo.local")
PORT = int(os.environ.get("PORT", "8080"))


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP client over the Confidential Space Launcher Unix domain socket."""

    def __init__(self, socket_path: str, timeout: int = 10):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def fetch_attestation_token(audience: str, nonces: list[str] | None = None) -> str:
    payload: dict = {
        "audience": audience,
        "token_type": "OIDC",
    }
    if nonces:
        payload["nonces"] = nonces

    body = json.dumps(payload).encode("utf-8")
    conn = UnixHTTPConnection(TEE_SOCKET_PATH, timeout=15)
    try:
        conn.request(
            "POST",
            "/v1/token",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        if resp.status != 200:
            raise RuntimeError(f"Launcher returned HTTP {resp.status}: {raw}")
        return raw.strip()
    finally:
        conn.close()


def decode_jwt_payload_unverified(token: str) -> dict:
    """Decode JWT payload for local logging only (not for trust verification)."""
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    padded = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, status: int, data: dict):
        body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "tee_socket_present": os.path.exists(TEE_SOCKET_PATH),
                },
            )
            return

        if parsed.path == "/attest":
            qs = parse_qs(parsed.query)
            nonce = qs.get("nonce", [None])[0]
            nonces = [nonce] if nonce else None

            if nonce and not (10 <= len(nonce.encode("utf-8")) <= 74):
                self._send_json(
                    400,
                    {"error": "nonce length must be between 10 and 74 bytes"},
                )
                return

            try:
                token = fetch_attestation_token(DEFAULT_AUDIENCE, nonces=nonces)
                # 模拟最简单的业务返回 + 绑定当前请求的远程证明令牌
                self._send_json(
                    200,
                    {
                        "message": "Hello from Intel TDX Confidential Space!",
                        "audience": DEFAULT_AUDIENCE,
                        "nonce_echo": nonce,
                        "attestation_token": token,
                    },
                )
            except Exception as exc:
                print(f"[ERROR] Failed to fetch attestation token: {exc}", flush=True)
                self._send_json(500, {"error": str(exc)})
            return

        self._send_json(404, {"error": "Not found. Try GET /health or GET /attest?nonce=..."})

    def log_message(self, format, *args):
        print(f"[HTTP] {self.address_string()} - {format % args}", flush=True)


def startup_self_check():
    print("=== TDX Confidential Space Demo Workload Starting ===", flush=True)
    if not os.path.exists(TEE_SOCKET_PATH):
        print(f"[WARN] {TEE_SOCKET_PATH} not found (are you running outside Confidential Space?)", flush=True)
        return
    try:
        token = fetch_attestation_token(DEFAULT_AUDIENCE, nonces=["startup-self-check-0001"])
        claims = decode_jwt_payload_unverified(token)
        print("[OK] Successfully fetched initial attestation token from Launcher!", flush=True)
        print(f"     hwmodel     = {claims.get('hwmodel')}", flush=True)
        print(f"     swname      = {claims.get('swname')}", flush=True)
        print(f"     swversion   = {claims.get('swversion')}", flush=True)
        print(f"     secboot     = {claims.get('secboot')}", flush=True)
        print(f"     dbgstat     = {claims.get('dbgstat')}", flush=True)
        print(f"     image_digest= {claims.get('submods', {}).get('container', {}).get('image_digest')}", flush=True)
    except Exception as exc:
        print(f"[ERROR] Startup attestation self-check failed: {exc}", flush=True)


if __name__ == "__main__":
    startup_self_check()
    server = HTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[READY] Listening on 0.0.0.0:{PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)
