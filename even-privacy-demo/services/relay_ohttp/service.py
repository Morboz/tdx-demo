from __future__ import annotations

from typing import Dict, List, Optional

from proto.schemas import AttestationBundle, EncryptedVoiceEnvelope, EncryptedVoiceResponse
from services.ingress_lb.service import IngressLBService

IP_IDENTIFYING_HEADERS = {
    "x-forwarded-for",
    "x-real-ip",
    "client-ip",
    "true-client-ip",
    "forwarded",
}


class OhttpRelayService:
    """
    Simulated Third-Party OHTTP Relay:
      - Explicitly strips client IP headers (X-Forwarded-For, X-Real-IP, Client-IP, etc.)
        before forwarding requests to the Ingress LB.
      - Blindly passes through inner HPKE ciphertext without any ability to decrypt it.
      - Enforces that no plaintext Authorization/account_token header is sent outside HPKE.
    """

    def __init__(self, ingress_lb: IngressLBService) -> None:
        self._ingress = ingress_lb
        self.relayed_requests: List[Dict[str, object]] = []

    def relay_attestation(
        self,
        nonce_b64: Optional[str] = None,
        node_id: Optional[str] = None,
    ) -> AttestationBundle:
        return self._ingress.get_attestation(nonce_b64=nonce_b64, node_id=node_id)

    def relay_voice(
        self,
        incoming_headers: Dict[str, str],
        envelope: EncryptedVoiceEnvelope,
        client_ip: str = "203.0.113.42",
    ) -> EncryptedVoiceResponse:
        # Zero-trust guard: reject if plaintext account token was accidentally placed in headers
        lower_keys = {k.lower() for k in incoming_headers}
        if "authorization" in lower_keys or "x-account-token" in lower_keys:
            raise ValueError("OHTTP Relay Policy Violation: plaintext user token forbidden in HTTP headers")

        # Strip all IP-identifying headers before forwarding to Ingress LB
        stripped_headers = {
            k: v for k, v in incoming_headers.items() if k.lower() not in IP_IDENTIFYING_HEADERS
        }

        self.relayed_requests.append(
            {
                "original_client_ip": client_ip,
                "forwarded_headers": dict(stripped_headers),
                "ciphertext_preview": envelope.ciphertext[:24] + "...",
            }
        )
        return self._ingress.forward_voice(headers=stripped_headers, envelope=envelope)
