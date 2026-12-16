from __future__ import annotations

import os
from typing import Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_core.hpke import zeroize


class EvenG2GlassesSim:
    """
    Simulated Even G2 AI Glasses (BLE 5.4, 4-mic array, ZERO local storage):
      - Captures voice plaintext into an ephemeral RAM buffer.
      - Encrypts over BLE 5.4 paired session key (AES-256-GCM) to the Phone App.
      - Immediately zeroizes and discards local buffer so glasses retain zero user audio.
    """

    def __init__(self, ble_session_key: bytes) -> None:
        if len(ble_session_key) != 32:
            raise ValueError("BLE session key must be 32 bytes")
        self._ble_key = ble_session_key
        self.local_storage: list = []  # Always empty by design

    def capture_and_transmit_over_ble(self, spoken_text: str) -> Dict[str, bytes]:
        buf = bytearray(spoken_text.encode("utf-8"))
        try:
            nonce = os.urandom(12)
            ciphertext = AESGCM(self._ble_key).encrypt(nonce, bytes(buf), b"even-g2-ble-5.4")
            return {"ble_nonce": nonce, "ble_ciphertext": ciphertext}
        finally:
            # Immediately wipe local microphone buffer; nothing persisted on glasses
            zeroize(buf)
