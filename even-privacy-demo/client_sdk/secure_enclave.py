from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class PhoneSecureEnclaveSim:
    """
    Simulated Phone Hardware Secure Enclave (SE / StrongBox):
      - KEK_user is permanently locked inside the Secure Enclave and never exported.
      - Stores Wrapped_MK_user on local disk/keychain.
      - Unwraps MK_user into Phone RAM only during an active authorized session.
    """

    def __init__(self) -> None:
        self._kek_user = os.urandom(32)  # Hardware-bound, never leaves Secure Enclave
        mk_user_initial = os.urandom(32)
        self._mk_nonce = os.urandom(12)
        self._wrapped_mk_user = AESGCM(self._kek_user).encrypt(
            self._mk_nonce, mk_user_initial, b"phone-se-mk-user"
        )

    def unwrap_mk_user(self) -> bytearray:
        """Unwrap MK_user into a mutable bytearray (caller MUST zeroize after use)."""
        raw = AESGCM(self._kek_user).decrypt(
            self._mk_nonce, self._wrapped_mk_user, b"phone-se-mk-user"
        )
        return bytearray(raw)
