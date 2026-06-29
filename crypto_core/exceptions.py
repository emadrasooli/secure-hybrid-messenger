"""Exception hierarchy for the cryptographic core.

All errors raised by :mod:`crypto_core` derive from :class:`CryptoError`, so
callers can catch the whole layer with a single ``except``. Errors are kept
deliberately coarse and never embed secret material in their messages.
"""

from __future__ import annotations


class CryptoError(Exception):
    """Base class for every error raised by the crypto core."""


class InvalidKeyError(CryptoError):
    """A key has the wrong length/format, or a DH produced an all-zero output.

    Invariant: raised before any secret is used, so a malformed peer key cannot
    drive the protocol forward.
    """


class SignatureVerificationError(CryptoError):
    """An Ed25519 signature failed to verify (e.g. a forged signed prekey)."""


class DecryptionError(CryptoError):
    """AES-GCM authentication failed.

    Invariant: indistinguishable for a wrong key, a wrong nonce, or tampered
    ciphertext/associated-data — the caller learns only "this did not
    authenticate", never *why*.
    """


class ReplayError(CryptoError):
    """A message number was already accepted on this session (replay)."""


class MaxSkipExceededError(CryptoError):
    """A message would require skipping more than ``MAX_SKIP`` chain keys.

    Bounds the skipped-key cache against memory-exhaustion / replay-cache DoS.
    """


class SessionError(CryptoError):
    """A session operation was attempted in an invalid state."""
