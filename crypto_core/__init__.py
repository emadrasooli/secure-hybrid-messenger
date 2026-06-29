"""Cryptographic core for SecureHybridMessenger.

A self-contained, dependency-light layer (only :mod:`cryptography` and
:mod:`PyNaCl`): no UI, no networking, no filesystem, no Pydantic. Everything here
operates on raw ``bytes`` and small dataclasses so it is unit-testable in
isolation and reusable by every other layer.

Public surface:

* :mod:`~crypto_core.primitives` — X25519, Ed25519, HKDF, HMAC, AES-256-GCM.
* :class:`~crypto_core.identity.IdentityKeyPair` / fingerprints.
* :mod:`~crypto_core.prekeys` — signed and one-time prekeys, prekey bundles.
* :mod:`~crypto_core.x3dh` — X3DH initial key agreement.
* :class:`~crypto_core.session.Session` — encrypted message session.
"""

from crypto_core.exceptions import (
    CryptoError,
    DecryptionError,
    InvalidKeyError,
    MaxSkipExceededError,
    ReplayError,
    SessionError,
    SignatureVerificationError,
)
from crypto_core.identity import IdentityKeyPair, IdentityPublicKeys
from crypto_core.prekeys import (
    OneTimePreKey,
    PreKeyBundlePublic,
    SignedPreKey,
    generate_one_time_prekeys,
)
from crypto_core.session import EncryptedMessage, Session
from crypto_core.x3dh import (
    X3DHInitiationResult,
    X3DHResponseResult,
    x3dh_initiate,
    x3dh_respond,
)

__all__ = [
    # exceptions
    "CryptoError",
    "DecryptionError",
    "InvalidKeyError",
    "MaxSkipExceededError",
    "ReplayError",
    "SessionError",
    "SignatureVerificationError",
    # identity
    "IdentityKeyPair",
    "IdentityPublicKeys",
    # prekeys
    "OneTimePreKey",
    "PreKeyBundlePublic",
    "SignedPreKey",
    "generate_one_time_prekeys",
    # x3dh
    "X3DHInitiationResult",
    "X3DHResponseResult",
    "x3dh_initiate",
    "x3dh_respond",
    # session
    "EncryptedMessage",
    "Session",
]
