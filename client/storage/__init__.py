"""Encrypted local storage (SQLCipher with a plain-sqlite + AES-GCM fallback).

See :mod:`client.storage.store` for the :class:`MessageStore` API and
:mod:`client.storage.keyderiv` for the Argon2id passphrase derivation.
"""

from client.storage.store import (
    ContactRecord,
    MessageStore,
    StorageError,
    StoredMessage,
    WrongPassphraseError,
)

__all__ = [
    "MessageStore",
    "ContactRecord",
    "StoredMessage",
    "StorageError",
    "WrongPassphraseError",
]
