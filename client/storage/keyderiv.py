"""Derive the local-storage keys from a user passphrase (Argon2id + HKDF).

A single Argon2id pass turns the passphrase + a per-store random salt into a
master key; HKDF then splits that into two purpose-separated subkeys:

* ``db_key``   — the raw key handed to SQLCipher (``PRAGMA key``) when available.
* ``blob_key`` — the AES-256-GCM key used to seal sensitive column values at the
  application layer (this is what protects secrets in the plain-``sqlite3``
  fallback, and adds defence-in-depth under SQLCipher).

The salt is **not** secret and is stored beside the database; the passphrase is
never stored. This module performs no I/O.
"""

from __future__ import annotations

from argon2.low_level import Type, hash_secret_raw

from crypto_core import primitives

#: Length of the per-store Argon2id salt.
SALT_LEN: int = 16

# Argon2id work factors. Moderate defaults (well above interactive-login minimums
# while staying CI-friendly); tune up for production. ``Type.ID`` selects Argon2id.
_ARGON2_TIME_COST = 3
_ARGON2_MEMORY_COST_KIB = 32 * 1024  # 32 MiB
_ARGON2_PARALLELISM = 2
_MASTER_KEY_LEN = 32

_HKDF_SALT = b"\x00" * primitives.HASH_LEN
_DB_KEY_INFO = b"SecureHybridMessenger:storage:db-key:v1"
_BLOB_KEY_INFO = b"SecureHybridMessenger:storage:blob-key:v1"


def generate_salt() -> bytes:
    """Return a fresh random storage salt (store it beside the database)."""
    return primitives.random_bytes(SALT_LEN)


def derive_master_key(passphrase: str, salt: bytes) -> bytes:
    """Derive the 32-byte master key from ``passphrase`` and ``salt`` via Argon2id.

    Invariant: this is the only place the passphrase is used; its output is
    high-entropy regardless of passphrase strength up to Argon2id's guarantees.
    """
    if len(salt) != SALT_LEN:
        raise ValueError(f"salt must be {SALT_LEN} bytes")
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=_ARGON2_TIME_COST,
        memory_cost=_ARGON2_MEMORY_COST_KIB,
        parallelism=_ARGON2_PARALLELISM,
        hash_len=_MASTER_KEY_LEN,
        type=Type.ID,
    )


def derive_storage_keys(master_key: bytes) -> tuple[bytes, bytes]:
    """Split the master key into ``(db_key, blob_key)`` via HKDF-SHA256.

    Purpose separation: the two subkeys are independent, so the SQLCipher key and
    the app-level AES-GCM key never coincide.
    """
    db_key = primitives.hkdf_sha256(
        master_key, length=32, salt=_HKDF_SALT, info=_DB_KEY_INFO
    )
    blob_key = primitives.hkdf_sha256(
        master_key, length=32, salt=_HKDF_SALT, info=_BLOB_KEY_INFO
    )
    return db_key, blob_key
