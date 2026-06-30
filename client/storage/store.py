"""Encrypted-at-rest local store for identity, prekeys, sessions, contacts, messages.

Two backends, chosen automatically (SPEC: SQLCipher with a documented fallback):

* **SQLCipher** (``sqlcipher3``) when importable — the whole database file is
  encrypted with ``db_key``.
* **plain ``sqlite3`` fallback** otherwise — the database file is *not* encrypted,
  but every sensitive value (identity/prekey/session blobs, message text) is sealed
  with AES-256-GCM under ``blob_key`` before it is written.

Sensitive values are AES-GCM-sealed in **both** backends, so secrets are protected
even in the fallback; under SQLCipher that is defence-in-depth. Public-but-not-secret
data (contact ids, public keys, fingerprints, verified flags) is stored in plain
columns. Keys come from the passphrase via :mod:`client.storage.keyderiv`; the
passphrase itself is never stored.

A wrong passphrase is detected uniformly: SQLCipher fails to open an existing
encrypted file, and the fallback fails to unseal a stored verifier token.
"""

from __future__ import annotations

import logging
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from client.storage.keyderiv import derive_master_key, derive_storage_keys, generate_salt
from crypto_core import primitives
from crypto_core.exceptions import DecryptionError
from crypto_core.identity import IdentityKeyPair
from crypto_core.prekeys import OneTimePreKey, SignedPreKey
from crypto_core.session import Session

logger = logging.getLogger(__name__)

_SCHEMA_VERSION = 1
_VERIFIER_PLAINTEXT = b"SecureHybridMessenger:storage-verifier:v1"
_NONCE_LEN = primitives.NONCE_LEN


class StorageError(Exception):
    """Base class for storage-layer errors."""


class WrongPassphraseError(StorageError):
    """The passphrase did not unlock the store (or the file is corrupt)."""


@dataclass
class ContactRecord:
    """A persisted contact: public keys + TOFU trust state."""

    user_id: str
    dh_public: bytes | None
    signing_public: bytes | None
    fingerprint: str | None
    verified: bool
    fingerprint_changed: bool


@dataclass
class StoredMessage:
    """A persisted chat message (already-decrypted plaintext)."""

    peer_id: str
    direction: str
    text: str
    timestamp: float


def _open_connection(
    db_path: Path, db_key: bytes, *, force_fallback: bool
) -> tuple[Any, bool]:
    """Open the DB; return ``(connection, encrypted_backend)``.

    Tries SQLCipher first (unless ``force_fallback``); raises
    :class:`WrongPassphraseError` if an existing encrypted file does not open with
    ``db_key``. Falls back to plain ``sqlite3`` if SQLCipher is unavailable.
    """
    if not force_fallback:
        try:
            import sqlcipher3
        except (ImportError, OSError):
            # Not installed, or its native library failed to load (e.g. a packaged
            # build without the extension) — degrade to the documented fallback.
            logger.warning("sqlcipher3 unavailable; using plain sqlite3 + AES-GCM fallback")
        else:
            conn: Any = sqlcipher3.connect(str(db_path), check_same_thread=False)
            # Use the derived key directly as a raw key (we run our own Argon2id KDF).
            conn.execute(f"PRAGMA key = \"x'{db_key.hex()}'\"")
            try:
                conn.execute("SELECT count(*) FROM sqlite_master")
            except Exception as exc:  # wrong key on an existing encrypted DB
                conn.close()
                raise WrongPassphraseError("could not open encrypted database") from exc
            return conn, True

    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    return conn, False


class MessageStore:
    """High-level persistence API over the chosen sqlite/SQLCipher backend."""

    def __init__(self, connection: Any, blob_key: bytes, *, encrypted_backend: bool) -> None:
        self._conn = connection
        self._blob_key = blob_key
        self.encrypted_backend = encrypted_backend
        self._initialize()

    @classmethod
    def open_or_create(
        cls, db_path: Path, passphrase: str, *, force_fallback: bool = False
    ) -> "MessageStore":
        """Open (or create) the store at ``db_path`` unlocked by ``passphrase``.

        The non-secret salt lives in a ``<db>.salt`` sidecar so the key can be
        derived before the (possibly encrypted) database is opened.
        """
        db_path = Path(db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        salt_path = db_path.with_name(db_path.name + ".salt")
        if salt_path.exists():
            salt = salt_path.read_bytes()
        else:
            salt = generate_salt()
            salt_path.write_bytes(salt)
            if sys.platform != "win32":
                salt_path.chmod(0o600)
        db_key, blob_key = derive_storage_keys(derive_master_key(passphrase, salt))
        connection, encrypted = _open_connection(
            db_path, db_key, force_fallback=force_fallback
        )
        return cls(connection, blob_key, encrypted_backend=encrypted)

    # ---- sealing (app-level AES-GCM for sensitive values) ---------------- #
    def _seal(self, plaintext: bytes) -> bytes:
        nonce = primitives.random_bytes(_NONCE_LEN)
        return nonce + primitives.aes256gcm_encrypt(self._blob_key, nonce, plaintext)

    def _unseal(self, blob: bytes) -> bytes:
        nonce, ciphertext = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
        return primitives.aes256gcm_decrypt(self._blob_key, nonce, ciphertext)

    # ---- schema + verifier ---------------------------------------------- #
    def _initialize(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB);
            CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY CHECK (id = 1), blob BLOB);
            CREATE TABLE IF NOT EXISTS signed_prekey (key_id INTEGER PRIMARY KEY, blob BLOB);
            CREATE TABLE IF NOT EXISTS one_time_prekey (key_id INTEGER PRIMARY KEY, blob BLOB);
            CREATE TABLE IF NOT EXISTS contacts (
                user_id TEXT PRIMARY KEY,
                dh_public BLOB, signing_public BLOB,
                fingerprint TEXT, verified INTEGER DEFAULT 0,
                fingerprint_changed INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS sessions (user_id TEXT PRIMARY KEY, blob BLOB);
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                peer_id TEXT NOT NULL, direction TEXT NOT NULL,
                ts REAL NOT NULL, content BLOB NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_peer ON messages(peer_id, id);
            """
        )
        verifier = self._get_meta("verifier")
        if verifier is None:
            self._set_meta("verifier", self._seal(_VERIFIER_PLAINTEXT))
            self._set_meta("schema_version", str(_SCHEMA_VERSION).encode("ascii"))
            self._conn.commit()
        else:
            try:
                ok = self._unseal(verifier) == _VERIFIER_PLAINTEXT
            except DecryptionError as exc:
                raise WrongPassphraseError("passphrase did not unlock the store") from exc
            if not ok:
                raise WrongPassphraseError("passphrase did not unlock the store")

    def _get_meta(self, key: str) -> bytes | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return None if row is None else bytes(row[0])

    def _set_meta(self, key: str, value: bytes) -> None:
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    # ---- identity -------------------------------------------------------- #
    def save_identity(self, identity: IdentityKeyPair) -> None:
        self._conn.execute(
            "INSERT INTO identity(id, blob) VALUES(1, ?) "
            "ON CONFLICT(id) DO UPDATE SET blob = excluded.blob",
            (self._seal(identity.to_private_bytes()),),
        )
        self._conn.commit()

    def load_identity(self) -> IdentityKeyPair | None:
        row = self._conn.execute("SELECT blob FROM identity WHERE id = 1").fetchone()
        if row is None:
            return None
        return IdentityKeyPair.from_private_bytes(self._unseal(bytes(row[0])))

    # ---- prekeys --------------------------------------------------------- #
    def save_signed_prekey(self, spk: SignedPreKey) -> None:
        blob = self._seal(spk.private + spk.public + spk.signature)
        self._conn.execute(
            "INSERT INTO signed_prekey(key_id, blob) VALUES(?, ?) "
            "ON CONFLICT(key_id) DO UPDATE SET blob = excluded.blob",
            (spk.key_id, blob),
        )
        self._conn.commit()

    def load_signed_prekey(self) -> SignedPreKey | None:
        row = self._conn.execute(
            "SELECT key_id, blob FROM signed_prekey ORDER BY key_id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        raw = self._unseal(bytes(row[1]))
        return SignedPreKey(
            key_id=int(row[0]), private=raw[:32], public=raw[32:64], signature=raw[64:128]
        )

    def save_one_time_prekeys(self, prekeys: list[OneTimePreKey]) -> None:
        self._conn.executemany(
            "INSERT INTO one_time_prekey(key_id, blob) VALUES(?, ?) "
            "ON CONFLICT(key_id) DO UPDATE SET blob = excluded.blob",
            [(opk.key_id, self._seal(opk.private + opk.public)) for opk in prekeys],
        )
        self._conn.commit()

    def load_one_time_prekeys(self) -> dict[int, OneTimePreKey]:
        result: dict[int, OneTimePreKey] = {}
        for key_id, blob in self._conn.execute(
            "SELECT key_id, blob FROM one_time_prekey"
        ).fetchall():
            raw = self._unseal(bytes(blob))
            result[int(key_id)] = OneTimePreKey(
                key_id=int(key_id), private=raw[:32], public=raw[32:64]
            )
        return result

    def delete_one_time_prekey(self, key_id: int) -> None:
        self._conn.execute("DELETE FROM one_time_prekey WHERE key_id = ?", (key_id,))
        self._conn.commit()

    # ---- contacts -------------------------------------------------------- #
    def upsert_contact(self, contact: ContactRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO contacts(user_id, dh_public, signing_public, fingerprint,
                                 verified, fingerprint_changed)
            VALUES(?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                dh_public = excluded.dh_public,
                signing_public = excluded.signing_public,
                fingerprint = excluded.fingerprint,
                verified = excluded.verified,
                fingerprint_changed = excluded.fingerprint_changed
            """,
            (
                contact.user_id,
                contact.dh_public,
                contact.signing_public,
                contact.fingerprint,
                int(contact.verified),
                int(contact.fingerprint_changed),
            ),
        )
        self._conn.commit()

    def load_contacts(self) -> list[ContactRecord]:
        rows = self._conn.execute(
            "SELECT user_id, dh_public, signing_public, fingerprint, verified, "
            "fingerprint_changed FROM contacts ORDER BY user_id"
        ).fetchall()
        return [
            ContactRecord(
                user_id=row[0],
                dh_public=None if row[1] is None else bytes(row[1]),
                signing_public=None if row[2] is None else bytes(row[2]),
                fingerprint=row[3],
                verified=bool(row[4]),
                fingerprint_changed=bool(row[5]),
            )
            for row in rows
        ]

    # ---- sessions -------------------------------------------------------- #
    def save_session(self, peer_id: str, session: Session) -> None:
        self._conn.execute(
            "INSERT INTO sessions(user_id, blob) VALUES(?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET blob = excluded.blob",
            (peer_id, self._seal(session.serialize())),
        )
        self._conn.commit()

    def load_sessions(self) -> dict[str, Session]:
        result: dict[str, Session] = {}
        for user_id, blob in self._conn.execute(
            "SELECT user_id, blob FROM sessions"
        ).fetchall():
            result[user_id] = Session.deserialize(self._unseal(bytes(blob)))
        return result

    # ---- messages -------------------------------------------------------- #
    def add_message(self, peer_id: str, direction: str, text: str, timestamp: float) -> None:
        self._conn.execute(
            "INSERT INTO messages(peer_id, direction, ts, content) VALUES(?, ?, ?, ?)",
            (peer_id, direction, timestamp, self._seal(text.encode("utf-8"))),
        )
        self._conn.commit()

    def load_messages(self, peer_id: str) -> list[StoredMessage]:
        rows = self._conn.execute(
            "SELECT direction, ts, content FROM messages WHERE peer_id = ? ORDER BY id",
            (peer_id,),
        ).fetchall()
        return [
            StoredMessage(
                peer_id=peer_id,
                direction=row[0],
                text=self._unseal(bytes(row[2])).decode("utf-8"),
                timestamp=float(row[1]),
            )
            for row in rows
        ]

    def close(self) -> None:
        self._conn.close()
