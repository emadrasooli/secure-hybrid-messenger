"""Tests for the encrypted local store (SQLCipher backend + sqlite/AES-GCM fallback)."""

from __future__ import annotations

from pathlib import Path

import pytest

from client.storage.keyderiv import derive_master_key, derive_storage_keys, generate_salt
from client.storage.store import (
    ContactRecord,
    MessageStore,
    WrongPassphraseError,
)
from crypto_core.identity import IdentityKeyPair
from crypto_core.prekeys import (
    OneTimePreKey,
    PreKeyBundlePublic,
    SignedPreKey,
    generate_one_time_prekeys,
)
from crypto_core.session import Session
from crypto_core.x3dh import x3dh_initiate

# Run every round-trip test against BOTH backends: SQLCipher (False) and the
# plain-sqlite + AES-GCM fallback (True).
BACKENDS = [pytest.param(False, id="sqlcipher"), pytest.param(True, id="fallback")]


def _make_session() -> Session:
    alice = IdentityKeyPair.generate()
    bob = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(bob, key_id=1)
    opk = OneTimePreKey.generate(key_id=2)
    bundle = PreKeyBundlePublic(
        identity_dh_public=bob.dh_public,
        identity_signing_public=bob.signing_public,
        signed_prekey_id=spk.key_id,
        signed_prekey_public=spk.public,
        signed_prekey_signature=spk.signature,
        one_time_prekey_id=opk.key_id,
        one_time_prekey_public=opk.public,
    )
    init = x3dh_initiate(alice, bundle)
    return Session.from_shared_key(init.shared_key, init.associated_data, is_initiator=True)


# --------------------------------------------------------------------------- #
# Key derivation
# --------------------------------------------------------------------------- #
def test_key_derivation_is_deterministic_and_salt_dependent() -> None:
    salt = generate_salt()
    k1 = derive_master_key("hunter2", salt)
    k2 = derive_master_key("hunter2", salt)
    assert k1 == k2 and len(k1) == 32
    assert derive_master_key("hunter2", generate_salt()) != k1  # different salt
    assert derive_master_key("other", salt) != k1               # different passphrase
    db_key, blob_key = derive_storage_keys(k1)
    assert db_key != blob_key and len(db_key) == 32 and len(blob_key) == 32


# --------------------------------------------------------------------------- #
# Round-trips (both backends)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("force_fallback", BACKENDS)
def test_identity_round_trip(tmp_path: Path, force_fallback: bool) -> None:
    store = MessageStore.open_or_create(tmp_path / "db.sqlite", "pw", force_fallback=force_fallback)
    assert store.encrypted_backend is (not force_fallback)
    assert store.load_identity() is None
    identity = IdentityKeyPair.generate()
    store.save_identity(identity)
    loaded = store.load_identity()
    assert loaded is not None
    assert loaded.to_private_bytes() == identity.to_private_bytes()
    assert loaded.fingerprint() == identity.fingerprint()
    store.close()


@pytest.mark.parametrize("force_fallback", BACKENDS)
def test_prekey_round_trip(tmp_path: Path, force_fallback: bool) -> None:
    store = MessageStore.open_or_create(tmp_path / "db.sqlite", "pw", force_fallback=force_fallback)
    identity = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(identity, key_id=5)
    store.save_signed_prekey(spk)
    opks = generate_one_time_prekeys(1, 4)
    store.save_one_time_prekeys(opks)

    loaded_spk = store.load_signed_prekey()
    assert loaded_spk is not None
    assert (loaded_spk.key_id, loaded_spk.private, loaded_spk.public, loaded_spk.signature) == (
        spk.key_id, spk.private, spk.public, spk.signature
    )

    loaded_opks = store.load_one_time_prekeys()
    assert set(loaded_opks) == {o.key_id for o in opks}
    assert loaded_opks[1].private == opks[0].private

    store.delete_one_time_prekey(1)
    assert 1 not in store.load_one_time_prekeys()
    store.close()


@pytest.mark.parametrize("force_fallback", BACKENDS)
def test_contacts_round_trip(tmp_path: Path, force_fallback: bool) -> None:
    store = MessageStore.open_or_create(tmp_path / "db.sqlite", "pw", force_fallback=force_fallback)
    contact = ContactRecord(
        user_id="bob", dh_public=b"\x01" * 32, signing_public=b"\x02" * 32,
        fingerprint="FP-1", verified=True, fingerprint_changed=False,
    )
    store.upsert_contact(contact)
    # Update (verify the upsert path).
    store.upsert_contact(ContactRecord("bob", b"\x01" * 32, b"\x02" * 32, "FP-2", False, True))
    contacts = store.load_contacts()
    assert len(contacts) == 1
    assert contacts[0].fingerprint == "FP-2"
    assert contacts[0].verified is False
    assert contacts[0].fingerprint_changed is True
    store.close()


@pytest.mark.parametrize("force_fallback", BACKENDS)
def test_session_round_trip(tmp_path: Path, force_fallback: bool) -> None:
    store = MessageStore.open_or_create(tmp_path / "db.sqlite", "pw", force_fallback=force_fallback)
    session = _make_session()
    enc = session.encrypt(b"x")  # advance state so counters/skipped are non-trivial
    store.save_session("bob", session)
    loaded = store.load_sessions()
    assert "bob" in loaded
    # Restored session continues the same chain (next message number follows).
    assert loaded["bob"].send_counter == session.send_counter
    assert loaded["bob"].encrypt(b"y").message_number == enc.message_number + 1
    store.close()


@pytest.mark.parametrize("force_fallback", BACKENDS)
def test_messages_round_trip(tmp_path: Path, force_fallback: bool) -> None:
    store = MessageStore.open_or_create(tmp_path / "db.sqlite", "pw", force_fallback=force_fallback)
    store.add_message("bob", "sent", "hello", 1.0)
    store.add_message("bob", "received", "hi", 2.0)
    store.add_message("carol", "sent", "yo", 3.0)
    bob_msgs = store.load_messages("bob")
    assert [(m.direction, m.text, m.timestamp) for m in bob_msgs] == [
        ("sent", "hello", 1.0),
        ("received", "hi", 2.0),
    ]
    assert len(store.load_messages("carol")) == 1
    store.close()


# --------------------------------------------------------------------------- #
# Security properties
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("force_fallback", BACKENDS)
def test_wrong_passphrase_rejected(tmp_path: Path, force_fallback: bool) -> None:
    db = tmp_path / "db.sqlite"
    store = MessageStore.open_or_create(db, "correct horse", force_fallback=force_fallback)
    store.save_identity(IdentityKeyPair.generate())
    store.close()
    with pytest.raises(WrongPassphraseError):
        MessageStore.open_or_create(db, "wrong horse", force_fallback=force_fallback)


def test_fallback_file_has_no_plaintext(tmp_path: Path) -> None:
    db = tmp_path / "db.sqlite"
    store = MessageStore.open_or_create(db, "pw", force_fallback=True)
    secret = "SUPER-SECRET-MESSAGE-BODY-9000"
    store.add_message("bob", "sent", secret, 1.0)
    store.close()
    raw = db.read_bytes()
    assert secret.encode("utf-8") not in raw  # message text is AES-GCM sealed


def test_sqlcipher_file_is_encrypted(tmp_path: Path) -> None:
    db = tmp_path / "db.sqlite"
    store = MessageStore.open_or_create(db, "pw", force_fallback=False)
    if not store.encrypted_backend:
        store.close()
        pytest.skip("sqlcipher3 not available on this platform")
    store.add_message("bob", "sent", "PLAINTEXT-XYZ", 1.0)
    store.close()
    head = db.read_bytes()[:16]
    assert not head.startswith(b"SQLite format 3")  # whole DB is encrypted
    assert b"PLAINTEXT-XYZ" not in db.read_bytes()


def test_correct_passphrase_reopens(tmp_path: Path) -> None:
    db = tmp_path / "db.sqlite"
    identity = IdentityKeyPair.generate()
    store = MessageStore.open_or_create(db, "pw")
    store.save_identity(identity)
    store.close()
    reopened = MessageStore.open_or_create(db, "pw")
    loaded = reopened.load_identity()
    assert loaded is not None and loaded.fingerprint() == identity.fingerprint()
    reopened.close()
