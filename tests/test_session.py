"""Session tests: round-trip, key rotation, ordering, tamper, replay, MAX_SKIP."""

from __future__ import annotations

import dataclasses

import pytest

from crypto_core.exceptions import (
    DecryptionError,
    MaxSkipExceededError,
    ReplayError,
    SessionError,
)
from crypto_core.identity import IdentityKeyPair
from crypto_core.prekeys import OneTimePreKey, PreKeyBundlePublic, SignedPreKey
from crypto_core.session import MAX_SKIP, EncryptedMessage, Session
from crypto_core.x3dh import x3dh_initiate, x3dh_respond


def _establish_sessions() -> tuple[Session, Session]:
    """Run X3DH for a fresh Alice/Bob pair and return (alice_session, bob_session)."""
    alice = IdentityKeyPair.generate()
    bob = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(bob, key_id=1)
    opk = OneTimePreKey.generate(key_id=10)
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
    resp = x3dh_respond(
        bob,
        our_signed_prekey_private=spk.private,
        initiator_identity_dh_public=alice.dh_public,
        initiator_ephemeral_public=init.ephemeral_public,
        our_one_time_prekey_private=opk.private,
    )
    alice_session = Session.from_shared_key(
        init.shared_key, init.associated_data, is_initiator=True
    )
    bob_session = Session.from_shared_key(
        resp.shared_key, resp.associated_data, is_initiator=False
    )
    return alice_session, bob_session


def test_round_trip_both_directions() -> None:
    alice, bob = _establish_sessions()
    msg = bob.decrypt(alice.encrypt(b"hello bob"))
    assert msg == b"hello bob"
    reply = alice.decrypt(bob.encrypt(b"hi alice"))
    assert reply == b"hi alice"


def test_key_rotation_distinct_ciphertexts() -> None:
    alice, bob = _establish_sessions()
    plaintext = b"same plaintext"
    e0 = alice.encrypt(plaintext)
    e1 = alice.encrypt(plaintext)
    # Different message keys (and nonces) -> ciphertext differs and numbers advance.
    assert e0.ciphertext != e1.ciphertext
    assert (e0.message_number, e1.message_number) == (0, 1)
    assert bob.decrypt(e0) == plaintext
    assert bob.decrypt(e1) == plaintext


def test_many_messages_in_order() -> None:
    alice, bob = _establish_sessions()
    for i in range(50):
        assert bob.decrypt(alice.encrypt(f"msg {i}".encode())) == f"msg {i}".encode()


def test_out_of_order_delivery_uses_skipped_cache() -> None:
    alice, bob = _establish_sessions()
    e0 = alice.encrypt(b"zero")
    e1 = alice.encrypt(b"one")
    e2 = alice.encrypt(b"two")
    # Deliver out of order: 2, then 0, then 1.
    assert bob.decrypt(e2) == b"two"
    assert bob.skipped_count == 2  # keys for 0 and 1 cached
    assert bob.decrypt(e0) == b"zero"
    assert bob.decrypt(e1) == b"one"
    assert bob.skipped_count == 0


def test_tamper_detected_on_session_message() -> None:
    alice, bob = _establish_sessions()
    enc = alice.encrypt(b"secret")
    tampered = dataclasses.replace(
        enc, ciphertext=bytes([enc.ciphertext[0] ^ 0x01]) + enc.ciphertext[1:]
    )
    with pytest.raises(DecryptionError):
        bob.decrypt(tampered)


def test_tamper_does_not_consume_chain_state() -> None:
    # A forged envelope must not advance the receive chain: the genuine message
    # for the same number must still decrypt afterwards.
    alice, bob = _establish_sessions()
    enc = alice.encrypt(b"genuine")
    forged = dataclasses.replace(
        enc, ciphertext=bytes([enc.ciphertext[0] ^ 0xFF]) + enc.ciphertext[1:]
    )
    with pytest.raises(DecryptionError):
        bob.decrypt(forged)
    assert bob.decrypt(enc) == b"genuine"


def test_replay_rejected() -> None:
    alice, bob = _establish_sessions()
    enc = alice.encrypt(b"once")
    assert bob.decrypt(enc) == b"once"
    with pytest.raises(ReplayError):
        bob.decrypt(enc)


def test_replay_of_skipped_message_rejected() -> None:
    alice, bob = _establish_sessions()
    e0 = alice.encrypt(b"zero")
    e1 = alice.encrypt(b"one")
    bob.decrypt(e1)  # caches key for 0
    assert bob.decrypt(e0) == b"zero"  # consumes the cached key
    with pytest.raises(ReplayError):
        bob.decrypt(e0)  # second delivery of 0 -> replay


def test_max_skip_exceeded() -> None:
    alice, bob = _establish_sessions()
    far = EncryptedMessage(
        message_number=MAX_SKIP + 5,
        nonce=b"\x00" * 12,
        ciphertext=b"\x00" * 32,
    )
    with pytest.raises(MaxSkipExceededError):
        bob.decrypt(far)


def test_negative_message_number_rejected() -> None:
    alice, bob = _establish_sessions()
    bad = EncryptedMessage(message_number=-1, nonce=b"\x00" * 12, ciphertext=b"\x00" * 32)
    with pytest.raises(SessionError):
        bob.decrypt(bad)


def test_from_shared_key_rejects_wrong_length() -> None:
    with pytest.raises(SessionError):
        Session.from_shared_key(b"\x00" * 31, b"ad", is_initiator=True)


def test_serialize_resumes_conversation() -> None:
    alice, bob = _establish_sessions()
    assert bob.decrypt(alice.encrypt(b"m0")) == b"m0"
    # Simulate an app restart: both sides persist and reload their sessions.
    alice2 = Session.deserialize(alice.serialize())
    bob2 = Session.deserialize(bob.serialize())
    assert bob2.decrypt(alice2.encrypt(b"m1")) == b"m1"
    assert alice2.decrypt(bob2.encrypt(b"r1")) == b"r1"


def test_serialize_preserves_skipped_keys() -> None:
    alice, bob = _establish_sessions()
    e0 = alice.encrypt(b"zero")
    e1 = alice.encrypt(b"one")
    e2 = alice.encrypt(b"two")
    bob.decrypt(e2)  # caches keys for 0 and 1
    assert bob.skipped_count == 2
    restored = Session.deserialize(bob.serialize())
    assert restored.skipped_count == 2
    assert restored.decrypt(e0) == b"zero"
    assert restored.decrypt(e1) == b"one"


def test_serialize_round_trip_is_stable() -> None:
    alice, _bob = _establish_sessions()
    blob = alice.serialize()
    assert Session.deserialize(blob).serialize() == blob


def test_deserialize_rejects_garbage() -> None:
    with pytest.raises(SessionError):
        Session.deserialize(b"not json at all")
    with pytest.raises(SessionError):
        Session.deserialize(b'{"version": 999}')
