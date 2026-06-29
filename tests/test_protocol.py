"""Wire-protocol tests: base64<->bytes JSON round-trips and schema validation.

Also an integration check that an :class:`EncryptedEnvelope` survives a JSON
round-trip and still decrypts through a real session — i.e. the wire layer
preserves the crypto bytes exactly.
"""

from __future__ import annotations

import pytest
from pydantic import TypeAdapter, ValidationError

from crypto_core.identity import IdentityKeyPair
from crypto_core.prekeys import OneTimePreKey, PreKeyBundlePublic, SignedPreKey
from crypto_core.session import EncryptedMessage, Session
from crypto_core.x3dh import x3dh_initiate, x3dh_respond
from shared.protocol import (
    PROTOCOL_VERSION,
    ControlMessage,
    EncryptedEnvelope,
    PreKeyBundle,
    SendMessageRequest,
)


def test_prekey_bundle_json_round_trip() -> None:
    identity = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(identity, key_id=3)
    bundle = PreKeyBundle(
        user_id="alice",
        identity_key=identity.dh_public,
        signing_key=identity.signing_public,
        signed_prekey_id=spk.key_id,
        signed_prekey=spk.public,
        signed_prekey_signature=spk.signature,
        one_time_prekey_id=42,
        one_time_prekey=OneTimePreKey.generate(key_id=42).public,
    )
    restored = PreKeyBundle.model_validate_json(bundle.model_dump_json())
    assert restored == bundle
    assert restored.version == PROTOCOL_VERSION
    # bytes survive the base64 hop exactly
    assert restored.identity_key == identity.dh_public
    assert restored.signed_prekey_signature == spk.signature


def test_prekey_bundle_wrong_key_length_rejected() -> None:
    identity = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(identity, key_id=1)
    with pytest.raises(ValidationError):
        PreKeyBundle(
            user_id="alice",
            identity_key=b"too-short",  # not 32 bytes
            signing_key=identity.signing_public,
            signed_prekey_id=spk.key_id,
            signed_prekey=spk.public,
            signed_prekey_signature=spk.signature,
        )


def test_unknown_field_forbidden() -> None:
    with pytest.raises(ValidationError):
        EncryptedEnvelope.model_validate(
            {
                "sender_id": "a",
                "recipient_id": "b",
                "message_number": 0,
                "nonce": "AAAAAAAAAAAAAAAA",  # 12 bytes base64
                "ciphertext": "AAAAAAAAAAAAAAAAAAAAAA==",  # 16 bytes base64
                "surprise": "nope",
            }
        )


def test_envelope_json_round_trip_decrypts() -> None:
    alice, bob = _establish_sessions()
    enc = alice.encrypt(b"over the wire")
    envelope = EncryptedEnvelope(
        sender_id="alice",
        recipient_id="bob",
        message_number=enc.message_number,
        nonce=enc.nonce,
        ciphertext=enc.ciphertext,
    )
    wire = envelope.model_dump_json()
    parsed = EncryptedEnvelope.model_validate_json(wire)
    reconstructed = EncryptedMessage(
        message_number=parsed.message_number,
        nonce=parsed.nonce,
        ciphertext=parsed.ciphertext,
    )
    assert bob.decrypt(reconstructed) == b"over the wire"


def test_control_message_discriminated_union() -> None:
    envelope = EncryptedEnvelope(
        sender_id="a",
        recipient_id="b",
        message_number=0,
        nonce=b"\x00" * 12,
        ciphertext=b"\x00" * 16,
    )
    request = SendMessageRequest(recipient_id="b", payload=envelope)
    adapter: TypeAdapter[ControlMessage] = TypeAdapter(ControlMessage)
    parsed = adapter.validate_json(request.model_dump_json())
    assert isinstance(parsed, SendMessageRequest)
    assert parsed.payload.type == "envelope"
    assert parsed.recipient_id == "b"


def _establish_sessions() -> tuple[Session, Session]:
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
    resp = x3dh_respond(
        bob,
        our_signed_prekey_private=spk.private,
        initiator_identity_dh_public=alice.dh_public,
        initiator_ephemeral_public=init.ephemeral_public,
        our_one_time_prekey_private=opk.private,
    )
    return (
        Session.from_shared_key(init.shared_key, init.associated_data, is_initiator=True),
        Session.from_shared_key(resp.shared_key, resp.associated_data, is_initiator=False),
    )
