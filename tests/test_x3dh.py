"""X3DH handshake tests: Alice and Bob derive an identical shared secret.

Covers the OPK and no-OPK paths, the associated-data agreement, and rejection of
a forged signed prekey.
"""

from __future__ import annotations

import dataclasses

import pytest

from crypto_core.exceptions import SignatureVerificationError
from crypto_core.identity import IdentityKeyPair
from crypto_core.prekeys import OneTimePreKey, PreKeyBundlePublic, SignedPreKey
from crypto_core.x3dh import x3dh_initiate, x3dh_respond


def _bob_with_bundle(
    *, include_opk: bool
) -> tuple[IdentityKeyPair, SignedPreKey, OneTimePreKey | None, PreKeyBundlePublic]:
    """Build Bob's identity, signed prekey, optional OPK, and his public bundle."""
    bob = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(bob, key_id=1)
    opk = OneTimePreKey.generate(key_id=100) if include_opk else None
    bundle = PreKeyBundlePublic(
        identity_dh_public=bob.dh_public,
        identity_signing_public=bob.signing_public,
        signed_prekey_id=spk.key_id,
        signed_prekey_public=spk.public,
        signed_prekey_signature=spk.signature,
        one_time_prekey_id=opk.key_id if opk else None,
        one_time_prekey_public=opk.public if opk else None,
    )
    return bob, spk, opk, bundle


def test_x3dh_shared_secret_matches_with_one_time_prekey() -> None:
    alice = IdentityKeyPair.generate()
    bob, spk, opk, bundle = _bob_with_bundle(include_opk=True)
    assert opk is not None

    init = x3dh_initiate(alice, bundle)
    resp = x3dh_respond(
        bob,
        our_signed_prekey_private=spk.private,
        initiator_identity_dh_public=alice.dh_public,
        initiator_ephemeral_public=init.ephemeral_public,
        our_one_time_prekey_private=opk.private,
    )

    assert init.shared_key == resp.shared_key
    assert init.associated_data == resp.associated_data
    assert init.used_one_time_prekey_id == opk.key_id
    assert init.used_signed_prekey_id == spk.key_id
    assert len(init.shared_key) == 32


def test_x3dh_shared_secret_matches_without_one_time_prekey() -> None:
    alice = IdentityKeyPair.generate()
    bob, spk, _opk, bundle = _bob_with_bundle(include_opk=False)

    init = x3dh_initiate(alice, bundle)
    resp = x3dh_respond(
        bob,
        our_signed_prekey_private=spk.private,
        initiator_identity_dh_public=alice.dh_public,
        initiator_ephemeral_public=init.ephemeral_public,
        our_one_time_prekey_private=None,
    )

    assert init.shared_key == resp.shared_key
    assert init.associated_data == resp.associated_data
    assert init.used_one_time_prekey_id is None


def test_x3dh_distinct_sessions_differ() -> None:
    alice = IdentityKeyPair.generate()
    _bob, _spk, _opk, bundle = _bob_with_bundle(include_opk=True)
    first = x3dh_initiate(alice, bundle)
    second = x3dh_initiate(alice, bundle)
    # Fresh ephemeral each time -> different shared secret and ephemeral key.
    assert first.shared_key != second.shared_key
    assert first.ephemeral_public != second.ephemeral_public


def test_x3dh_initiate_rejects_forged_signed_prekey() -> None:
    alice = IdentityKeyPair.generate()
    _bob, _spk, _opk, bundle = _bob_with_bundle(include_opk=True)
    bad_sig = bytes([bundle.signed_prekey_signature[0] ^ 0x01]) + (
        bundle.signed_prekey_signature[1:]
    )
    forged = dataclasses.replace(bundle, signed_prekey_signature=bad_sig)
    with pytest.raises(SignatureVerificationError):
        x3dh_initiate(alice, forged)


def test_x3dh_wrong_responder_keys_break_agreement() -> None:
    # If Bob uses the wrong signed-prekey private (e.g. a key-substitution by a
    # malicious server that Alice did not catch), the secrets must NOT match.
    alice = IdentityKeyPair.generate()
    bob, _spk, opk, bundle = _bob_with_bundle(include_opk=True)
    assert opk is not None
    wrong_spk = SignedPreKey.generate(bob, key_id=999)

    init = x3dh_initiate(alice, bundle)
    resp = x3dh_respond(
        bob,
        our_signed_prekey_private=wrong_spk.private,  # mismatched
        initiator_identity_dh_public=alice.dh_public,
        initiator_ephemeral_public=init.ephemeral_public,
        our_one_time_prekey_private=opk.private,
    )
    assert init.shared_key != resp.shared_key
