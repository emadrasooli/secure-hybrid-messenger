"""Tests for identity key pairs, fingerprints, and prekey signing."""

from __future__ import annotations

import dataclasses

import pytest

from crypto_core.exceptions import InvalidKeyError, SignatureVerificationError
from crypto_core.identity import IdentityKeyPair, IdentityPublicKeys
from crypto_core.prekeys import SignedPreKey


def test_generate_produces_distinct_identities() -> None:
    a = IdentityKeyPair.generate()
    b = IdentityKeyPair.generate()
    assert a.dh_private != b.dh_private
    assert a.fingerprint() != b.fingerprint()


def test_private_bytes_round_trip() -> None:
    identity = IdentityKeyPair.generate()
    restored = IdentityKeyPair.from_private_bytes(identity.to_private_bytes())
    assert restored.dh_private == identity.dh_private
    assert restored.dh_public == identity.dh_public
    assert restored.signing_seed == identity.signing_seed
    assert restored.signing_public == identity.signing_public
    assert restored.fingerprint() == identity.fingerprint()


def test_private_bytes_wrong_length_rejected() -> None:
    with pytest.raises(InvalidKeyError):
        IdentityKeyPair.from_private_bytes(b"\x00" * 63)


def test_fingerprint_is_deterministic_and_well_formed() -> None:
    identity = IdentityKeyPair.generate()
    fp = identity.fingerprint()
    assert fp == identity.fingerprint()  # stable
    groups = fp.split(" ")
    assert len(groups) == 16  # 32-byte digest -> 16 groups of 4 hex chars
    for group in groups:
        assert len(group) == 4
        assert group == group.upper()
        int(group, 16)  # valid hex


def test_fingerprint_changes_if_a_key_changes() -> None:
    identity = IdentityKeyPair.generate()
    flipped_dh = bytes([identity.dh_public[0] ^ 0x01]) + identity.dh_public[1:]
    altered = IdentityPublicKeys(
        dh_public=flipped_dh, signing_public=identity.signing_public
    )
    assert altered.fingerprint() != identity.fingerprint()


def test_fingerprint_binds_signing_key_too() -> None:
    identity = IdentityKeyPair.generate()
    flipped_sign = bytes([identity.signing_public[0] ^ 0x01]) + identity.signing_public[1:]
    altered = IdentityPublicKeys(
        dh_public=identity.dh_public, signing_public=flipped_sign
    )
    assert altered.fingerprint() != identity.fingerprint()


def test_repr_does_not_leak_private_keys() -> None:
    identity = IdentityKeyPair.generate()
    text = repr(identity)
    assert identity.dh_private.hex() not in text
    assert identity.signing_seed.hex() not in text


def test_signed_prekey_signature_verifies() -> None:
    identity = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(identity, key_id=7)
    # Reconstruct the bundle's public view and verify the signed prekey.
    from crypto_core.prekeys import PreKeyBundlePublic

    bundle = PreKeyBundlePublic(
        identity_dh_public=identity.dh_public,
        identity_signing_public=identity.signing_public,
        signed_prekey_id=spk.key_id,
        signed_prekey_public=spk.public,
        signed_prekey_signature=spk.signature,
    )
    assert bundle.verify() is None


def test_tampered_signed_prekey_signature_rejected() -> None:
    identity = IdentityKeyPair.generate()
    spk = SignedPreKey.generate(identity, key_id=7)
    bad_sig = bytes([spk.signature[0] ^ 0x01]) + spk.signature[1:]
    tampered = dataclasses.replace(spk, signature=bad_sig)
    from crypto_core.prekeys import PreKeyBundlePublic

    bundle = PreKeyBundlePublic(
        identity_dh_public=identity.dh_public,
        identity_signing_public=identity.signing_public,
        signed_prekey_id=tampered.key_id,
        signed_prekey_public=tampered.public,
        signed_prekey_signature=tampered.signature,
    )
    with pytest.raises(SignatureVerificationError):
        bundle.verify()
