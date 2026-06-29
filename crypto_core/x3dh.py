"""X3DH — Extended Triple Diffie-Hellman initial key agreement (SPEC §6).

Two parties derive an identical 32-byte shared secret ``SK`` and associated data
``AD`` without an online round trip: the initiator uses prekeys the responder
published in advance. ``SK`` then seeds the message session (:mod:`crypto_core.session`).

Pure functions: no I/O, no networking. The networking layer supplies the decoded
key material and ships the resulting public values to the peer.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from crypto_core import primitives
from crypto_core.identity import IdentityKeyPair
from crypto_core.prekeys import PreKeyBundlePublic

# Curve25519 domain-separation prefix for the KDF input (SPEC §6.1, step 4).
_F = b"\xff" * primitives.KEY_LEN
# HKDF salt (all-zero, hash length) and app-specific info for SK derivation.
_X3DH_SALT = b"\x00" * primitives.HASH_LEN
_X3DH_INFO = b"SecureHybridMessenger:X3DH:v1"


def _associated_data(initiator_dh_public: bytes, responder_dh_public: bytes) -> bytes:
    """Build ``AD = LP(IK_A_dh) || LP(IK_B_dh)`` — identical for both parties."""
    return primitives.length_prefix(initiator_dh_public) + primitives.length_prefix(
        responder_dh_public
    )


def _derive_shared_key(key_material: bytes) -> bytes:
    """HKDF the concatenated DH outputs into the 32-byte session secret ``SK``."""
    return primitives.hkdf_sha256(
        key_material, length=primitives.KEY_LEN, salt=_X3DH_SALT, info=_X3DH_INFO
    )


@dataclass(frozen=True)
class X3DHInitiationResult:
    """What the initiator (Alice) gets: the secret plus the values to send to Bob."""

    shared_key: bytes = field(repr=False)
    associated_data: bytes
    ephemeral_public: bytes
    used_signed_prekey_id: int
    used_one_time_prekey_id: int | None


@dataclass(frozen=True)
class X3DHResponseResult:
    """What the responder (Bob) gets: the matching secret and associated data."""

    shared_key: bytes = field(repr=False)
    associated_data: bytes


def x3dh_initiate(
    our_identity: IdentityKeyPair,
    their_bundle: PreKeyBundlePublic,
) -> X3DHInitiationResult:
    """Run X3DH as the initiator against ``their_bundle`` (SPEC §6.1).

    Invariant: the bundle's signed-prekey signature is verified *before* any DH
    is computed; a forged bundle raises ``SignatureVerificationError`` and no
    shared key is produced. DH4 (the one-time-prekey term) is included only when
    the bundle carried a one-time prekey.
    """
    their_bundle.verify()

    ephemeral_private, ephemeral_public = primitives.generate_x25519_keypair()

    dh1 = primitives.x25519_dh(our_identity.dh_private, their_bundle.signed_prekey_public)
    dh2 = primitives.x25519_dh(ephemeral_private, their_bundle.identity_dh_public)
    dh3 = primitives.x25519_dh(ephemeral_private, their_bundle.signed_prekey_public)
    key_material = _F + dh1 + dh2 + dh3

    used_opk_id = their_bundle.one_time_prekey_id
    if their_bundle.one_time_prekey_public is not None:
        dh4 = primitives.x25519_dh(
            ephemeral_private, their_bundle.one_time_prekey_public
        )
        key_material += dh4

    shared_key = _derive_shared_key(key_material)
    associated_data = _associated_data(
        our_identity.dh_public, their_bundle.identity_dh_public
    )
    # NOTE: Python `bytes` are immutable and cannot be securely zeroed here; the
    # ephemeral private key and DH outputs go out of scope and are GC-eligible.
    # `# TODO: secure wipe` would require bytearray + sodium_memzero.
    return X3DHInitiationResult(
        shared_key=shared_key,
        associated_data=associated_data,
        ephemeral_public=ephemeral_public,
        used_signed_prekey_id=their_bundle.signed_prekey_id,
        used_one_time_prekey_id=used_opk_id,
    )


def x3dh_respond(
    our_identity: IdentityKeyPair,
    our_signed_prekey_private: bytes,
    initiator_identity_dh_public: bytes,
    initiator_ephemeral_public: bytes,
    our_one_time_prekey_private: bytes | None = None,
) -> X3DHResponseResult:
    """Run X3DH as the responder (SPEC §6.2), reproducing the initiator's ``SK``.

    Invariant: ``our_one_time_prekey_private`` MUST be provided iff the initiator
    used a one-time prekey (i.e. iff the initiator's ``InitialMessage`` carried a
    ``one_time_prekey_id``); otherwise DH4 is omitted and the derived key would
    not match. The caller looks the private keys up from the keystore by id.
    """
    dh1 = primitives.x25519_dh(our_signed_prekey_private, initiator_identity_dh_public)
    dh2 = primitives.x25519_dh(our_identity.dh_private, initiator_ephemeral_public)
    dh3 = primitives.x25519_dh(our_signed_prekey_private, initiator_ephemeral_public)
    key_material = _F + dh1 + dh2 + dh3

    if our_one_time_prekey_private is not None:
        dh4 = primitives.x25519_dh(
            our_one_time_prekey_private, initiator_ephemeral_public
        )
        key_material += dh4

    shared_key = _derive_shared_key(key_material)
    associated_data = _associated_data(
        initiator_identity_dh_public, our_identity.dh_public
    )
    return X3DHResponseResult(shared_key=shared_key, associated_data=associated_data)
