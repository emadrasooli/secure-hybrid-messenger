"""Signed prekeys and one-time prekeys (SPEC §4.1, §5).

A responder publishes a :class:`PreKeyBundlePublic` so initiators can run X3DH
asynchronously. The signed prekey carries an Ed25519 signature by the publisher's
identity key; the initiator MUST verify it before use.

This module is pure: it produces/consumes raw ``bytes`` and small dataclasses.
The base64 JSON wire form lives in :mod:`shared.protocol`; conversion between the
two is done by the (later) networking layer, keeping crypto free of Pydantic.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from crypto_core import primitives
from crypto_core.exceptions import InvalidKeyError
from crypto_core.identity import IdentityKeyPair

# Context string signed alongside the signed-prekey public key (SPEC §5):
# signature is over  LP(b"SPK") || LP(spk_public).
_SPK_CONTEXT = b"SPK"


def signed_prekey_signing_payload(spk_public: bytes) -> bytes:
    """Return the exact byte string that the signed-prekey signature covers."""
    return primitives.length_prefix(_SPK_CONTEXT) + primitives.length_prefix(spk_public)


@dataclass(frozen=True)
class SignedPreKey:
    """A rotating X25519 prekey signed by the owner's Ed25519 identity key."""

    key_id: int
    private: bytes = field(repr=False)
    public: bytes
    signature: bytes  # Ed25519 sig by the identity over signed_prekey_signing_payload

    @classmethod
    def generate(cls, identity: IdentityKeyPair, key_id: int) -> "SignedPreKey":
        """Generate a signed prekey and sign its public key with ``identity``."""
        private, public = primitives.generate_x25519_keypair()
        signature = identity.sign(signed_prekey_signing_payload(public))
        return cls(key_id=key_id, private=private, public=public, signature=signature)


@dataclass(frozen=True)
class OneTimePreKey:
    """A single-use X25519 prekey; the server hands out at most one per session."""

    key_id: int
    private: bytes = field(repr=False)
    public: bytes

    @classmethod
    def generate(cls, key_id: int) -> "OneTimePreKey":
        """Generate one one-time prekey with the given id."""
        private, public = primitives.generate_x25519_keypair()
        return cls(key_id=key_id, private=private, public=public)


def generate_one_time_prekeys(start_id: int, count: int) -> list[OneTimePreKey]:
    """Generate ``count`` one-time prekeys with ids ``start_id .. start_id+count-1``."""
    if count < 0:
        raise ValueError("count must be non-negative")
    return [OneTimePreKey.generate(start_id + i) for i in range(count)]


@dataclass(frozen=True)
class PreKeyBundlePublic:
    """A peer's verified public prekey material, as consumed by X3DH.

    This is the decoded/raw-bytes form of the wire ``PreKeyBundle``. Construct it,
    then call :meth:`verify` before deriving any key from it.
    """

    identity_dh_public: bytes
    identity_signing_public: bytes
    signed_prekey_id: int
    signed_prekey_public: bytes
    signed_prekey_signature: bytes
    one_time_prekey_id: int | None = None
    one_time_prekey_public: bytes | None = None

    def __post_init__(self) -> None:
        for name, value in (
            ("identity_dh_public", self.identity_dh_public),
            ("identity_signing_public", self.identity_signing_public),
            ("signed_prekey_public", self.signed_prekey_public),
        ):
            if len(value) != primitives.KEY_LEN:
                raise InvalidKeyError(f"{name} must be 32 bytes")
        if len(self.signed_prekey_signature) != primitives.SIGNATURE_LEN:
            raise InvalidKeyError("signed_prekey_signature must be 64 bytes")
        has_id = self.one_time_prekey_id is not None
        has_key = self.one_time_prekey_public is not None
        if has_id != has_key:
            raise InvalidKeyError(
                "one_time_prekey_id and one_time_prekey_public must be set together"
            )
        if has_key and len(self.one_time_prekey_public or b"") != primitives.KEY_LEN:
            raise InvalidKeyError("one_time_prekey_public must be 32 bytes")

    def verify(self) -> None:
        """Verify the signed-prekey signature against the bundle's signing key.

        Invariant: raises :class:`~crypto_core.exceptions.SignatureVerificationError`
        on a forged or mismatched bundle. X3DH MUST call this (it does so via
        :func:`crypto_core.x3dh.x3dh_initiate`) before any DH is computed.
        """
        primitives.ed25519_verify(
            self.identity_signing_public,
            signed_prekey_signing_payload(self.signed_prekey_public),
            self.signed_prekey_signature,
        )
