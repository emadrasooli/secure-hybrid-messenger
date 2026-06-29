"""Long-term identity keys and TOFU fingerprints.

An identity is two key pairs (SPEC §4): an X25519 pair used for the X3DH DH
steps and an Ed25519 pair used to sign prekeys and anchor the fingerprint.

This module performs no I/O. Serialization helpers return/consume ``bytes`` only;
persisting them to the keystore is the storage layer's job.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from crypto_core import primitives
from crypto_core.exceptions import InvalidKeyError

# Domain separator mixed into the fingerprint so the digest cannot be confused
# with any other SHA-256 over key material (SPEC §9).
_FINGERPRINT_DOMAIN = b"SecureHybridMessenger:fingerprint:v1"


@dataclass(frozen=True)
class IdentityPublicKeys:
    """The public half of an identity: what peers and the server may hold."""

    dh_public: bytes        # X25519 public key (ik_dh_pub)
    signing_public: bytes   # Ed25519 public key (ik_sign_pub)

    def __post_init__(self) -> None:
        if len(self.dh_public) != primitives.KEY_LEN:
            raise InvalidKeyError("identity dh_public must be 32 bytes")
        if len(self.signing_public) != primitives.KEY_LEN:
            raise InvalidKeyError("identity signing_public must be 32 bytes")

    def fingerprint_bytes(self) -> bytes:
        """Return the raw 32-byte fingerprint digest binding both public keys."""
        data = (
            primitives.length_prefix(_FINGERPRINT_DOMAIN)
            + primitives.length_prefix(self.dh_public)
            + primitives.length_prefix(self.signing_public)
        )
        return hashlib.sha256(data).digest()

    def fingerprint(self) -> str:
        """Return the human-comparable fingerprint string (SPEC §9).

        Uppercase hex of the 32-byte digest, grouped into 16 blocks of 4. Two
        parties compare these out-of-band to defeat a key-substituting server;
        any change to either identity key changes the whole string.
        """
        hex_digest = self.fingerprint_bytes().hex().upper()
        groups = [hex_digest[i : i + 4] for i in range(0, len(hex_digest), 4)]
        return " ".join(groups)


@dataclass(frozen=True)
class IdentityKeyPair:
    """A full identity (private + public). Treat the private fields as secret.

    The two 32-byte private values (``dh_private`` and ``signing_seed``) are the
    complete secret state; the public keys are derived from them. ``repr`` omits
    the private fields so secrets are not leaked into logs or tracebacks.
    """

    dh_private: bytes = field(repr=False)
    dh_public: bytes
    signing_seed: bytes = field(repr=False)
    signing_public: bytes

    @classmethod
    def generate(cls) -> "IdentityKeyPair":
        """Generate a fresh identity from the OS CSPRNG."""
        dh_private, dh_public = primitives.generate_x25519_keypair()
        signing_seed, signing_public = primitives.generate_ed25519_keypair()
        return cls(
            dh_private=dh_private,
            dh_public=dh_public,
            signing_seed=signing_seed,
            signing_public=signing_public,
        )

    @property
    def public(self) -> IdentityPublicKeys:
        """Return the public-only view safe to publish/share."""
        return IdentityPublicKeys(
            dh_public=self.dh_public, signing_public=self.signing_public
        )

    def fingerprint(self) -> str:
        """Return this identity's fingerprint string (delegates to the public view)."""
        return self.public.fingerprint()

    def sign(self, message: bytes) -> bytes:
        """Sign ``message`` with this identity's Ed25519 key (64-byte signature)."""
        return primitives.ed25519_sign(self.signing_seed, message)

    def to_private_bytes(self) -> bytes:
        """Serialize the secret state to 64 bytes: ``dh_private || signing_seed``.

        Invariant: contains long-term secrets — the caller must store it only in
        the encrypted keystore, never in logs or plaintext on disk.
        """
        return self.dh_private + self.signing_seed

    @classmethod
    def from_private_bytes(cls, data: bytes) -> "IdentityKeyPair":
        """Reconstruct an identity from :meth:`to_private_bytes` output (64 bytes)."""
        expected = 2 * primitives.KEY_LEN
        if len(data) != expected:
            raise InvalidKeyError(
                f"identity private blob must be {expected} bytes, got {len(data)}"
            )
        dh_private = data[: primitives.KEY_LEN]
        signing_seed = data[primitives.KEY_LEN :]
        return cls(
            dh_private=dh_private,
            dh_public=primitives.x25519_public_key(dh_private),
            signing_seed=signing_seed,
            signing_public=primitives.ed25519_public_key(signing_seed),
        )
