"""Thin, typed wrappers over the cryptographic primitives.

Every function here is pure (no I/O, no global state) and operates on raw
``bytes``. Higher layers (:mod:`crypto_core.identity`, ``x3dh``, ``session``)
build the protocol exclusively from these calls so the primitive choices live in
exactly one place.

Primitive sources:

* **X25519** key agreement — libsodium via :mod:`nacl.bindings`
  (``crypto_scalarmult`` / ``crypto_scalarmult_base``).
* **Ed25519** signatures — libsodium via :mod:`nacl.signing`.
* **HKDF-SHA256**, **HMAC-SHA256**, **AES-256-GCM** — :mod:`cryptography`.

No RSA, no AES-CBC. All randomness comes from :func:`os.urandom`.
"""

from __future__ import annotations

import hmac as _stdlib_hmac
import os

import nacl.bindings
import nacl.signing
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as _crypto_hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto_core.exceptions import (
    DecryptionError,
    InvalidKeyError,
    SignatureVerificationError,
)

# Fixed sizes (bytes) for the primitives this protocol uses.
KEY_LEN: int = 32          # X25519 / Ed25519 public keys, X25519 scalars, AES-256 key, seeds
NONCE_LEN: int = 12        # AES-GCM nonce
TAG_LEN: int = 16          # AES-GCM authentication tag
SIGNATURE_LEN: int = 64    # Ed25519 signature
HASH_LEN: int = 32         # SHA-256 output


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def random_bytes(n: int) -> bytes:
    """Return ``n`` cryptographically secure random bytes from the OS CSPRNG.

    Invariant: the only source of randomness in the crypto core. Never seeded
    from the clock — nonces and keys come from here, not ``time.time()``.
    """
    if n < 0:
        raise ValueError("byte count must be non-negative")
    return os.urandom(n)


def _require_len(name: str, value: bytes, expected: int) -> None:
    """Raise :class:`InvalidKeyError` unless ``value`` is exactly ``expected`` bytes."""
    if len(value) != expected:
        raise InvalidKeyError(f"{name} must be {expected} bytes, got {len(value)}")


def length_prefix(data: bytes) -> bytes:
    """Return ``uint32_be(len(data)) || data`` (the ``LP(x)`` of SPEC §3.2).

    Used to build unambiguous byte strings for HKDF input, signatures, and GCM
    associated data so adjacent fields cannot be confused.
    """
    return len(data).to_bytes(4, "big") + data


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Constant-time comparison of two byte strings.

    Invariant: running time does not depend on *where* ``a`` and ``b`` first
    differ, so it is safe for comparing secrets (MACs, derived keys).
    """
    return _stdlib_hmac.compare_digest(a, b)


# --------------------------------------------------------------------------- #
# X25519 (key agreement)
# --------------------------------------------------------------------------- #
def generate_x25519_keypair() -> tuple[bytes, bytes]:
    """Generate an X25519 key pair, returning ``(private, public)`` (32 bytes each)."""
    private = random_bytes(KEY_LEN)
    return private, x25519_public_key(private)


def x25519_public_key(private: bytes) -> bytes:
    """Derive the X25519 public key for ``private`` (the curve base-point mult)."""
    _require_len("X25519 private key", private, KEY_LEN)
    return bytes(nacl.bindings.crypto_scalarmult_base(private))


def x25519_dh(private: bytes, public: bytes) -> bytes:
    """Compute the X25519 shared secret ``DH(private, public)`` (32 bytes).

    Invariant: rejects degenerate results. libsodium returns an all-zero output
    for low-order input points; we map that (and any binding failure) to
    :class:`InvalidKeyError` so a malicious peer key cannot drive a session with
    an attacker-known shared secret.
    """
    _require_len("X25519 private key", private, KEY_LEN)
    _require_len("X25519 public key", public, KEY_LEN)
    try:
        shared = bytes(nacl.bindings.crypto_scalarmult(private, public))
    except Exception as exc:  # libsodium rejects low-order points
        raise InvalidKeyError("X25519 agreement produced an invalid result") from exc
    if shared == bytes(KEY_LEN):  # defensive: never proceed on all-zero
        raise InvalidKeyError("X25519 agreement produced an all-zero shared secret")
    return shared


# --------------------------------------------------------------------------- #
# Ed25519 (signatures)
# --------------------------------------------------------------------------- #
def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate an Ed25519 key pair, returning ``(seed, public)`` (32 bytes each).

    The 32-byte *seed* is the private key as stored; the libsodium expanded
    secret key is reconstructed from it on demand.
    """
    seed = random_bytes(KEY_LEN)
    return seed, ed25519_public_key(seed)


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive the Ed25519 public key for the 32-byte ``seed``."""
    _require_len("Ed25519 seed", seed, KEY_LEN)
    signing_key = nacl.signing.SigningKey(seed)
    return bytes(signing_key.verify_key)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with the Ed25519 key ``seed``; return the 64-byte signature."""
    _require_len("Ed25519 seed", seed, KEY_LEN)
    signing_key = nacl.signing.SigningKey(seed)
    return bytes(signing_key.sign(message).signature)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> None:
    """Verify an Ed25519 signature; return ``None`` on success.

    Invariant: raises :class:`SignatureVerificationError` on any failure and
    never returns a boolean, so callers cannot accidentally treat a falsy value
    as "verified". Input lengths are checked first so malformed keys/signatures
    are rejected distinctly from genuine signature mismatches.
    """
    _require_len("Ed25519 public key", public, KEY_LEN)
    _require_len("Ed25519 signature", signature, SIGNATURE_LEN)
    verify_key = nacl.signing.VerifyKey(public)
    try:
        verify_key.verify(message, signature)
    except Exception as exc:  # nacl raises BadSignatureError
        raise SignatureVerificationError("Ed25519 signature verification failed") from exc


# --------------------------------------------------------------------------- #
# HKDF / HMAC (SHA-256)
# --------------------------------------------------------------------------- #
def hkdf_sha256(
    ikm: bytes,
    *,
    length: int,
    salt: bytes,
    info: bytes,
) -> bytes:
    """HKDF-SHA256 (extract-then-expand); return ``length`` bytes of key material.

    ``salt`` and ``info`` are explicit (no hidden defaults) so derivations are
    unambiguous and domain-separated by ``info`` at every call site.
    """
    if length <= 0:
        raise ValueError("HKDF output length must be positive")
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
    return hkdf.derive(ikm)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return ``HMAC-SHA256(key, data)`` (32 bytes). Used by the ratchet step."""
    mac = _crypto_hmac.HMAC(key, hashes.SHA256())
    mac.update(data)
    return mac.finalize()


# --------------------------------------------------------------------------- #
# AES-256-GCM (AEAD)
# --------------------------------------------------------------------------- #
def aes256gcm_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """AES-256-GCM encrypt; return ``ciphertext || tag`` (tag is the last 16 bytes).

    Invariant: requires a 32-byte key and a 12-byte nonce. The caller is
    responsible for never reusing a (key, nonce) pair — the session layer uses a
    fresh per-message key *and* a random nonce, so reuse is doubly avoided.
    """
    _require_len("AES-256 key", key, KEY_LEN)
    _require_len("GCM nonce", nonce, NONCE_LEN)
    return AESGCM(key).encrypt(nonce, plaintext, associated_data)


def aes256gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes = b"",
) -> bytes:
    """AES-256-GCM decrypt-and-verify; return the plaintext.

    Invariant: raises :class:`DecryptionError` if the tag does not authenticate
    (wrong key, tampered ciphertext, or mismatched associated data). This is the
    tamper-detection path; the failure reason is intentionally uniform.
    """
    _require_len("AES-256 key", key, KEY_LEN)
    _require_len("GCM nonce", nonce, NONCE_LEN)
    if len(ciphertext) < TAG_LEN:
        raise DecryptionError("ciphertext shorter than the GCM tag")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise DecryptionError("AES-GCM authentication failed") from exc
