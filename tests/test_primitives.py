"""Known-answer tests for the cryptographic primitives.

Vectors:
* X25519     — RFC 7748 §5.2 (single scalar multiplication).
* HKDF-SHA256 — RFC 5869 Test Case 1.
* AES-256-GCM — McGrew & Viega "The Galois/Counter Mode of Operation (GCM)",
  Test Case 16 (256-bit key, 60-byte plaintext, 20-byte AAD).
"""

from __future__ import annotations

import pytest

from crypto_core import primitives
from crypto_core.exceptions import (
    DecryptionError,
    InvalidKeyError,
    SignatureVerificationError,
)


# --------------------------------------------------------------------------- #
# X25519 — RFC 7748 §5.2
# --------------------------------------------------------------------------- #
def test_x25519_rfc7748_known_answer() -> None:
    scalar = bytes.fromhex(
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
    )
    u_coordinate = bytes.fromhex(
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
    )
    expected = bytes.fromhex(
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    )
    assert primitives.x25519_dh(scalar, u_coordinate) == expected


def test_x25519_dh_is_symmetric() -> None:
    a_priv, a_pub = primitives.generate_x25519_keypair()
    b_priv, b_pub = primitives.generate_x25519_keypair()
    assert primitives.x25519_dh(a_priv, b_pub) == primitives.x25519_dh(b_priv, a_pub)


def test_x25519_rejects_wrong_length_key() -> None:
    with pytest.raises(InvalidKeyError):
        primitives.x25519_dh(b"\x00" * 31, b"\x00" * 32)


# --------------------------------------------------------------------------- #
# HKDF-SHA256 — RFC 5869 Test Case 1
# --------------------------------------------------------------------------- #
def test_hkdf_sha256_rfc5869_case1() -> None:
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    okm = primitives.hkdf_sha256(ikm, length=42, salt=salt, info=info)
    assert okm == expected


# --------------------------------------------------------------------------- #
# AES-256-GCM — GCM spec Test Case 16
# --------------------------------------------------------------------------- #
_GCM_KEY = bytes.fromhex(
    "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
)
_GCM_IV = bytes.fromhex("cafebabefacedbaddecaf888")
_GCM_PLAINTEXT = bytes.fromhex(
    "d9313225f88406e5a55909c5aff5269a"
    "86a7a9531534f7da2e4c303d8a318a72"
    "1c3c0c95956809532fcf0e2449a6b525"
    "b16aedf5aa0de657ba637b39"
)
_GCM_AAD = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
_GCM_CIPHERTEXT = bytes.fromhex(
    "522dc1f099567d07f47f37a32a84427d"
    "643a8cdcbfe5c0c97598a2bd2555d1aa"
    "8cb08e48590dbb3da7b08b1056828838"
    "c5f61e6393ba7a0abcc9f662"
)
_GCM_TAG = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")


def test_aes256gcm_nist_known_answer_encrypt() -> None:
    # cryptography returns ciphertext || tag.
    out = primitives.aes256gcm_encrypt(_GCM_KEY, _GCM_IV, _GCM_PLAINTEXT, _GCM_AAD)
    assert out == _GCM_CIPHERTEXT + _GCM_TAG


def test_aes256gcm_nist_known_answer_decrypt() -> None:
    pt = primitives.aes256gcm_decrypt(
        _GCM_KEY, _GCM_IV, _GCM_CIPHERTEXT + _GCM_TAG, _GCM_AAD
    )
    assert pt == _GCM_PLAINTEXT


def test_aes256gcm_round_trip_with_random_key() -> None:
    key = primitives.random_bytes(primitives.KEY_LEN)
    nonce = primitives.random_bytes(primitives.NONCE_LEN)
    plaintext = b"the quick brown fox"
    aad = b"envelope-header"
    ct = primitives.aes256gcm_encrypt(key, nonce, plaintext, aad)
    assert primitives.aes256gcm_decrypt(key, nonce, ct, aad) == plaintext


def test_aes256gcm_tamper_detected() -> None:
    key = primitives.random_bytes(primitives.KEY_LEN)
    nonce = primitives.random_bytes(primitives.NONCE_LEN)
    ct = bytearray(primitives.aes256gcm_encrypt(key, nonce, b"secret", b""))
    ct[0] ^= 0x01  # flip one bit of the ciphertext
    with pytest.raises(DecryptionError):
        primitives.aes256gcm_decrypt(key, nonce, bytes(ct), b"")


def test_aes256gcm_wrong_aad_detected() -> None:
    key = primitives.random_bytes(primitives.KEY_LEN)
    nonce = primitives.random_bytes(primitives.NONCE_LEN)
    ct = primitives.aes256gcm_encrypt(key, nonce, b"secret", b"aad-1")
    with pytest.raises(DecryptionError):
        primitives.aes256gcm_decrypt(key, nonce, ct, b"aad-2")


# --------------------------------------------------------------------------- #
# Ed25519 signatures
# --------------------------------------------------------------------------- #
def test_ed25519_sign_verify_round_trip() -> None:
    seed, public = primitives.generate_ed25519_keypair()
    message = b"prekey material"
    signature = primitives.ed25519_sign(seed, message)
    # verify returns None on success and raises on failure
    assert primitives.ed25519_verify(public, message, signature) is None


def test_ed25519_verify_rejects_tampered_message() -> None:
    seed, public = primitives.generate_ed25519_keypair()
    signature = primitives.ed25519_sign(seed, b"original")
    with pytest.raises(SignatureVerificationError):
        primitives.ed25519_verify(public, b"tampered", signature)


def test_ed25519_verify_rejects_tampered_signature() -> None:
    seed, public = primitives.generate_ed25519_keypair()
    sig = bytearray(primitives.ed25519_sign(seed, b"msg"))
    sig[0] ^= 0x01
    with pytest.raises(SignatureVerificationError):
        primitives.ed25519_verify(public, b"msg", bytes(sig))


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def test_constant_time_equal() -> None:
    assert primitives.constant_time_equal(b"abc", b"abc") is True
    assert primitives.constant_time_equal(b"abc", b"abd") is False
    assert primitives.constant_time_equal(b"abc", b"ab") is False


def test_length_prefix_is_unambiguous() -> None:
    # LP(a)||LP(b) must differ from LP(a')||LP(b') for different splits.
    lp = primitives.length_prefix
    assert lp(b"ab") + lp(b"c") != lp(b"a") + lp(b"bc")
    assert lp(b"x")[:4] == (1).to_bytes(4, "big")
