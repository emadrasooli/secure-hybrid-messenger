"""Load or create the local long-term identity.

The identity is persisted as the raw 64-byte private blob from
:meth:`IdentityKeyPair.to_private_bytes` (binary, not text — so no UTF-8 encoding
applies). On POSIX the file is created ``0o600``.

This session stores the blob in **plaintext** on disk.
``# TODO: encrypt keystore in session 4`` (Argon2id-derived key, SQLCipher /
AES-GCM at rest).
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from crypto_core.identity import IdentityKeyPair

logger = logging.getLogger(__name__)

_IDENTITY_FILENAME = "identity.key"


def load_or_create_identity(keystore_dir: Path) -> IdentityKeyPair:
    """Return the identity in ``keystore_dir``, creating and persisting one if absent.

    Invariant: the same keystore directory always yields the same identity (and
    thus the same fingerprint), which is what makes TOFU verification meaningful
    across runs.
    """
    keystore_dir.mkdir(parents=True, exist_ok=True)
    path = keystore_dir / _IDENTITY_FILENAME
    if path.exists():
        identity = IdentityKeyPair.from_private_bytes(path.read_bytes())
        logger.info("loaded identity (fingerprint %s)", identity.fingerprint())
        return identity

    identity = IdentityKeyPair.generate()
    # Write binary key material; tighten permissions before/after on POSIX.
    path.write_bytes(identity.to_private_bytes())
    if sys.platform != "win32":
        path.chmod(0o600)
    logger.info("created new identity (fingerprint %s)", identity.fingerprint())
    return identity
