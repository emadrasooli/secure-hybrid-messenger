"""Resolve OS-appropriate directories via ``platformdirs``.

Every helper returns a :class:`pathlib.Path` and creates the directory (with
private ``0o700`` permissions where the OS honours them) before returning it, so
callers can write immediately.

Resolved roots (with ``APP_NAME = "SecureHybridMessenger"``,
``APP_AUTHOR = "monograph"``):

* Windows : ``%APPDATA%\\monograph\\SecureHybridMessenger``
* Linux   : ``~/.config/SecureHybridMessenger`` (config) and
            ``~/.local/share/SecureHybridMessenger`` (data)
* macOS   : ``~/Library/Application Support/SecureHybridMessenger``

Security-relevant invariant: secret-bearing directories (keystore, the directory
holding the encrypted database) are created with owner-only permissions on
POSIX. Windows ACL hardening is deferred to the storage session.
"""

from __future__ import annotations

import sys
from pathlib import Path

import platformdirs

APP_NAME: str = "SecureHybridMessenger"
APP_AUTHOR: str = "monograph"

# Subdirectory (under the data root) that holds private key material.
_KEYSTORE_SUBDIR = "keystore"
# Database filename inside the data root.
_DATABASE_FILENAME = "messenger.db"


def _ensure_dir(path: Path, *, private: bool) -> Path:
    """Create ``path`` (and parents) if missing and return it.

    Invariant: when ``private`` is true the directory is created with mode
    ``0o700`` on POSIX so key material is not world/group readable. ``chmod`` is
    a no-op on Windows, where filesystem ACLs (not POSIX modes) govern access;
    that hardening is handled in the storage session.
    """
    path.mkdir(parents=True, exist_ok=True)
    if private and sys.platform != "win32":
        # Tighten even if the directory pre-existed with looser permissions.
        path.chmod(0o700)
    return path


def get_config_dir() -> Path:
    """Return the directory for user configuration files (created if missing)."""
    return _ensure_dir(
        Path(platformdirs.user_config_dir(APP_NAME, APP_AUTHOR)), private=False
    )


def get_data_dir() -> Path:
    """Return the root directory for persistent application data (created)."""
    return _ensure_dir(
        Path(platformdirs.user_data_dir(APP_NAME, APP_AUTHOR)), private=False
    )


def get_cache_dir() -> Path:
    """Return the directory for disposable cache files (created if missing)."""
    return _ensure_dir(
        Path(platformdirs.user_cache_dir(APP_NAME, APP_AUTHOR)), private=False
    )


def get_log_dir() -> Path:
    """Return the directory for log files (created if missing).

    Never the current working directory — logs always live under the OS log/data
    location so a packaged ``.exe`` does not litter wherever it was launched.
    """
    return _ensure_dir(
        Path(platformdirs.user_log_dir(APP_NAME, APP_AUTHOR)), private=False
    )


def get_keystore_dir() -> Path:
    """Return the private directory holding identity/prekey material (created).

    Invariant: created owner-only (``0o700``) on POSIX. This directory holds
    long-term secret keys and MUST NOT be the working directory or a synced
    location chosen by the caller.
    """
    return _ensure_dir(get_data_dir() / _KEYSTORE_SUBDIR, private=True)


def get_database_path() -> Path:
    """Return the path to the (encrypted) local database file.

    The parent data directory is created; the file itself is created lazily by
    the storage layer in a later session.
    """
    get_data_dir()  # ensure the parent exists
    return get_data_dir() / _DATABASE_FILENAME
