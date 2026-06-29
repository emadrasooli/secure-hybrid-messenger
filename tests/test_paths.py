"""platform_paths tests: every helper returns a real, writable directory.

These must pass on Linux, Windows, and macOS (the CI matrix runs Linux + Windows),
so they assert behaviour, not OS-specific path strings.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import platform_paths
from platform_paths import paths as paths_module


def _assert_writable(directory: Path) -> None:
    """Write, read back, and delete a probe file inside ``directory``."""
    assert directory.exists()
    assert directory.is_dir()
    probe = directory / f"._shm_writetest_{os.getpid()}.tmp"
    try:
        probe.write_text("ok", encoding="utf-8")
        assert probe.read_text(encoding="utf-8") == "ok"
    finally:
        probe.unlink(missing_ok=True)


@pytest.mark.parametrize(
    "getter",
    [
        platform_paths.get_config_dir,
        platform_paths.get_cache_dir,
        platform_paths.get_log_dir,
        platform_paths.get_keystore_dir,
        paths_module.get_data_dir,
    ],
)
def test_directory_helpers_return_writable_dirs(getter) -> None:  # type: ignore[no-untyped-def]
    directory = getter()
    assert isinstance(directory, Path)
    assert directory.is_absolute()
    _assert_writable(directory)


def test_database_path_parent_exists_and_filename() -> None:
    db_path = platform_paths.get_database_path()
    assert isinstance(db_path, Path)
    assert db_path.is_absolute()
    assert db_path.name == "messenger.db"
    assert db_path.parent.is_dir()


def test_keystore_under_data_dir() -> None:
    assert platform_paths.get_keystore_dir().parent == paths_module.get_data_dir()


def test_app_name_in_paths() -> None:
    # The app name should appear somewhere in the resolved config path on every OS.
    assert platform_paths.APP_NAME in str(platform_paths.get_config_dir())
