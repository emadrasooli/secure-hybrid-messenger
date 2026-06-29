"""Cross-platform filesystem locations for SecureHybridMessenger.

All user-data locations (keystore, database, logs, config) are resolved through
``platformdirs`` so the application stores data in the OS-appropriate place on
Linux, Windows, and macOS. No module outside this package should construct those
paths directly.
"""

from platform_paths.paths import (
    APP_AUTHOR,
    APP_NAME,
    get_cache_dir,
    get_config_dir,
    get_database_path,
    get_keystore_dir,
    get_log_dir,
)

__all__ = [
    "APP_AUTHOR",
    "APP_NAME",
    "get_cache_dir",
    "get_config_dir",
    "get_database_path",
    "get_keystore_dir",
    "get_log_dir",
]
