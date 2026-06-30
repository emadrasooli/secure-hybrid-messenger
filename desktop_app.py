"""Packaging entry point for the desktop GUI (used by `flet pack` / PyInstaller).

Kept at the repository root so the bundler resolves the in-repo packages
(``client``, ``crypto_core``, ``shared``, ``platform_paths``). For development,
prefer ``python -m client.ui``.
"""

from client.ui.__main__ import main

if __name__ == "__main__":
    main()
