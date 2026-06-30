"""Packaging entry point for the relay server (used by PyInstaller).

Kept at the repository root so the bundler resolves the in-repo packages.
For development, prefer ``python -m server``.
"""

from server.__main__ import main

if __name__ == "__main__":
    main()
