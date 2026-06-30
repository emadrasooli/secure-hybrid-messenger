"""Launch the desktop UI with ``python -m client.ui``.

The window collects the user id and relay URL at runtime, so no command-line
arguments are required (this is also the entry packaged into the desktop
executable). Identity material lives under the ``platform_paths`` keystore, one
sub-directory per user id.
"""

from __future__ import annotations

import logging
import os

import flet as ft

from client.ui.app import MessengerApp
from platform_paths import get_keystore_dir


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("SHM_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    default_url = os.environ.get("SHM_SERVER_URL", "ws://127.0.0.1:8765/ws")
    keystore_base = get_keystore_dir()

    def target(page: ft.Page) -> None:
        MessengerApp(
            page, default_server_url=default_url, keystore_base=keystore_base
        ).build()

    ft.app(target=target)


if __name__ == "__main__":
    main()
