"""Run the relay with ``python -m server``.

Host/port come from the environment (``SHM_SERVER_HOST`` / ``SHM_SERVER_PORT``,
see ``.env.example``) with localhost defaults. TLS/WSS termination is expected to
be handled by a reverse proxy in front of this process.
"""

from __future__ import annotations

import logging
import os

import uvicorn

from server.app import create_app
from shared.protocol import MAX_FRAME_BYTES


def main() -> None:
    """Start the Uvicorn server hosting the relay app."""
    log_level = os.environ.get("SHM_LOG_LEVEL", "INFO")
    logging.basicConfig(
        level=log_level.upper(),  # logging expects upper-case level names
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    host = os.environ.get("SHM_SERVER_HOST", "127.0.0.1")
    port = int(os.environ.get("SHM_SERVER_PORT", "8765"))
    uvicorn.run(
        create_app(),
        host=host,
        port=port,
        ws_max_size=MAX_FRAME_BYTES,
        log_level=log_level.lower(),  # uvicorn expects lower-case
    )


if __name__ == "__main__":
    main()
