"""Shared pytest fixtures.

The ``relay`` fixture starts the real FastAPI/WebSocket relay on an ephemeral
localhost port and yields ``(ws_url, hub)``. Used by both the protocol-level
integration tests and the UI-controller tests so neither needs a display.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncIterator

import pytest_asyncio
import uvicorn

from server.app import RelayHub, create_app
from shared.protocol import MAX_FRAME_BYTES


def free_tcp_port() -> int:
    """Reserve and release a free localhost TCP port, returning its number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest_asyncio.fixture
async def relay() -> AsyncIterator[tuple[str, RelayHub]]:
    """Run the relay on an ephemeral port; yield (ws_url, hub); shut down after."""
    app = create_app()
    hub: RelayHub = app.state.hub
    port = free_tcp_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        ws_max_size=MAX_FRAME_BYTES,
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None  # don't touch signals under pytest
    serve_task = asyncio.create_task(server.serve())
    try:
        for _ in range(250):  # wait up to ~5s for startup
            if server.started:
                break
            await asyncio.sleep(0.02)
        assert server.started, "relay failed to start"
        yield f"ws://127.0.0.1:{port}/ws", hub
    finally:
        server.should_exit = True
        await serve_task
