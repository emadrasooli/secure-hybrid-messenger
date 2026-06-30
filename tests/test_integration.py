"""Localhost end-to-end integration test (relay + two clients).

Starts the real relay on an ephemeral port and drives two :class:`MessengerClient`
instances over real websockets. Covers:

* asynchronous (offline) session initiation via X3DH, completed on reconnect;
* a bidirectional conversation over the established session;
* TOFU fingerprints agreeing on both ends;
* the relay only ever handling ciphertext / public keys (never plaintext);
* replayed and tampered envelopes being rejected by the recipient.
"""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import socket
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
import uvicorn

from client.cli import MessengerClient, encrypted_to_envelope
from client.identity_store import load_or_create_identity
from crypto_core.identity import IdentityKeyPair
from server.app import RelayHub, create_app
from shared.protocol import MAX_FRAME_BYTES, SendMessageRequest


def _free_tcp_port() -> int:
    """Reserve and release a free localhost TCP port, returning its number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest_asyncio.fixture
async def relay() -> AsyncIterator[tuple[str, RelayHub]]:
    """Run the relay on an ephemeral port; yield (ws_url, hub)."""
    app = create_app()
    hub: RelayHub = app.state.hub
    port = _free_tcp_port()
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


def _make_client(user_id: str, url: str) -> MessengerClient:
    return MessengerClient(user_id, IdentityKeyPair.generate(), url)


async def _next(client: MessengerClient, timeout: float = 5.0) -> tuple[str, bytes]:
    return await asyncio.wait_for(client.inbox.get(), timeout=timeout)


@pytest.mark.asyncio
async def test_offline_initiation_then_online_decrypt(
    relay: tuple[str, RelayHub],
) -> None:
    url, _hub = relay
    alice = _make_client("alice", url)
    bob = _make_client("bob", url)

    # Bob publishes his bundle, then goes offline.
    await bob.connect()
    await bob.disconnect()

    # Alice sends to offline Bob -> the relay queues the handshake.
    await alice.connect()
    await alice.send("bob", b"hello bob #1")
    await asyncio.sleep(0.1)  # let the relay process while Bob is offline

    # Bob reconnects and receives the queued handshake + first message.
    await bob.connect()
    sender, text = await _next(bob)
    assert (sender, text) == ("alice", b"hello bob #1")

    # TOFU fingerprints agree with each party's own identity fingerprint.
    assert alice.peer_fingerprints["bob"] == bob.fingerprint
    assert bob.peer_fingerprints["alice"] == alice.fingerprint

    await alice.disconnect()
    await bob.disconnect()


@pytest.mark.asyncio
async def test_bidirectional_conversation(relay: tuple[str, RelayHub]) -> None:
    url, _hub = relay
    alice = _make_client("alice", url)
    bob = _make_client("bob", url)
    await alice.connect()
    await bob.connect()

    await alice.send("bob", b"opening")
    assert (await _next(bob)) == ("alice", b"opening")  # Bob now has a session

    for i in range(5):
        await alice.send("bob", f"a{i}".encode())
        assert (await _next(bob)) == ("alice", f"a{i}".encode())
        await bob.send("alice", f"b{i}".encode())
        assert (await _next(alice)) == ("bob", f"b{i}".encode())

    await alice.disconnect()
    await bob.disconnect()


@pytest.mark.asyncio
async def test_relay_sees_only_ciphertext(relay: tuple[str, RelayHub]) -> None:
    url, hub = relay
    alice = _make_client("alice", url)
    bob = _make_client("bob", url)
    await alice.connect()
    await bob.connect()

    secret = b"TOPSECRET-PLAINTEXT-PAYLOAD-42"
    await alice.send("bob", secret)
    assert (await _next(bob)) == ("alice", secret)

    audit = "\n".join(hub.audit_log)
    # The relay must never have seen the plaintext, in any form.
    assert "TOPSECRET" not in audit
    assert secret.decode() not in audit
    assert base64.b64encode(secret).decode() not in audit
    # But it did relay a handshake carrying base64 ciphertext.
    assert '"type":"initial"' in audit
    assert "ciphertext" in audit

    await alice.disconnect()
    await bob.disconnect()


@pytest.mark.asyncio
async def test_replay_and_tamper_rejected(relay: tuple[str, RelayHub]) -> None:
    url, _hub = relay
    alice = _make_client("alice", url)
    bob = _make_client("bob", url)
    await alice.connect()
    await bob.connect()

    # Establish the session (handshake = message number 0).
    await alice.send("bob", b"establish")
    assert (await _next(bob)) == ("alice", b"establish")
    session = alice.sessions["bob"]

    # A genuine message number 1 is delivered.
    enc1 = session.encrypt(b"legit-1")
    await alice._send(
        SendMessageRequest(recipient_id="bob", payload=encrypted_to_envelope(enc1, "alice", "bob"))
    )
    assert (await _next(bob)) == ("alice", b"legit-1")

    # Replay the exact same envelope, then send a fresh number 2. Bob must reject
    # the replay (already-consumed number) and deliver only the fresh message.
    await alice._send(
        SendMessageRequest(recipient_id="bob", payload=encrypted_to_envelope(enc1, "alice", "bob"))
    )
    enc2 = session.encrypt(b"legit-2")
    await alice._send(
        SendMessageRequest(recipient_id="bob", payload=encrypted_to_envelope(enc2, "alice", "bob"))
    )
    assert (await _next(bob)) == ("alice", b"legit-2")  # replay was dropped, not delivered

    # Tamper a fresh number 3, then send the genuine number 3. Bob must reject the
    # tampered ciphertext (GCM failure) without consuming chain state, then accept
    # the genuine one.
    enc3 = session.encrypt(b"legit-3")
    tampered = dataclasses.replace(
        enc3, ciphertext=bytes([enc3.ciphertext[0] ^ 0x01]) + enc3.ciphertext[1:]
    )
    await alice._send(
        SendMessageRequest(recipient_id="bob", payload=encrypted_to_envelope(tampered, "alice", "bob"))
    )
    await alice._send(
        SendMessageRequest(recipient_id="bob", payload=encrypted_to_envelope(enc3, "alice", "bob"))
    )
    assert (await _next(bob)) == ("alice", b"legit-3")  # tampered was dropped, not delivered

    await alice.disconnect()
    await bob.disconnect()


def test_identity_persists_across_loads(tmp_path) -> None:  # type: ignore[no-untyped-def]
    keystore = tmp_path / "keystore"
    first = load_or_create_identity(keystore)
    second = load_or_create_identity(keystore)
    assert first.fingerprint() == second.fingerprint()
    assert (keystore / "identity.key").exists()
