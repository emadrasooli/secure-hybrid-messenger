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

import pytest

from pathlib import Path

from client.cli import MessengerClient, encrypted_to_envelope
from client.identity_store import load_or_create_identity
from client.storage.store import MessageStore
from crypto_core.identity import IdentityKeyPair
from server.app import RelayHub
from shared.protocol import SendMessageRequest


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


@pytest.mark.asyncio
async def test_persistence_resumes_session_after_restart(
    relay: tuple[str, RelayHub], tmp_path: Path
) -> None:
    """An established session survives an app restart (no new X3DH needed)."""
    url, _hub = relay

    # ---- First run: establish + persist a session on both sides. ----
    alice_store = MessageStore.open_or_create(tmp_path / "alice.db", "pw-a")
    bob_store = MessageStore.open_or_create(tmp_path / "bob.db", "pw-b")
    alice_id = IdentityKeyPair.generate()
    bob_id = IdentityKeyPair.generate()
    alice_store.save_identity(alice_id)
    bob_store.save_identity(bob_id)

    alice1 = MessengerClient("alice", alice_id, url, store=alice_store)
    bob1 = MessengerClient("bob", bob_id, url, store=bob_store)
    await alice1.connect()
    await bob1.connect()
    await alice1.send("bob", b"before restart")
    assert (await _next(bob1)) == ("alice", b"before restart")
    await alice1.disconnect()
    await bob1.disconnect()
    alice_store.close()
    bob_store.close()

    # ---- Restart: reopen the stores from disk and rebuild the clients. ----
    alice_store2 = MessageStore.open_or_create(tmp_path / "alice.db", "pw-a")
    bob_store2 = MessageStore.open_or_create(tmp_path / "bob.db", "pw-b")
    alice_id2 = alice_store2.load_identity()
    bob_id2 = bob_store2.load_identity()
    assert alice_id2 is not None and bob_id2 is not None
    assert alice_id2.fingerprint() == alice_id.fingerprint()  # identity persisted

    alice2 = MessengerClient("alice", alice_id2, url, store=alice_store2)
    bob2 = MessengerClient("bob", bob_id2, url, store=bob_store2)
    # Sessions were restored from disk — no fresh handshake required.
    assert "bob" in alice2.sessions
    assert "alice" in bob2.sessions

    await alice2.connect()
    await bob2.connect()
    await alice2.send("bob", b"after restart")
    assert (await _next(bob2)) == ("alice", b"after restart")
    await bob2.send("alice", b"reply after restart")
    assert (await _next(alice2)) == ("bob", b"reply after restart")

    await alice2.disconnect()
    await bob2.disconnect()
    alice_store2.close()
    bob_store2.close()
