"""Headless end-to-end tests for the UI controller against the live relay.

Drives two :class:`UIController`s (no display) through the real relay to prove the
view-model is updated correctly by real send/receive/presence events.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from client.cli import MessengerClient
from client.storage.store import MessageStore
from client.ui.controller import UIController
from client.ui.state import AppState
from crypto_core.identity import IdentityKeyPair
from server.app import RelayHub


def _make(user_id: str, url: str) -> UIController:
    identity = IdentityKeyPair.generate()
    client = MessengerClient(user_id, identity, url)
    state = AppState(self_user_id=user_id, self_fingerprint=identity.fingerprint())
    return UIController(client, state)


async def _wait_until(predicate, timeout: float = 5.0) -> None:
    """Poll ``predicate`` until true or raise TimeoutError."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.02)
    raise AssertionError("condition not met within timeout")


@pytest.mark.asyncio
async def test_controller_conversation_updates_state(relay: tuple[str, RelayHub]) -> None:
    url, _hub = relay
    alice = _make("alice", url)
    bob = _make("bob", url)

    changes = {"alice": 0, "bob": 0}
    alice.on_change = lambda: changes.__setitem__("alice", changes["alice"] + 1)
    bob.on_change = lambda: changes.__setitem__("bob", changes["bob"] + 1)

    await alice.connect()
    await bob.connect()
    bob_pump = asyncio.create_task(bob.pump_inbox())
    alice_pump = asyncio.create_task(alice.pump_inbox())
    try:
        await alice.send_text("bob", "hello from alice")

        # Bob's view-model should reflect the received message + the contact.
        await _wait_until(lambda: bob.state.messages_for("alice"))
        bob_msgs = bob.state.messages_for("alice")
        assert [(m.direction, m.text) for m in bob_msgs] == [("received", "hello from alice")]

        # Alice's own view-model recorded the sent message.
        alice_msgs = alice.state.messages_for("bob")
        assert [(m.direction, m.text) for m in alice_msgs] == [("sent", "hello from alice")]

        # TOFU fingerprints recorded and consistent with each peer's identity.
        assert bob.state.contacts["alice"].fingerprint == alice.client.fingerprint
        assert alice.state.contacts["bob"].fingerprint == bob.client.fingerprint

        # Reply path uses the established session.
        await bob.send_text("alice", "hi back")
        await _wait_until(lambda: alice.state.messages_for("bob") and len(alice.state.messages_for("bob")) == 2)
        assert alice.state.messages_for("bob")[-1].text == "hi back"

        # on_change fired for re-rendering.
        assert changes["alice"] > 0 and changes["bob"] > 0
    finally:
        bob_pump.cancel()
        alice_pump.cancel()
        await alice.disconnect()
        await bob.disconnect()


@pytest.mark.asyncio
async def test_controller_presence_reflected(relay: tuple[str, RelayHub]) -> None:
    url, _hub = relay
    alice = _make("alice", url)
    bob = _make("bob", url)

    await alice.connect()
    # Alice adds Bob as a contact before he's online.
    alice.add_contact("bob")
    assert alice.state.contacts["bob"].online is False

    await bob.connect()  # Bob comes online -> Alice gets a presence update
    await _wait_until(lambda: alice.state.contacts.get("bob") and alice.state.contacts["bob"].online)
    assert alice.state.contacts["bob"].online is True

    await bob.disconnect()  # Bob goes offline -> Alice sees it
    await _wait_until(lambda: not alice.state.contacts["bob"].online)
    assert alice.state.contacts["bob"].online is False

    await alice.disconnect()


def _stored_controller(user_id: str, url: str, store: MessageStore) -> UIController:
    identity = store.load_identity()
    if identity is None:
        identity = IdentityKeyPair.generate()
        store.save_identity(identity)
    client = MessengerClient(user_id, identity, url, store=store)
    controller = UIController(client, AppState(user_id, identity.fingerprint()))
    controller.attach_store(store)
    return controller


@pytest.mark.asyncio
async def test_controller_persists_history_across_restart(
    relay: tuple[str, RelayHub], tmp_path: Path
) -> None:
    url, _hub = relay
    alice_db = tmp_path / "alice.db"
    bob_db = tmp_path / "bob.db"

    # ---- First run: exchange a message and mark the peer verified. ----
    alice_store = MessageStore.open_or_create(alice_db, "pw")
    bob_store = MessageStore.open_or_create(bob_db, "pw")
    alice = _stored_controller("alice", url, alice_store)
    bob = _stored_controller("bob", url, bob_store)
    await alice.connect()
    await bob.connect()
    a_pump = asyncio.create_task(alice.pump_inbox())
    b_pump = asyncio.create_task(bob.pump_inbox())
    try:
        await alice.send_text("bob", "persist me")
        await _wait_until(lambda: bob.state.messages_for("alice"))
        bob.set_verified("alice", True)
    finally:
        a_pump.cancel()
        b_pump.cancel()
        await alice.disconnect()
        await bob.disconnect()
        alice_store.close()
        bob_store.close()

    # ---- Restart Bob from disk: history + verification must be hydrated. ----
    bob_store2 = MessageStore.open_or_create(bob_db, "pw")
    bob2 = _stored_controller("bob", url, bob_store2)
    messages = bob2.state.messages_for("alice")
    assert [(m.direction, m.text) for m in messages] == [("received", "persist me")]
    assert bob2.state.contacts["alice"].verified is True
    bob_store2.close()
