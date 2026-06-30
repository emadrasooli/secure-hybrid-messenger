"""UI controller — bridges :class:`client.cli.MessengerClient` to :class:`AppState`.

Flet-free on purpose: it exposes plain async methods the view calls (via
``page.run_task``) and a single ``on_change`` callback the view registers to
trigger a re-render. This is the layer the headless UI tests drive, so the chat
logic is verified end-to-end without a display.

All crypto and networking stay inside :class:`MessengerClient`; this controller
only translates between user actions / network events and the view-model, and
(optionally) persists conversation state through a storage hook.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

from client.cli import MessengerClient
from client.storage.store import ContactRecord, MessageStore
from client.ui.state import AppState, Direction

logger = logging.getLogger(__name__)


class UIController:
    """Mediates between the network client, the view-model, and the view."""

    def __init__(self, client: MessengerClient, state: AppState) -> None:
        self.client = client
        self.state = state
        #: Set by the view to refresh the screen after any state change.
        self.on_change: Callable[[], None] = lambda: None
        #: Optional persistence hooks (wired by :meth:`attach_store`).
        self.persist_message: Callable[[str, str, str], None] | None = None
        self.persist_contact: Callable[[str], None] | None = None
        # Surface presence changes from the client into the view-model.
        self.client.on_presence = self._on_presence

    def attach_store(self, store: MessageStore) -> None:
        """Persist conversation state to ``store`` and hydrate prior history from it.

        Crypto state (identity, prekeys, sessions) is persisted by the
        :class:`MessengerClient` itself; this wires the *conversation* state
        (contacts, messages, verification flags) and reloads it on startup.
        """
        self.persist_message = lambda peer, direction, text: store.add_message(
            peer, direction, text, time.time()
        )

        def _persist_contact(peer: str) -> None:
            contact = self.state.contacts.get(peer)
            if contact is None:
                return
            store.upsert_contact(
                ContactRecord(
                    user_id=peer,
                    dh_public=None,
                    signing_public=None,
                    fingerprint=contact.fingerprint,
                    verified=contact.verified,
                    fingerprint_changed=contact.fingerprint_changed,
                )
            )

        self.persist_contact = _persist_contact
        self._hydrate_from_store(store)

    def _hydrate_from_store(self, store: MessageStore) -> None:
        for record in store.load_contacts():
            contact = self.state.get_or_create_contact(record.user_id)
            contact.fingerprint = record.fingerprint
            contact.verified = record.verified
            contact.fingerprint_changed = record.fingerprint_changed
            for message in store.load_messages(record.user_id):
                direction: Direction = (
                    "sent" if message.direction == "sent" else "received"
                )
                self.state.append_message(
                    record.user_id, direction, message.text, message.timestamp
                )

    def _notify(self) -> None:
        self.on_change()

    def _on_presence(self, user_id: str, online: bool) -> None:
        self.state.set_presence(user_id, online)
        self._notify()

    def _sync_fingerprint(self, peer_id: str) -> None:
        fingerprint = self.client.peer_fingerprints.get(peer_id)
        if fingerprint is not None:
            self.state.record_fingerprint(peer_id, fingerprint)

    # ---- connection ------------------------------------------------------ #
    async def connect(self) -> None:
        """Connect to the relay and start pumping inbound messages."""
        await self.client.connect()
        self.state.connected = True
        self._notify()

    async def disconnect(self) -> None:
        await self.client.disconnect()
        self.state.connected = False
        self._notify()

    async def pump_inbox(self) -> None:
        """Forever: receive decrypted messages and reflect them in the state."""
        while True:
            sender, plaintext = await self.client.inbox.get()
            text = plaintext.decode("utf-8", errors="replace")
            self.state.get_or_create_contact(sender)
            self.state.append_message(sender, "received", text)
            self._sync_fingerprint(sender)
            if self.persist_contact is not None:
                self.persist_contact(sender)
            if self.persist_message is not None:
                self.persist_message(sender, "received", text)
            self._notify()

    # ---- user actions ---------------------------------------------------- #
    def add_contact(self, user_id: str) -> None:
        self.state.add_contact(user_id)
        if self.persist_contact is not None:
            self.persist_contact(user_id)
        self._notify()

    def select_contact(self, user_id: str | None) -> None:
        self.state.select(user_id)
        self._notify()

    def set_verified(self, user_id: str, verified: bool) -> None:
        self.state.set_verified(user_id, verified)
        if self.persist_contact is not None:
            self.persist_contact(user_id)
        self._notify()

    async def send_text(self, peer_id: str, text: str) -> None:
        """Encrypt+send ``text`` to ``peer_id`` and record it in the state."""
        if not text:
            return
        await self.client.send(peer_id, text.encode("utf-8"))
        self.state.get_or_create_contact(peer_id)
        self.state.append_message(peer_id, "sent", text)
        self._sync_fingerprint(peer_id)
        if self.persist_contact is not None:
            self.persist_contact(peer_id)
        if self.persist_message is not None:
            self.persist_message(peer_id, "sent", text)
        self._notify()
