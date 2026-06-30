"""UI view-model — the non-visual state behind the desktop UI.

This module is deliberately **free of Flet** (and of crypto and networking) so it
can be unit-tested without a display. The Flet view in :mod:`client.ui.app` reads
this state to render, and the controller in :mod:`client.ui.controller` mutates it
in response to network events.

It also implements the **TOFU** (trust-on-first-use) policy used in the UI: a
peer's fingerprint is pinned the first time it is seen; if it later changes, the
contact is flagged and its "verified" status is cleared so the UI can warn loudly.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Literal

Direction = Literal["sent", "received"]


@dataclass
class Message:
    """One chat message as shown in the UI (already decrypted plaintext)."""

    direction: Direction
    text: str
    # Wall-clock time for display ordering only. NOT used for any cryptographic
    # purpose (nonces/keys come from os.urandom in crypto_core).
    timestamp: float = field(default_factory=time.time)


@dataclass
class Contact:
    """A conversation partner and the UI's trust state for them."""

    user_id: str
    online: bool = False
    fingerprint: str | None = None       # pinned on first sight (TOFU)
    verified: bool = False               # user marked the fingerprint verified OOB
    fingerprint_changed: bool = False    # a different fingerprint was seen later


class AppState:
    """All non-visual state for one running client UI session."""

    def __init__(self, self_user_id: str, self_fingerprint: str) -> None:
        self.self_user_id = self_user_id
        self.self_fingerprint = self_fingerprint
        self.connected: bool = False
        self.selected_contact: str | None = None
        self.contacts: dict[str, Contact] = {}
        self.conversations: dict[str, list[Message]] = {}

    # ---- contacts -------------------------------------------------------- #
    def get_or_create_contact(self, user_id: str) -> Contact:
        """Return the contact for ``user_id``, creating an empty one if needed."""
        contact = self.contacts.get(user_id)
        if contact is None:
            contact = Contact(user_id=user_id)
            self.contacts[user_id] = contact
            self.conversations.setdefault(user_id, [])
        return contact

    def add_contact(self, user_id: str) -> Contact:
        """Add a contact by id (idempotent). Returns the contact."""
        return self.get_or_create_contact(user_id)

    def set_presence(self, user_id: str, online: bool) -> None:
        """Update a contact's online indicator."""
        self.get_or_create_contact(user_id).online = online

    def record_fingerprint(self, user_id: str, fingerprint: str) -> None:
        """Apply the TOFU policy for ``user_id``'s observed ``fingerprint``.

        Invariant: the first fingerprint seen is pinned. A later, different
        fingerprint sets :attr:`Contact.fingerprint_changed` and clears
        :attr:`Contact.verified` — the UI must surface this as a security warning
        (a possible key substitution by the server or a new device).
        """
        contact = self.get_or_create_contact(user_id)
        if contact.fingerprint is None:
            contact.fingerprint = fingerprint
        elif contact.fingerprint != fingerprint:
            contact.fingerprint = fingerprint
            contact.fingerprint_changed = True
            contact.verified = False

    def set_verified(self, user_id: str, verified: bool) -> None:
        """Mark a contact's fingerprint as verified/unverified out-of-band.

        Marking verified also clears any prior change flag (the user has just
        re-confirmed the current fingerprint).
        """
        contact = self.get_or_create_contact(user_id)
        contact.verified = verified
        if verified:
            contact.fingerprint_changed = False

    # ---- conversations --------------------------------------------------- #
    def append_message(
        self,
        user_id: str,
        direction: Direction,
        text: str,
        timestamp: float | None = None,
    ) -> Message:
        """Append a message to a contact's conversation and return it."""
        self.get_or_create_contact(user_id)
        message = Message(
            direction=direction,
            text=text,
            **({} if timestamp is None else {"timestamp": timestamp}),
        )
        self.conversations[user_id].append(message)
        return message

    def messages_for(self, user_id: str) -> list[Message]:
        """Return the (possibly empty) message list for a contact."""
        return self.conversations.get(user_id, [])

    def select(self, user_id: str | None) -> None:
        """Set the currently open conversation (or ``None`` for no selection)."""
        if user_id is not None:
            self.get_or_create_contact(user_id)
        self.selected_contact = user_id
