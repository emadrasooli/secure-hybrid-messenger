"""Flet desktop view for SecureHybridMessenger.

This is the thin presentation layer: it renders :class:`client.ui.state.AppState`
and forwards user actions to :class:`client.ui.controller.UIController`. It contains
**no crypto and no direct websocket calls** — those live in
:class:`client.cli.MessengerClient`, reached only through the controller.

The pure ``build_*`` helpers return Flet controls from plain view-model data and
are unit-tested without a display; :class:`MessengerApp` wires them to a live page.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from pathlib import Path

import flet as ft

from client.cli import MessengerClient
from client.storage.store import MessageStore, WrongPassphraseError
from client.ui.controller import UIController
from client.ui.state import AppState, Contact, Message
from crypto_core.identity import IdentityKeyPair

logger = logging.getLogger(__name__)

_SENT_BG = ft.Colors.BLUE_200
_RECV_BG = ft.Colors.GREY_300
_WARNING_COLOR = ft.Colors.RED_400


def sanitize_user_id(user_id: str) -> str:
    """Turn a user id into a safe directory name for a per-identity keystore."""
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", user_id.strip())
    return cleaned or "default"


# --------------------------------------------------------------------------- #
# Pure builders (return Flet controls from view-model data; display-free tests)
# --------------------------------------------------------------------------- #
def build_message_bubble(message: Message) -> ft.Control:
    """Render one chat message as a left/right aligned bubble."""
    sent = message.direction == "sent"
    bubble = ft.Container(
        content=ft.Text(message.text, selectable=True),
        bgcolor=_SENT_BG if sent else _RECV_BG,
        padding=10,
        border_radius=10,
        margin=ft.margin.only(left=40 if sent else 0, right=0 if sent else 40),
    )
    return ft.Row(
        [bubble],
        alignment=ft.MainAxisAlignment.END if sent else ft.MainAxisAlignment.START,
    )


def build_messages_view(messages: list[Message]) -> ft.ListView:
    """Build the scrolling list of message bubbles."""
    return ft.ListView(
        controls=[build_message_bubble(m) for m in messages],
        expand=True,
        spacing=6,
        auto_scroll=True,
        padding=10,
    )


def build_contact_tile(
    contact: Contact, *, selected: bool, on_click: Callable[[str], None]
) -> ft.Control:
    """Render one contact row: presence dot, id, and trust indicator."""
    dot = ft.Icon(
        ft.Icons.CIRCLE,
        size=10,
        color=ft.Colors.GREEN if contact.online else ft.Colors.GREY,
    )
    if contact.fingerprint_changed:
        trust = ft.Icon(ft.Icons.WARNING, size=16, color=_WARNING_COLOR)
    elif contact.verified:
        trust = ft.Icon(ft.Icons.VERIFIED, size=16, color=ft.Colors.GREEN)
    else:
        trust = ft.Icon(ft.Icons.HELP_OUTLINE, size=16, color=ft.Colors.GREY)
    return ft.Container(
        content=ft.Row([dot, ft.Text(contact.user_id, expand=True), trust]),
        padding=8,
        border_radius=6,
        bgcolor=ft.Colors.BLUE_50 if selected else None,
        on_click=lambda _e: on_click(contact.user_id),
    )


def build_contacts_list(
    contacts: list[Contact],
    *,
    selected: str | None,
    on_select: Callable[[str], None],
) -> list[ft.Control]:
    """Build the list of contact tiles."""
    return [
        build_contact_tile(c, selected=(c.user_id == selected), on_click=on_select)
        for c in contacts
    ]


# --------------------------------------------------------------------------- #
# The application
# --------------------------------------------------------------------------- #
class MessengerApp:
    """Owns the Flet page and the controller; renders state, forwards actions."""

    def __init__(
        self,
        page: ft.Page,
        *,
        default_server_url: str,
        keystore_base: Path,
    ) -> None:
        self.page = page
        self.default_server_url = default_server_url
        self.keystore_base = keystore_base
        self.controller: UIController | None = None

        # Setup-view controls.
        self.user_id_field = ft.TextField(label="Your user id", autofocus=True, width=320)
        self.server_field = ft.TextField(
            label="Relay URL", value=default_server_url, width=320
        )
        self.passphrase_field = ft.TextField(
            label="Keystore passphrase",
            password=True,
            can_reveal_password=True,
            width=320,
            helper_text="Encrypts your identity, keys, and message history at rest.",
        )
        self.setup_status = ft.Text(color=_WARNING_COLOR)

        # Main-view controls (created in _show_main_view).
        self.contacts_list = ft.ListView(expand=True, spacing=2)
        self.messages_list = ft.ListView(expand=True, spacing=6, auto_scroll=True)
        self.add_contact_field = ft.TextField(label="Add contact (user id)", expand=True)
        self.message_field = ft.TextField(
            hint_text="Type a message…", expand=True, on_submit=self._on_send_click
        )
        self.chat_title = ft.Text("Select a contact", weight=ft.FontWeight.BOLD)
        self.chat_warning = ft.Text("", color=_WARNING_COLOR)
        self.you_label = ft.Text("")

    # ---- view construction ---------------------------------------------- #
    def build(self) -> None:
        """Show the initial setup/connect view."""
        self.page.title = "SecureHybridMessenger"
        self._show_setup_view()

    def _show_setup_view(self) -> None:
        card = ft.Card(
            content=ft.Container(
                padding=24,
                content=ft.Column(
                    [
                        ft.Text("SecureHybridMessenger", size=22, weight=ft.FontWeight.BOLD),
                        ft.Text("End-to-end encrypted chat (academic project)."),
                        self.user_id_field,
                        self.server_field,
                        self.passphrase_field,
                        ft.ElevatedButton("Connect", icon=ft.Icons.LOGIN, on_click=self._on_connect_click),
                        self.setup_status,
                    ],
                    tight=True,
                    spacing=12,
                ),
            )
        )
        self.page.controls.clear()
        self.page.add(ft.Row([card], alignment=ft.MainAxisAlignment.CENTER))
        self.page.update()

    def _show_main_view(self) -> None:
        assert self.controller is not None
        contacts_panel = ft.Container(
            width=280,
            padding=8,
            content=ft.Column(
                [
                    self.you_label,
                    ft.Row(
                        [
                            ft.OutlinedButton(
                                "My fingerprint",
                                icon=ft.Icons.FINGERPRINT,
                                on_click=lambda _e: self._open_self_fingerprint(),
                            ),
                            ft.IconButton(
                                ft.Icons.LOGOUT,
                                tooltip="Disconnect",
                                on_click=self._on_disconnect_click,
                            ),
                        ]
                    ),
                    ft.Row(
                        [
                            self.add_contact_field,
                            ft.IconButton(ft.Icons.PERSON_ADD, on_click=self._on_add_contact_click),
                        ]
                    ),
                    ft.Divider(),
                    self.contacts_list,
                ],
                expand=True,
            ),
        )
        chat_panel = ft.Container(
            expand=True,
            padding=8,
            content=ft.Column(
                [
                    ft.Row(
                        [
                            self.chat_title,
                            ft.IconButton(
                                ft.Icons.FINGERPRINT,
                                tooltip="Verify fingerprint",
                                on_click=lambda _e: self._open_peer_fingerprint(),
                            ),
                        ]
                    ),
                    self.chat_warning,
                    ft.Divider(),
                    self.messages_list,
                    ft.Row([self.message_field, ft.IconButton(ft.Icons.SEND, on_click=self._on_send_click)]),
                ],
                expand=True,
            ),
        )
        self.page.controls.clear()
        self.page.add(ft.Row([contacts_panel, ft.VerticalDivider(), chat_panel], expand=True))
        self._refresh()

    # ---- refresh (controller.on_change) --------------------------------- #
    def _refresh(self) -> None:
        if self.controller is None:
            return
        state = self.controller.state
        self.you_label.value = (
            f"You: {state.self_user_id}  ({'online' if state.connected else 'offline'})"
        )
        self.contacts_list.controls = build_contacts_list(
            list(state.contacts.values()),
            selected=state.selected_contact,
            on_select=self._on_select_contact,
        )
        selected = state.selected_contact
        if selected is None:
            self.chat_title.value = "Select a contact"
            self.chat_warning.value = ""
            self.messages_list.controls = []
        else:
            contact = state.contacts.get(selected)
            online = bool(contact and contact.online)
            self.chat_title.value = f"{selected}  ({'online' if online else 'offline'})"
            if contact and contact.fingerprint_changed:
                self.chat_warning.value = (
                    "⚠ This contact's identity key CHANGED. Re-verify the fingerprint "
                    "before trusting messages."
                )
            else:
                self.chat_warning.value = ""
            self.messages_list.controls = [
                build_message_bubble(m) for m in state.messages_for(selected)
            ]
        self.page.update()

    # ---- event handlers -------------------------------------------------- #
    def _on_connect_click(self, _e: ft.ControlEvent) -> None:
        self.page.run_task(self._connect)

    async def _connect(self) -> None:
        user_id = (self.user_id_field.value or "").strip()
        server_url = (self.server_field.value or "").strip()
        passphrase = self.passphrase_field.value or ""
        if not user_id or not server_url or not passphrase:
            self.setup_status.value = "Enter a user id, relay URL, and passphrase."
            self.page.update()
            return
        try:
            db_path = self.keystore_base / sanitize_user_id(user_id) / "messenger.db"
            store = MessageStore.open_or_create(db_path, passphrase)
            identity = store.load_identity()
            if identity is None:
                identity = IdentityKeyPair.generate()
                store.save_identity(identity)
            client = MessengerClient(user_id, identity, server_url, store=store)
            state = AppState(user_id, identity.fingerprint())
            self.controller = UIController(client, state)
            self.controller.attach_store(store)  # hydrate history + persist changes
            self.controller.on_change = self._refresh
            await self.controller.connect()
        except WrongPassphraseError:
            self.setup_status.value = "Wrong passphrase for this user id's keystore."
            self.page.update()
            return
        except Exception as exc:  # noqa: BLE001 - surface any setup failure to the user
            logger.exception("connect failed")
            self.setup_status.value = f"Could not connect: {exc}"
            self.page.update()
            return
        self.page.run_task(self.controller.pump_inbox)
        self._show_main_view()

    def _on_disconnect_click(self, _e: ft.ControlEvent) -> None:
        if self.controller is not None:
            self.page.run_task(self._disconnect)

    async def _disconnect(self) -> None:
        assert self.controller is not None
        await self.controller.disconnect()
        self.controller = None
        self._show_setup_view()

    def _on_add_contact_click(self, _e: ft.ControlEvent) -> None:
        if self.controller is None:
            return
        user_id = (self.add_contact_field.value or "").strip()
        if user_id:
            self.controller.add_contact(user_id)
            self.controller.select_contact(user_id)
            self.add_contact_field.value = ""
            self.page.update()

    def _on_select_contact(self, user_id: str) -> None:
        if self.controller is not None:
            self.controller.select_contact(user_id)

    def _on_send_click(self, _e: ft.ControlEvent) -> None:
        if self.controller is None:
            return
        peer = self.controller.state.selected_contact
        text = (self.message_field.value or "").strip()
        if peer and text:
            self.message_field.value = ""
            self.page.update()
            self.page.run_task(self.controller.send_text, peer, text)

    # ---- fingerprint dialogs -------------------------------------------- #
    def _open_self_fingerprint(self) -> None:
        if self.controller is None:
            return
        dialog = ft.AlertDialog(
            title=ft.Text("Your fingerprint"),
            content=ft.Column(
                [
                    ft.Text("Share this with contacts so they can verify you:"),
                    ft.Text(self.controller.state.self_fingerprint, selectable=True),
                ],
                tight=True,
            ),
        )
        # Set the action after the dialog exists so the handler can reference it.
        dialog.actions = [ft.TextButton("Close", on_click=lambda _e: self.page.close(dialog))]
        self.page.open(dialog)

    def _open_peer_fingerprint(self) -> None:
        if self.controller is None:
            return
        peer = self.controller.state.selected_contact
        if peer is None:
            return
        contact = self.controller.state.contacts.get(peer)
        if contact is None or contact.fingerprint is None:
            self.page.open(
                ft.AlertDialog(
                    title=ft.Text(f"{peer}"),
                    content=ft.Text("No fingerprint yet — exchange a message first."),
                )
            )
            return

        verified_switch = ft.Switch(label="I have verified this fingerprint", value=contact.verified)

        def on_toggle(_e: ft.ControlEvent) -> None:
            assert self.controller is not None
            self.controller.set_verified(peer, bool(verified_switch.value))

        verified_switch.on_change = on_toggle
        body: list[ft.Control] = [
            ft.Text(f"{peer}'s fingerprint (compare out-of-band):"),
            ft.Text(contact.fingerprint, selectable=True),
            verified_switch,
        ]
        if contact.fingerprint_changed:
            body.insert(0, ft.Text("⚠ This fingerprint CHANGED since first use!", color=_WARNING_COLOR))
        dialog = ft.AlertDialog(
            title=ft.Text("Verify contact"),
            content=ft.Column(body, tight=True),
            actions=[ft.TextButton("Close", on_click=lambda _e: self._close_and_refresh())],
        )
        self._peer_dialog = dialog
        self.page.open(dialog)

    def _close_and_refresh(self) -> None:
        if getattr(self, "_peer_dialog", None) is not None:
            self.page.close(self._peer_dialog)
        self._refresh()
