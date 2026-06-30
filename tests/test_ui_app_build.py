"""Display-free tests for the Flet view layer.

Flet controls can be instantiated without a running app, so the pure ``build_*``
helpers and the app's initial view construction are testable headlessly. A
MagicMock stands in for the Flet ``Page``.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import flet as ft

from client.ui.app import (
    MessengerApp,
    build_contacts_list,
    build_message_bubble,
    build_messages_view,
    sanitize_user_id,
)
from client.ui.state import Contact, Message


def test_sanitize_user_id() -> None:
    assert sanitize_user_id("alice") == "alice"
    assert sanitize_user_id("a/b\\c:d") == "a_b_c_d"
    assert sanitize_user_id("  ") == "default"


def test_message_bubble_alignment_differs_by_direction() -> None:
    sent = build_message_bubble(Message(direction="sent", text="hi"))
    received = build_message_bubble(Message(direction="received", text="yo"))
    assert isinstance(sent, ft.Row)
    assert sent.alignment == ft.MainAxisAlignment.END
    assert received.alignment == ft.MainAxisAlignment.START


def test_messages_view_has_one_control_per_message() -> None:
    msgs = [Message(direction="sent", text="a"), Message(direction="received", text="b")]
    view = build_messages_view(msgs)
    assert isinstance(view, ft.ListView)
    assert len(view.controls) == 2


def test_contacts_list_marks_selection_and_warning() -> None:
    contacts = [
        Contact(user_id="alice", online=True, fingerprint="FP", verified=True),
        Contact(user_id="bob", fingerprint="FP2", fingerprint_changed=True),
    ]
    tiles = build_contacts_list(contacts, selected="alice", on_select=lambda _u: None)
    assert len(tiles) == 2
    # Selected contact tile gets a highlight background.
    assert tiles[0].bgcolor is not None
    assert tiles[1].bgcolor is None


def test_app_build_constructs_setup_view_with_mock_page() -> None:
    page = MagicMock()
    app = MessengerApp(page, default_server_url="ws://127.0.0.1:8765/ws", keystore_base=Path("/tmp/x"))
    app.build()
    # The setup view was added and the page rendered.
    assert page.add.called
    assert page.update.called
    # No controller exists until the user connects.
    assert app.controller is None
