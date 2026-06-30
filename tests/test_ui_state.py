"""Unit tests for the Flet-free UI view-model (client.ui.state)."""

from __future__ import annotations

from client.ui.state import AppState


def _state() -> AppState:
    return AppState(self_user_id="me", self_fingerprint="AAAA BBBB")


def test_add_and_get_contact_is_idempotent() -> None:
    state = _state()
    first = state.add_contact("bob")
    second = state.add_contact("bob")
    assert first is second
    assert list(state.contacts) == ["bob"]
    assert state.messages_for("bob") == []


def test_presence_updates() -> None:
    state = _state()
    state.set_presence("bob", True)
    assert state.contacts["bob"].online is True
    state.set_presence("bob", False)
    assert state.contacts["bob"].online is False


def test_append_and_read_messages() -> None:
    state = _state()
    state.append_message("bob", "sent", "hi", timestamp=1.0)
    state.append_message("bob", "received", "yo", timestamp=2.0)
    msgs = state.messages_for("bob")
    assert [(m.direction, m.text, m.timestamp) for m in msgs] == [
        ("sent", "hi", 1.0),
        ("received", "yo", 2.0),
    ]


def test_tofu_pins_first_fingerprint() -> None:
    state = _state()
    state.record_fingerprint("bob", "FP-1")
    contact = state.contacts["bob"]
    assert contact.fingerprint == "FP-1"
    assert contact.fingerprint_changed is False
    # Seeing the same fingerprint again is a no-op.
    state.record_fingerprint("bob", "FP-1")
    assert contact.fingerprint_changed is False


def test_tofu_flags_changed_fingerprint_and_clears_verification() -> None:
    state = _state()
    state.record_fingerprint("bob", "FP-1")
    state.set_verified("bob", True)
    assert state.contacts["bob"].verified is True

    state.record_fingerprint("bob", "FP-2")  # key changed!
    contact = state.contacts["bob"]
    assert contact.fingerprint == "FP-2"
    assert contact.fingerprint_changed is True
    assert contact.verified is False  # verification revoked on change


def test_marking_verified_clears_changed_flag() -> None:
    state = _state()
    state.record_fingerprint("bob", "FP-1")
    state.record_fingerprint("bob", "FP-2")
    assert state.contacts["bob"].fingerprint_changed is True
    state.set_verified("bob", True)  # user re-confirmed the new fingerprint
    assert state.contacts["bob"].fingerprint_changed is False
    assert state.contacts["bob"].verified is True


def test_selection() -> None:
    state = _state()
    assert state.selected_contact is None
    state.select("bob")
    assert state.selected_contact == "bob"
    assert "bob" in state.contacts  # selecting creates the contact
    state.select(None)
    assert state.selected_contact is None
