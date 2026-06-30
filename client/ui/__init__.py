"""Desktop UI package (Flet).

Layered so the logic is testable without a display:

* :mod:`client.ui.state` — Flet-free view-model (contacts, conversations, TOFU).
* :mod:`client.ui.controller` — bridges :class:`client.cli.MessengerClient` to the
  state; Flet-free, driven by the integration tests.
* :mod:`client.ui.app` — the thin Flet view that renders the state and forwards
  user actions to the controller.

Run the desktop app with ``python -m client.ui``.
"""

from client.ui.controller import UIController
from client.ui.state import AppState, Contact, Message

__all__ = ["UIController", "AppState", "Contact", "Message"]
