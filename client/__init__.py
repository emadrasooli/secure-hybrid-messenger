"""Client package.

Session 2 adds the headless core: :class:`~client.cli.MessengerClient` (identity,
X3DH session setup, send/receive over the relay) and an interactive CLI. The Flet
desktop UI arrives in session 3 and will build on this same client core.
"""

from client.cli import MessengerClient
from client.identity_store import load_or_create_identity

__all__ = ["MessengerClient", "load_or_create_identity"]
