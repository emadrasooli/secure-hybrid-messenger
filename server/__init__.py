"""Relay server package (FastAPI + WebSockets).

The honest-but-curious relay (SPEC §10): it stores prekey bundles and forwards
opaque ciphertext envelopes between clients, never seeing plaintext. Run it with
``python -m server``. State is in-memory this session; persistence and client
auth come later.
"""

from server.app import RelayHub, create_app

__all__ = ["RelayHub", "create_app"]
