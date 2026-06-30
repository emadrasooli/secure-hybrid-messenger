"""Honest-but-curious relay server (FastAPI + WebSockets), SPEC §10.

The relay stores published prekey bundles and forwards opaque ciphertext between
clients. It **never** sees plaintext and cannot forge messages: every payload it
handles is either public key material or AES-256-GCM ciphertext authenticated
under a key derived end-to-end by the clients.

State is in-memory only this session (no persistence). There is no client
authentication — a connection claims its ``user_id`` in its ``RegisterRequest``.
This is consistent with the threat model (E2EE does not rely on the server
authenticating clients); real deployments would add transport-level auth.
``# TODO: client auth + persistence`` in later sessions.

Per-connection writes go through a dedicated writer task draining an outbox queue,
so a payload addressed to a peer (produced by *another* connection's handler) is
never written to that peer's socket concurrently with anything else.
"""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from dataclasses import dataclass, field

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from pydantic import TypeAdapter, ValidationError

from shared.protocol import (
    MAX_FRAME_BYTES,
    ClientToServer,
    DeliverMessage,
    ErrorMessage,
    FetchBundleRequest,
    FetchBundleResponse,
    OneTimePreKeyPublic,
    PreKeyBundle,
    PresenceUpdate,
    RegisterRequest,
    RegisterResponse,
    SendMessageRequest,
)

logger = logging.getLogger(__name__)

# Parser for the subset of messages the relay accepts from clients (discriminated
# on the ``type`` field). Anything else is rejected with an ErrorMessage.
_INBOUND: TypeAdapter[ClientToServer] = TypeAdapter(ClientToServer)


@dataclass
class StoredBundle:
    """A user's published key material plus the pool of unused one-time prekeys."""

    user_id: str
    identity_key: bytes
    signing_key: bytes
    signed_prekey_id: int
    signed_prekey: bytes
    signed_prekey_signature: bytes
    one_time_prekeys: "deque[OneTimePreKeyPublic]" = field(default_factory=deque)


@dataclass
class Connection:
    """An online client: its socket and an outbox drained by a writer task."""

    user_id: str
    websocket: WebSocket
    outbox: "asyncio.Queue[str]"


class RelayHub:
    """In-memory relay state: bundles, online connections, and offline queues."""

    def __init__(self) -> None:
        self.bundles: dict[str, StoredBundle] = {}
        self.connections: dict[str, Connection] = {}
        self.offline_queues: dict[str, list[str]] = {}
        # Audit trail of every raw inbound frame the server saw. Used by tests to
        # prove the relay only ever handles ciphertext / public keys, never
        # plaintext. Unbounded by design for the monograph; bound in production.
        self.audit_log: list[str] = []

    # ---- registration & bundles ----------------------------------------- #
    def register(self, request: RegisterRequest) -> int:
        """Store/replace a user's bundle. Returns the number of OPKs now available.

        Re-registration with an empty ``one_time_prekeys`` list (a reconnect)
        keeps the existing OPK pool; a non-empty list replaces it.
        """
        existing = self.bundles.get(request.user_id)
        if request.one_time_prekeys:
            opks: deque[OneTimePreKeyPublic] = deque(request.one_time_prekeys)
        elif existing is not None:
            opks = existing.one_time_prekeys
        else:
            opks = deque()
        self.bundles[request.user_id] = StoredBundle(
            user_id=request.user_id,
            identity_key=request.identity_key,
            signing_key=request.signing_key,
            signed_prekey_id=request.signed_prekey_id,
            signed_prekey=request.signed_prekey,
            signed_prekey_signature=request.signed_prekey_signature,
            one_time_prekeys=opks,
        )
        return len(opks)

    def build_bundle(self, user_id: str) -> PreKeyBundle | None:
        """Return a peer's bundle, consuming one one-time prekey if available.

        Invariant: each call hands out at most one OPK and removes it from the
        pool, so a one-time prekey is never given to two initiators.
        """
        stored = self.bundles.get(user_id)
        if stored is None:
            return None
        opk = stored.one_time_prekeys.popleft() if stored.one_time_prekeys else None
        return PreKeyBundle(
            user_id=stored.user_id,
            identity_key=stored.identity_key,
            signing_key=stored.signing_key,
            signed_prekey_id=stored.signed_prekey_id,
            signed_prekey=stored.signed_prekey,
            signed_prekey_signature=stored.signed_prekey_signature,
            one_time_prekey_id=opk.key_id if opk is not None else None,
            one_time_prekey=opk.public if opk is not None else None,
        )

    # ---- delivery -------------------------------------------------------- #
    async def deliver(self, recipient_id: str, message: DeliverMessage) -> None:
        """Forward ``message`` to the recipient if online, else queue it."""
        text = message.model_dump_json()
        conn = self.connections.get(recipient_id)
        if conn is not None:
            await conn.outbox.put(text)
        else:
            self.offline_queues.setdefault(recipient_id, []).append(text)

    async def flush_offline_queue(self, conn: Connection) -> None:
        """Deliver any messages queued while ``conn``'s user was offline."""
        for text in self.offline_queues.pop(conn.user_id, []):
            await conn.outbox.put(text)

    # ---- presence -------------------------------------------------------- #
    async def announce_presence(self, user_id: str, *, online: bool) -> None:
        """Notify all other online users that ``user_id`` changed presence."""
        text = PresenceUpdate(user_id=user_id, online=online).model_dump_json()
        for other_id, conn in self.connections.items():
            if other_id != user_id:
                await conn.outbox.put(text)

    async def send_roster_to(self, conn: Connection) -> None:
        """Tell a just-connected user which peers are currently online."""
        for other_id in self.connections:
            if other_id != conn.user_id:
                await conn.outbox.put(
                    PresenceUpdate(user_id=other_id, online=True).model_dump_json()
                )


async def _writer(connection: Connection) -> None:
    """Drain a connection's outbox to its socket. The sole writer for that socket."""
    try:
        while True:
            text = await connection.outbox.get()
            await connection.websocket.send_text(text)
    except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
        # Socket closed or task cancelled on teardown — nothing to do.
        return


def create_app() -> FastAPI:
    """Build a FastAPI app with a fresh :class:`RelayHub` on ``app.state.hub``."""
    app = FastAPI(title="SecureHybridMessenger relay")
    hub = RelayHub()
    app.state.hub = hub

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.websocket("/ws")
    async def ws_endpoint(websocket: WebSocket) -> None:
        await websocket.accept()
        conn: Connection | None = None
        writer_task: asyncio.Task[None] | None = None

        async def reply(message: ErrorMessage) -> None:
            # Route through the outbox once a writer task owns the socket; before
            # registration there is no writer, so send directly. This guarantees
            # the socket is never written by two coroutines at once.
            text = message.model_dump_json()
            if conn is not None:
                await conn.outbox.put(text)
            else:
                await websocket.send_text(text)

        try:
            while True:
                data = await websocket.receive_text()
                if len(data) > MAX_FRAME_BYTES:
                    await reply(
                        ErrorMessage(
                            code="frame_too_large",
                            reason=f"frame exceeds {MAX_FRAME_BYTES} bytes",
                        )
                    )
                    continue
                hub.audit_log.append(data)

                try:
                    message = _INBOUND.validate_json(data)
                except ValidationError as exc:
                    await reply(
                        ErrorMessage(code="invalid_message", reason=str(exc)[:300])
                    )
                    continue

                if isinstance(message, RegisterRequest):
                    accepted = hub.register(message)
                    if conn is None:
                        conn = Connection(
                            user_id=message.user_id,
                            websocket=websocket,
                            outbox=asyncio.Queue(),
                        )
                        hub.connections[message.user_id] = conn
                        writer_task = asyncio.create_task(_writer(conn))
                    await conn.outbox.put(
                        RegisterResponse(
                            user_id=message.user_id,
                            accepted_one_time_prekeys=accepted,
                        ).model_dump_json()
                    )
                    await hub.send_roster_to(conn)
                    await hub.announce_presence(message.user_id, online=True)
                    await hub.flush_offline_queue(conn)

                elif conn is None:
                    await reply(
                        ErrorMessage(
                            code="not_registered",
                            reason="send a RegisterRequest before other messages",
                        )
                    )

                elif isinstance(message, FetchBundleRequest):
                    bundle = hub.build_bundle(message.user_id)
                    if bundle is None:
                        await reply(
                            ErrorMessage(
                                code="unknown_user",
                                reason=f"no bundle for {message.user_id}",
                            )
                        )
                    else:
                        await conn.outbox.put(
                            FetchBundleResponse(bundle=bundle).model_dump_json()
                        )

                elif isinstance(message, SendMessageRequest):
                    await hub.deliver(
                        message.recipient_id,
                        DeliverMessage(sender_id=conn.user_id, payload=message.payload),
                    )
        except WebSocketDisconnect:
            logger.info("client disconnected: %s", conn.user_id if conn else "<unregistered>")
        finally:
            if conn is not None:
                hub.connections.pop(conn.user_id, None)
                await hub.announce_presence(conn.user_id, online=False)
            if writer_task is not None:
                writer_task.cancel()

    return app
