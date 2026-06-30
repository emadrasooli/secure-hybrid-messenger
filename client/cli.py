"""Headless messenger client: identity, X3DH session setup, send/receive, CLI.

:class:`MessengerClient` is the reusable async core (driven directly by the
integration test). :func:`main` wraps it in a small interactive terminal client.

The client builds on :mod:`crypto_core` (pure crypto) and :mod:`shared.protocol`
(wire models). This module owns the *bridge* between the two: converting decoded
wire models to/from the raw-bytes crypto structures. The relay is treated as
untrusted — it only ever receives ciphertext and public keys.

Prekey private keys live in memory for the lifetime of a client object and are
reused across reconnects, so a session opened by a peer while this client was
offline can still be completed on reconnect.
``# TODO: persist prekeys + encrypt keystore in session 4.``
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from websockets.asyncio.client import ClientConnection, connect as ws_connect
from websockets.exceptions import ConnectionClosed

from client.identity_store import load_or_create_identity
from crypto_core.exceptions import CryptoError
from crypto_core.identity import IdentityKeyPair, IdentityPublicKeys
from crypto_core.prekeys import (
    OneTimePreKey,
    PreKeyBundlePublic,
    SignedPreKey,
    generate_one_time_prekeys,
)
from crypto_core.session import EncryptedMessage, Session
from crypto_core.x3dh import x3dh_initiate, x3dh_respond
from shared.protocol import (
    MAX_FRAME_BYTES,
    DeliverMessage,
    EncryptedEnvelope,
    ErrorMessage,
    FetchBundleRequest,
    FetchBundleResponse,
    InitialMessage,
    OneTimePreKeyPublic,
    PreKeyBundle,
    RegisterRequest,
    RegisterResponse,
    SendMessageRequest,
    ServerToClient,
)
from pydantic import TypeAdapter

if TYPE_CHECKING:
    from client.storage.store import MessageStore

logger = logging.getLogger(__name__)

_SERVER_ADAPTER: TypeAdapter[ServerToClient] = TypeAdapter(ServerToClient)

_DEFAULT_OPK_COUNT = 20


# --------------------------------------------------------------------------- #
# Wire <-> crypto conversions (the only place the two representations meet)
# --------------------------------------------------------------------------- #
def bundle_wire_to_public(bundle: PreKeyBundle) -> PreKeyBundlePublic:
    """Convert a wire :class:`PreKeyBundle` to the crypto :class:`PreKeyBundlePublic`."""
    return PreKeyBundlePublic(
        identity_dh_public=bundle.identity_key,
        identity_signing_public=bundle.signing_key,
        signed_prekey_id=bundle.signed_prekey_id,
        signed_prekey_public=bundle.signed_prekey,
        signed_prekey_signature=bundle.signed_prekey_signature,
        one_time_prekey_id=bundle.one_time_prekey_id,
        one_time_prekey_public=bundle.one_time_prekey,
    )


def encrypted_to_envelope(
    enc: EncryptedMessage, sender_id: str, recipient_id: str
) -> EncryptedEnvelope:
    """Wrap a crypto :class:`EncryptedMessage` in a wire :class:`EncryptedEnvelope`."""
    return EncryptedEnvelope(
        sender_id=sender_id,
        recipient_id=recipient_id,
        message_number=enc.message_number,
        nonce=enc.nonce,
        ciphertext=enc.ciphertext,
    )


def envelope_to_encrypted(envelope: EncryptedEnvelope) -> EncryptedMessage:
    """Extract the crypto :class:`EncryptedMessage` from a wire envelope."""
    return EncryptedMessage(
        message_number=envelope.message_number,
        nonce=envelope.nonce,
        ciphertext=envelope.ciphertext,
    )


def _fingerprint_of(dh_public: bytes, signing_public: bytes) -> str:
    """Compute a peer's TOFU fingerprint from its two public identity keys."""
    return IdentityPublicKeys(
        dh_public=dh_public, signing_public=signing_public
    ).fingerprint()


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
class MessengerClient:
    """Async E2EE messenger client for one ``user_id`` against one relay.

    Not thread-safe: all methods run on a single event loop. Incoming decrypted
    application messages are placed on :attr:`inbox` as ``(sender_id, plaintext)``.
    """

    def __init__(
        self,
        user_id: str,
        identity: IdentityKeyPair,
        server_url: str,
        *,
        one_time_prekey_count: int = _DEFAULT_OPK_COUNT,
        store: "MessageStore | None" = None,
    ) -> None:
        self.user_id = user_id
        self.identity = identity
        self.server_url = server_url
        self.store = store

        # Long-lived prekeys (reused across reconnects) and any prior sessions.
        # With a store they are loaded from disk so a restart can resume sessions
        # and still answer handshakes that used previously-published prekeys.
        if store is not None:
            signed_prekey = store.load_signed_prekey()
            if signed_prekey is None:
                signed_prekey = SignedPreKey.generate(identity, key_id=1)
                store.save_signed_prekey(signed_prekey)
            self.signed_prekey = signed_prekey
            self.one_time_prekeys = store.load_one_time_prekeys()
            if not self.one_time_prekeys:
                generated = generate_one_time_prekeys(1, one_time_prekey_count)
                store.save_one_time_prekeys(generated)
                self.one_time_prekeys = {opk.key_id: opk for opk in generated}
            self.sessions = store.load_sessions()
        else:
            self.signed_prekey = SignedPreKey.generate(identity, key_id=1)
            self.one_time_prekeys = {
                opk.key_id: opk
                for opk in generate_one_time_prekeys(1, one_time_prekey_count)
            }
            self.sessions = {}

        self.peer_fingerprints: dict[str, str] = {}  # TOFU: peer_id -> fingerprint
        self.online_peers: set[str] = set()
        self.inbox: "asyncio.Queue[tuple[str, bytes]]" = asyncio.Queue()
        # Optional hook (peer_id, online) fired on presence changes, so a UI can
        # react without polling. Set by the controller; default no-op.
        self.on_presence: Callable[[str, bool], None] | None = None

        self._ws: ClientConnection | None = None
        self._recv_task: asyncio.Task[None] | None = None
        self._registered = asyncio.Event()
        self._pending_bundles: dict[str, asyncio.Future[PreKeyBundle]] = {}
        self._registered_once = False

    @property
    def fingerprint(self) -> str:
        """This client's own identity fingerprint (for out-of-band verification)."""
        return self.identity.fingerprint()

    # ---- connection lifecycle ------------------------------------------- #
    async def connect(self, *, timeout: float = 10.0) -> None:
        """Open the websocket, (re)register, and wait for the server's ack."""
        self._ws = await ws_connect(self.server_url, max_size=MAX_FRAME_BYTES)
        self._registered.clear()
        self._recv_task = asyncio.create_task(self._receive_loop())
        await self._send(self._build_register())
        await asyncio.wait_for(self._registered.wait(), timeout=timeout)

    async def disconnect(self) -> None:
        """Close the socket but keep crypto state, so the client can reconnect."""
        if self._recv_task is not None:
            self._recv_task.cancel()
            try:
                await self._recv_task
            except asyncio.CancelledError:
                pass
            self._recv_task = None
        if self._ws is not None:
            await self._ws.close()
            self._ws = None

    def _build_register(self) -> RegisterRequest:
        # Upload the OPK batch only on the first registration; reconnects re-bind
        # the connection without disturbing the server's remaining OPK pool.
        if self._registered_once:
            opks: list[OneTimePreKeyPublic] = []
        else:
            opks = [
                OneTimePreKeyPublic(key_id=o.key_id, public=o.public)
                for o in self.one_time_prekeys.values()
            ]
        self._registered_once = True
        return RegisterRequest(
            user_id=self.user_id,
            identity_key=self.identity.dh_public,
            signing_key=self.identity.signing_public,
            signed_prekey_id=self.signed_prekey.key_id,
            signed_prekey=self.signed_prekey.public,
            signed_prekey_signature=self.signed_prekey.signature,
            one_time_prekeys=opks,
        )

    async def _send(
        self,
        message: RegisterRequest | FetchBundleRequest | SendMessageRequest,
    ) -> None:
        if self._ws is None:
            raise RuntimeError("client is not connected")
        await self._ws.send(message.model_dump_json())

    # ---- receive loop ---------------------------------------------------- #
    async def _receive_loop(self) -> None:
        assert self._ws is not None
        try:
            async for raw in self._ws:
                text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
                message = _SERVER_ADAPTER.validate_json(text)
                await self._handle(message)
        except (ConnectionClosed, asyncio.CancelledError):
            return

    async def _handle(self, message: ServerToClient) -> None:
        if isinstance(message, RegisterResponse):
            self._registered.set()
        elif isinstance(message, FetchBundleResponse):
            future = self._pending_bundles.pop(message.bundle.user_id, None)
            if future is not None and not future.done():
                future.set_result(message.bundle)
        elif isinstance(message, DeliverMessage):
            await self._handle_deliver(message)
        elif isinstance(message, ErrorMessage):
            logger.warning("server error %s: %s", message.code, message.reason)
            # If a bundle fetch is outstanding, surface the failure to its waiter.
            for future in self._pending_bundles.values():
                if not future.done():
                    future.set_exception(
                        RuntimeError(f"server error {message.code}: {message.reason}")
                    )
            self._pending_bundles.clear()
        else:  # PresenceUpdate
            if message.online:
                self.online_peers.add(message.user_id)
            else:
                self.online_peers.discard(message.user_id)
            if self.on_presence is not None:
                self.on_presence(message.user_id, message.online)

    def _persist_session(self, peer_id: str) -> None:
        """Persist a session's current state if a store is attached (no-op otherwise)."""
        if self.store is not None and peer_id in self.sessions:
            self.store.save_session(peer_id, self.sessions[peer_id])

    async def _handle_deliver(self, message: DeliverMessage) -> None:
        peer_id = message.sender_id
        payload = message.payload
        try:
            if isinstance(payload, InitialMessage):
                plaintext = self._accept_initial(payload)
            else:  # EncryptedEnvelope
                session = self.sessions.get(peer_id)
                if session is None:
                    logger.warning("envelope from %s with no session; dropping", peer_id)
                    return
                plaintext = session.decrypt(envelope_to_encrypted(payload))
        except CryptoError as exc:
            logger.warning("failed to process message from %s: %s", peer_id, exc)
            return
        self._persist_session(peer_id)  # receive advanced the chain
        await self.inbox.put((peer_id, plaintext))

    def _accept_initial(self, initial: InitialMessage) -> bytes:
        """Run X3DH as responder for an incoming handshake and decrypt its message."""
        if initial.signed_prekey_id != self.signed_prekey.key_id:
            raise CryptoError(
                f"initial message references unknown signed prekey {initial.signed_prekey_id}"
            )
        opk_private: bytes | None = None
        if initial.one_time_prekey_id is not None:
            opk = self.one_time_prekeys.pop(initial.one_time_prekey_id, None)
            if opk is None:
                raise CryptoError(
                    f"one-time prekey {initial.one_time_prekey_id} unknown or already used"
                )
            opk_private = opk.private
            # A one-time prekey is single-use: remove it from the store too.
            if self.store is not None:
                self.store.delete_one_time_prekey(initial.one_time_prekey_id)

        result = x3dh_respond(
            self.identity,
            self.signed_prekey.private,
            initial.identity_key,
            initial.ephemeral_key,
            opk_private,
        )
        session = Session.from_shared_key(
            result.shared_key, result.associated_data, is_initiator=False
        )
        self.sessions[initial.sender_id] = session
        self.peer_fingerprints[initial.sender_id] = _fingerprint_of(
            initial.identity_key, initial.signing_key
        )
        plaintext = session.decrypt(envelope_to_encrypted(initial.message))
        self._persist_session(initial.sender_id)
        return plaintext

    # ---- public send API ------------------------------------------------- #
    async def send(self, peer_id: str, plaintext: bytes) -> None:
        """Send ``plaintext`` to ``peer_id``, establishing a session if needed."""
        if peer_id not in self.sessions:
            await self._initiate_session(peer_id, plaintext)
            return
        enc = self.sessions[peer_id].encrypt(plaintext)
        self._persist_session(peer_id)  # send advanced the chain
        envelope = encrypted_to_envelope(enc, self.user_id, peer_id)
        await self._send(SendMessageRequest(recipient_id=peer_id, payload=envelope))

    async def _initiate_session(self, peer_id: str, first_plaintext: bytes) -> None:
        bundle = await self._fetch_bundle(peer_id)
        public_bundle = bundle_wire_to_public(bundle)
        # x3dh_initiate verifies the signed-prekey signature before any DH.
        init = x3dh_initiate(self.identity, public_bundle)
        session = Session.from_shared_key(
            init.shared_key, init.associated_data, is_initiator=True
        )
        self.sessions[peer_id] = session
        self.peer_fingerprints[peer_id] = _fingerprint_of(
            bundle.identity_key, bundle.signing_key
        )
        enc = session.encrypt(first_plaintext)
        self._persist_session(peer_id)
        envelope = encrypted_to_envelope(enc, self.user_id, peer_id)
        initial = InitialMessage(
            sender_id=self.user_id,
            recipient_id=peer_id,
            identity_key=self.identity.dh_public,
            signing_key=self.identity.signing_public,
            ephemeral_key=init.ephemeral_public,
            signed_prekey_id=init.used_signed_prekey_id,
            one_time_prekey_id=init.used_one_time_prekey_id,
            message=envelope,
        )
        await self._send(SendMessageRequest(recipient_id=peer_id, payload=initial))

    async def _fetch_bundle(self, peer_id: str, *, timeout: float = 10.0) -> PreKeyBundle:
        future: asyncio.Future[PreKeyBundle] = asyncio.get_running_loop().create_future()
        self._pending_bundles[peer_id] = future
        await self._send(FetchBundleRequest(user_id=peer_id))
        return await asyncio.wait_for(future, timeout=timeout)


# --------------------------------------------------------------------------- #
# Interactive terminal client
# --------------------------------------------------------------------------- #
async def _read_line() -> str:
    """Read one line from stdin without blocking the event loop."""
    return await asyncio.get_running_loop().run_in_executor(None, sys.stdin.readline)


async def _print_incoming(client: MessengerClient) -> None:
    while True:
        sender, plaintext = await client.inbox.get()
        try:
            text = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            text = repr(plaintext)
        print(f"\n[{sender}] {text}\n> ", end="", flush=True)


async def _run_interactive(client: MessengerClient) -> None:
    await client.connect()
    print(f"Connected as {client.user_id}.")
    print(f"Your fingerprint: {client.fingerprint}")
    print("Commands: /to <user>, /fp, /peers, /quit. Anything else is sent to the")
    print("current recipient set with /to.\n> ", end="", flush=True)

    printer = asyncio.create_task(_print_incoming(client))
    recipient: str | None = None
    try:
        while True:
            line = (await _read_line())
            if line == "":  # EOF
                break
            line = line.rstrip("\n")
            if line in ("/quit", "/exit"):
                break
            elif line == "/peers":
                print(f"online: {sorted(client.online_peers)}\n> ", end="", flush=True)
            elif line == "/fp":
                for peer, fp in client.peer_fingerprints.items():
                    print(f"  {peer}: {fp}")
                print("> ", end="", flush=True)
            elif line.startswith("/to "):
                recipient = line[4:].strip()
                print(f"recipient set to {recipient}\n> ", end="", flush=True)
            elif line.startswith("/"):
                print("unknown command\n> ", end="", flush=True)
            elif recipient is None:
                print("set a recipient first with /to <user>\n> ", end="", flush=True)
            else:
                await client.send(recipient, line.encode("utf-8"))
                print("> ", end="", flush=True)
    finally:
        printer.cancel()
        await client.disconnect()


def main(argv: list[str] | None = None) -> None:
    """Entry point for the interactive CLI client."""
    parser = argparse.ArgumentParser(description="SecureHybridMessenger CLI client")
    parser.add_argument("--user-id", required=True, help="this client's account id")
    parser.add_argument(
        "--server-url",
        default=os.environ.get("SHM_SERVER_URL", "ws://127.0.0.1:8765/ws"),
        help="relay websocket URL",
    )
    parser.add_argument(
        "--keystore",
        type=Path,
        default=None,
        help="keystore directory (default: platform_paths location)",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=os.environ.get("SHM_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.keystore is not None:
        keystore_dir = args.keystore
    else:
        from platform_paths import get_keystore_dir

        keystore_dir = get_keystore_dir()

    identity = load_or_create_identity(keystore_dir)
    client = MessengerClient(args.user_id, identity, args.server_url)
    try:
        asyncio.run(_run_interactive(client))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
