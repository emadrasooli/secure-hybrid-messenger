"""Wire-protocol message schemas (Pydantic v2).

These models define the JSON shapes exchanged between clients and the relay
server (SPEC §5, §7, §8, §10). Binary fields (keys, nonces, ciphertext,
signatures) are carried as **standard base64 strings** and exposed to Python code
as raw ``bytes``. Every message carries an integer ``version`` for forward
compatibility.

Only schemas live here — no crypto and no networking. The networking layer
(later session) converts between these wire models and the raw-bytes structures
in :mod:`crypto_core` (e.g. :class:`crypto_core.prekeys.PreKeyBundlePublic`).
"""

from __future__ import annotations

import base64
from typing import Annotated, Literal, Union

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
)

#: Current wire-protocol version. Bump on any breaking schema change.
PROTOCOL_VERSION: int = 1

#: Maximum size (bytes) of a single wire frame the relay accepts. Larger frames
#: are rejected at the transport layer and by the server's read loop. This is a
#: transport bound, not a schema change, so it does not affect PROTOCOL_VERSION.
MAX_FRAME_BYTES: int = 256 * 1024


# --------------------------------------------------------------------------- #
# Base64 <-> bytes field type
# --------------------------------------------------------------------------- #
def _b64_decode(value: object) -> bytes:
    """Decode a standard (padded) base64 string to bytes; pass bytes through."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        try:
            # binascii.Error (raised on malformed input) subclasses ValueError.
            return base64.b64decode(value, validate=True)
        except ValueError as exc:
            raise ValueError("invalid base64") from exc
    raise ValueError("expected a base64 string or bytes")


def _b64_encode(value: bytes) -> str:
    """Encode bytes as a standard (padded) base64 string for JSON output."""
    return base64.b64encode(value).decode("ascii")


#: bytes that (de)serialize as standard base64 in JSON, raw bytes in Python.
Base64Bytes = Annotated[
    bytes,
    BeforeValidator(_b64_decode),
    PlainSerializer(_b64_encode, return_type=str, when_used="json"),
]


def _exact_length(n: int) -> "AfterValidator":
    def _check(value: bytes) -> bytes:
        if len(value) != n:
            raise ValueError(f"expected exactly {n} bytes, got {len(value)}")
        return value

    return AfterValidator(_check)


#: A 32-byte key (X25519 / Ed25519 public key).
Key32 = Annotated[Base64Bytes, _exact_length(32)]
#: A 64-byte Ed25519 signature.
Signature64 = Annotated[Base64Bytes, _exact_length(64)]
#: A 12-byte AES-GCM nonce.
Nonce12 = Annotated[Base64Bytes, _exact_length(12)]


class ProtocolModel(BaseModel):
    """Base for all wire models: forbids unknown fields and carries a version."""

    model_config = ConfigDict(extra="forbid")

    version: int = PROTOCOL_VERSION


# --------------------------------------------------------------------------- #
# Key material (SPEC §5)
# --------------------------------------------------------------------------- #
class OneTimePreKeyPublic(ProtocolModel):
    """A single published one-time prekey (id + public key)."""

    key_id: int = Field(ge=0)
    public: Key32


class PreKeyBundle(ProtocolModel):
    """A responder's published prekey bundle (SPEC §5).

    The initiator MUST verify ``signed_prekey_signature`` against ``signing_key``
    (done in the crypto layer) before deriving any key from this bundle.
    """

    user_id: str
    identity_key: Key32              # IK_dh public (X25519)
    signing_key: Key32               # IK_sign public (Ed25519)
    signed_prekey_id: int = Field(ge=0)
    signed_prekey: Key32             # SPK public (X25519)
    signed_prekey_signature: Signature64
    one_time_prekey_id: int | None = Field(default=None, ge=0)
    one_time_prekey: Key32 | None = None


# --------------------------------------------------------------------------- #
# Message content (SPEC §7, §8.4, §10.1)
# --------------------------------------------------------------------------- #
class EncryptedEnvelope(ProtocolModel):
    """An AES-256-GCM-encrypted application message (SPEC §8.4)."""

    type: Literal["envelope"] = "envelope"
    sender_id: str
    recipient_id: str
    message_number: int = Field(ge=0)
    nonce: Nonce12
    ciphertext: Base64Bytes = Field(min_length=16)  # includes the 16-byte GCM tag


class InitialMessage(ProtocolModel):
    """The X3DH handshake envelope that opens a session (SPEC §7).

    Carries Alice's public X3DH material plus the first encrypted message so the
    handshake and first payload travel together.
    """

    type: Literal["initial"] = "initial"
    sender_id: str
    recipient_id: str
    identity_key: Key32              # IK_A dh public
    signing_key: Key32               # IK_A sign public
    ephemeral_key: Key32             # EK_A public
    signed_prekey_id: int = Field(ge=0)         # Bob's SPK id used
    one_time_prekey_id: int | None = Field(default=None, ge=0)  # Bob's OPK id used
    message: EncryptedEnvelope


class FileChunk(ProtocolModel):
    """One encrypted chunk of a file transfer (SPEC §10.1)."""

    type: Literal["file_chunk"] = "file_chunk"
    file_id: str
    filename: str | None = None      # present only on chunk_index == 0
    chunk_index: int = Field(ge=0)
    total_chunks: int = Field(ge=1)
    nonce: Nonce12
    ciphertext: Base64Bytes = Field(min_length=16)


#: Payload a relay carries end-to-end: either a handshake or a normal envelope.
RelayPayload = Annotated[
    Union[InitialMessage, EncryptedEnvelope], Field(discriminator="type")
]


# --------------------------------------------------------------------------- #
# Server control messages (relay protocol — implemented in a later session, SPEC §10)
# --------------------------------------------------------------------------- #
class RegisterRequest(ProtocolModel):
    """client -> server: publish identity keys and an initial prekey supply."""

    type: Literal["register"] = "register"
    user_id: str
    identity_key: Key32
    signing_key: Key32
    signed_prekey_id: int = Field(ge=0)
    signed_prekey: Key32
    signed_prekey_signature: Signature64
    one_time_prekeys: list[OneTimePreKeyPublic] = Field(default_factory=list)


class RegisterResponse(ProtocolModel):
    """server -> client: registration acknowledgement."""

    type: Literal["register_ok"] = "register_ok"
    user_id: str
    accepted_one_time_prekeys: int = Field(ge=0)


class FetchBundleRequest(ProtocolModel):
    """client -> server: request a peer's prekey bundle (consumes one OPK)."""

    type: Literal["fetch_bundle"] = "fetch_bundle"
    user_id: str  # the peer whose bundle is requested


class FetchBundleResponse(ProtocolModel):
    """server -> client: the requested prekey bundle."""

    type: Literal["bundle"] = "bundle"
    bundle: PreKeyBundle


class SendMessageRequest(ProtocolModel):
    """client -> server: relay a handshake/message to ``recipient_id``."""

    type: Literal["send"] = "send"
    recipient_id: str
    payload: RelayPayload


class DeliverMessage(ProtocolModel):
    """server -> client: push a queued handshake/message from ``sender_id``."""

    type: Literal["deliver"] = "deliver"
    sender_id: str
    payload: RelayPayload


class PresenceUpdate(ProtocolModel):
    """server -> client: a peer's online/offline state changed."""

    type: Literal["presence"] = "presence"
    user_id: str
    online: bool


class ErrorMessage(ProtocolModel):
    """server -> client: a structured error response."""

    type: Literal["error"] = "error"
    code: str
    reason: str


#: Any control message, discriminated on ``type`` for convenient parsing.
ControlMessage = Annotated[
    Union[
        RegisterRequest,
        RegisterResponse,
        FetchBundleRequest,
        FetchBundleResponse,
        SendMessageRequest,
        DeliverMessage,
        PresenceUpdate,
        ErrorMessage,
    ],
    Field(discriminator="type"),
]

#: Messages the relay accepts from a client (it rejects anything else).
ClientToServer = Annotated[
    Union[RegisterRequest, FetchBundleRequest, SendMessageRequest],
    Field(discriminator="type"),
]

#: Messages a client accepts from the relay.
ServerToClient = Annotated[
    Union[
        RegisterResponse,
        FetchBundleResponse,
        DeliverMessage,
        PresenceUpdate,
        ErrorMessage,
    ],
    Field(discriminator="type"),
]

__all__ = [
    "PROTOCOL_VERSION",
    "MAX_FRAME_BYTES",
    "Base64Bytes",
    "Key32",
    "Signature64",
    "Nonce12",
    "ProtocolModel",
    "OneTimePreKeyPublic",
    "PreKeyBundle",
    "EncryptedEnvelope",
    "InitialMessage",
    "FileChunk",
    "RelayPayload",
    "RegisterRequest",
    "RegisterResponse",
    "FetchBundleRequest",
    "FetchBundleResponse",
    "SendMessageRequest",
    "DeliverMessage",
    "PresenceUpdate",
    "ErrorMessage",
    "ControlMessage",
    "ClientToServer",
    "ServerToClient",
]
