"""Message session: a simplified symmetric-key ratchet over the X3DH secret.

After X3DH both parties hold the same ``SK``. :meth:`Session.from_shared_key`
seeds two independent one-way HMAC key chains (one per direction, SPEC §8) so the
parties never derive colliding message keys. Each message advances the sender's
chain by one step (a fresh message key); the receiver derives the matching key by
its ``message_number``, caching keys for out-of-order delivery.

Forward secrecy: chain steps are one-way (HMAC-SHA256), so compromising a chain
key reveals nothing about earlier message keys. Post-compromise security (a DH
ratchet) is **out of scope** — see the ``# TODO: full Double Ratchet`` markers.

Pure crypto: no I/O. The networking layer maps :class:`EncryptedMessage` to/from
the JSON ``EncryptedEnvelope`` wire model in :mod:`shared.protocol`.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

from crypto_core import primitives
from crypto_core.exceptions import MaxSkipExceededError, ReplayError, SessionError

# Version tag for the serialized session blob (see serialize/deserialize).
_SESSION_BLOB_VERSION = 1

# Maximum number of message keys retained for out-of-order / skipped messages.
# Bounds memory and replay-cache DoS (SPEC §8.3).
MAX_SKIP: int = 1000

# Per-direction chain seeds derived from SK (SPEC §8).
_CHAIN_INFO_A2B = b"SecureHybridMessenger:chain:A2B:v1"
_CHAIN_INFO_B2A = b"SecureHybridMessenger:chain:B2A:v1"
_CHAIN_SALT = b"\x00" * primitives.HASH_LEN

# Ratchet-step constants (SPEC §8.1): message key vs. next chain key.
_RATCHET_MESSAGE_KEY = b"\x01"
_RATCHET_NEXT_CHAIN = b"\x02"


def _b64encode(data: bytes) -> str:
    """Encode bytes as standard base64 (for the JSON session blob)."""
    return base64.b64encode(data).decode("ascii")


def _b64decode(value: str) -> bytes:
    """Decode standard base64 from the JSON session blob."""
    return base64.b64decode(value)


def _kdf_chain(chain_key: bytes) -> tuple[bytes, bytes]:
    """One symmetric-ratchet step: return ``(message_key, next_chain_key)``.

    Invariant: HMAC-SHA256 is one-way, so neither output reveals ``chain_key``
    and ``next_chain_key`` does not reveal ``message_key`` — the basis of this
    chain's forward secrecy.
    """
    message_key = primitives.hmac_sha256(chain_key, _RATCHET_MESSAGE_KEY)
    next_chain_key = primitives.hmac_sha256(chain_key, _RATCHET_NEXT_CHAIN)
    return message_key, next_chain_key


@dataclass(frozen=True)
class EncryptedMessage:
    """An encrypted application message, independent of any wire format."""

    message_number: int
    nonce: bytes
    ciphertext: bytes  # AES-256-GCM output (ciphertext || 16-byte tag)


class Session:
    """Bidirectional encrypted session state for one peer.

    Construct with :meth:`from_shared_key`. Not thread-safe: a session is owned by
    a single logical conversation and mutated in order.
    """

    def __init__(
        self,
        *,
        send_chain_key: bytes,
        recv_chain_key: bytes,
        associated_data: bytes,
    ) -> None:
        self._send_chain_key = send_chain_key
        self._recv_chain_key = recv_chain_key
        self.associated_data = associated_data
        self._send_counter = 0
        self._recv_counter = 0  # next in-order message number expected from peer
        self._skipped: dict[int, bytes] = {}  # message_number -> cached message key
        # Extension points for the DH ratchet (unused in the simplified ratchet).
        self.our_ratchet_public: bytes | None = None
        self.their_ratchet_public: bytes | None = None

    @classmethod
    def from_shared_key(
        cls,
        shared_key: bytes,
        associated_data: bytes,
        *,
        is_initiator: bool,
    ) -> "Session":
        """Build a session from the X3DH ``SK`` (SPEC §8).

        Invariant: ``is_initiator`` must match the party's X3DH role. The
        initiator sends on the A→B chain and receives on B→A; the responder is
        mirrored. A role mismatch yields chains that never agree, so messages
        fail to decrypt rather than leak.
        """
        if len(shared_key) != primitives.KEY_LEN:
            raise SessionError("shared key must be 32 bytes")
        chain_a2b = primitives.hkdf_sha256(
            shared_key, length=primitives.KEY_LEN, salt=_CHAIN_SALT, info=_CHAIN_INFO_A2B
        )
        chain_b2a = primitives.hkdf_sha256(
            shared_key, length=primitives.KEY_LEN, salt=_CHAIN_SALT, info=_CHAIN_INFO_B2A
        )
        if is_initiator:
            send_chain_key, recv_chain_key = chain_a2b, chain_b2a
        else:
            send_chain_key, recv_chain_key = chain_b2a, chain_a2b
        return cls(
            send_chain_key=send_chain_key,
            recv_chain_key=recv_chain_key,
            associated_data=associated_data,
        )

    @property
    def send_counter(self) -> int:
        """Number of messages sent so far (the next message's number)."""
        return self._send_counter

    @property
    def skipped_count(self) -> int:
        """How many out-of-order message keys are currently cached."""
        return len(self._skipped)

    def encrypt(self, plaintext: bytes) -> EncryptedMessage:
        """Encrypt ``plaintext`` and advance the sending chain by one step.

        Invariant: each call consumes a fresh message key and a fresh random
        12-byte nonce, so no (key, nonce) pair is ever reused. ``associated_data``
        (the X3DH identity binding) is authenticated but not encrypted.
        """
        message_key, self._send_chain_key = _kdf_chain(self._send_chain_key)
        nonce = primitives.random_bytes(primitives.NONCE_LEN)
        ciphertext = primitives.aes256gcm_encrypt(
            message_key, nonce, plaintext, self.associated_data
        )
        number = self._send_counter
        self._send_counter += 1
        return EncryptedMessage(message_number=number, nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, message: EncryptedMessage) -> bytes:
        """Decrypt ``message``, deriving its key from ``message_number``.

        Invariants:
        * Receive-chain state is committed **only after** the GCM tag verifies,
          so a forged envelope cannot consume or skip a legitimate message's key.
        * Replay is rejected (``ReplayError``): a number at or below the watermark
          that is not in the skipped-key cache has already been accepted.
        * Skipping more than ``MAX_SKIP`` keys is refused (``MaxSkipExceededError``).
        """
        n = message.message_number
        if n < 0:
            raise SessionError("message_number must be non-negative")

        # Case 1: a key cached for an earlier out-of-order message.
        if n in self._skipped:
            message_key = self._skipped[n]
            plaintext = primitives.aes256gcm_decrypt(
                message_key, message.nonce, message.ciphertext, self.associated_data
            )
            del self._skipped[n]  # commit only after successful authentication
            return plaintext

        # Case 2: already consumed (at/below watermark, not cached) -> replay.
        if n < self._recv_counter:
            raise ReplayError(f"message number {n} was already accepted")

        # Case 3: in-order or ahead -> ratchet forward, caching skipped keys.
        # Compute prospectively; do not mutate state until the tag verifies.
        skip_ahead = n - self._recv_counter
        if len(self._skipped) + skip_ahead > MAX_SKIP:
            raise MaxSkipExceededError(
                f"decrypting message {n} would exceed MAX_SKIP={MAX_SKIP} cached keys"
            )

        chain_key = self._recv_chain_key
        newly_skipped: dict[int, bytes] = {}
        counter = self._recv_counter
        message_key = b""
        while counter <= n:
            derived_key, chain_key = _kdf_chain(chain_key)
            if counter == n:
                message_key = derived_key
            else:
                newly_skipped[counter] = derived_key
            counter += 1

        plaintext = primitives.aes256gcm_decrypt(
            message_key, message.nonce, message.ciphertext, self.associated_data
        )
        # Commit the advanced receive state now that authentication succeeded.
        self._recv_chain_key = chain_key
        self._recv_counter = counter
        self._skipped.update(newly_skipped)
        return plaintext

    # ----------------------------------------------------------------------- #
    # Persistence (pure: bytes in / bytes out; the storage layer encrypts these)
    # ----------------------------------------------------------------------- #
    def serialize(self) -> bytes:
        """Serialize the full session state to a JSON blob (UTF-8 bytes).

        Invariant: the blob contains live chain keys and cached message keys —
        it is **secret**. The caller MUST store it only inside the encrypted
        keystore/database, never in plaintext. Round-trips with :meth:`deserialize`.
        """
        state = {
            "version": _SESSION_BLOB_VERSION,
            "send_chain_key": _b64encode(self._send_chain_key),
            "recv_chain_key": _b64encode(self._recv_chain_key),
            "associated_data": _b64encode(self.associated_data),
            "send_counter": self._send_counter,
            "recv_counter": self._recv_counter,
            "skipped": {
                str(number): _b64encode(key) for number, key in self._skipped.items()
            },
            "our_ratchet_public": (
                None if self.our_ratchet_public is None else _b64encode(self.our_ratchet_public)
            ),
            "their_ratchet_public": (
                None
                if self.their_ratchet_public is None
                else _b64encode(self.their_ratchet_public)
            ),
        }
        return json.dumps(state, separators=(",", ":")).encode("utf-8")

    @classmethod
    def deserialize(cls, blob: bytes) -> "Session":
        """Reconstruct a session from :meth:`serialize` output.

        Invariant: a malformed or wrong-version blob raises
        :class:`~crypto_core.exceptions.SessionError` rather than producing a
        partially-initialised session.
        """
        try:
            obj = json.loads(blob.decode("utf-8"))
            if not isinstance(obj, dict) or obj.get("version") != _SESSION_BLOB_VERSION:
                raise SessionError("unsupported session blob version")
            send_chain_key = _b64decode(obj["send_chain_key"])
            recv_chain_key = _b64decode(obj["recv_chain_key"])
            associated_data = _b64decode(obj["associated_data"])
            if len(send_chain_key) != primitives.KEY_LEN or len(recv_chain_key) != primitives.KEY_LEN:
                raise SessionError("session blob has malformed chain keys")
            session = cls(
                send_chain_key=send_chain_key,
                recv_chain_key=recv_chain_key,
                associated_data=associated_data,
            )
            session._send_counter = int(obj["send_counter"])
            session._recv_counter = int(obj["recv_counter"])
            session._skipped = {
                int(number): _b64decode(key)
                for number, key in dict(obj["skipped"]).items()
            }
            our = obj["our_ratchet_public"]
            their = obj["their_ratchet_public"]
            session.our_ratchet_public = None if our is None else _b64decode(our)
            session.their_ratchet_public = None if their is None else _b64decode(their)
            return session
        except SessionError:
            raise
        except (ValueError, KeyError, TypeError) as exc:
            raise SessionError("could not deserialize session blob") from exc

    # ----------------------------------------------------------------------- #
    # Double Ratchet extension points (not implemented in this session)
    # ----------------------------------------------------------------------- #
    def _dh_ratchet(self, their_ratchet_public: bytes) -> None:
        """Placeholder for the DH ratchet step of the full Double Ratchet.

        A full implementation would, on seeing a new ``their_ratchet_public``,
        perform a fresh X25519 DH, derive a new root key, and reset the send/recv
        chains — providing post-compromise security. Out of scope here.
        """
        raise NotImplementedError(
            "DH ratchet not implemented (simplified symmetric ratchet only)"
        )
        # TODO: full Double Ratchet
