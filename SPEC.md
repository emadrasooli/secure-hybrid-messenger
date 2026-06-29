# SecureHybridMessenger — Protocol Specification

**Document version:** 1
**Status:** Draft — reference for all implementation sessions
**Scope of this document:** Cryptographic protocol, message formats, and trust model.
UI, server transport, and storage are specified only where they touch the protocol.

> This is an academic monograph project. The protocol below is a *modern E2EE design*
> built from well-reviewed primitives (X25519, Ed25519, HKDF-SHA256, AES-256-GCM, X3DH).
> It is **not** an independent re-invention of cryptography and it has **not** been audited.
> See [Security Notice](#11-security-notice).

---

## 1. Design goals

1. **End-to-end confidentiality and integrity** between two endpoints, with the relay
   server unable to read or forge message contents.
2. **Asynchronous session setup**: Alice can start a session with Bob while Bob is offline,
   using prekeys Bob published in advance (X3DH).
3. **Forward secrecy**: compromise of long-term identity keys does not retroactively reveal
   past message plaintext. Achieved here with a one-way HKDF/HMAC key chain (a *simplified
   symmetric-key ratchet*). Full Double Ratchet (adding a Diffie-Hellman ratchet for
   post-compromise security) is **out of scope** for this session and is marked with
   `# TODO: full Double Ratchet` at the extension points.
4. **Cross-platform, reproducible primitives**: identical results on Linux, Windows, macOS.
5. **No RSA, no AES-CBC, no textbook hybrid encryption.**

---

## 2. Threat model

### 2.1 Adversaries in scope

| Adversary | Capability | Mitigation |
|-----------|-----------|------------|
| **Honest-but-curious server** | Stores and relays all envelopes and prekey bundles. Follows the protocol but tries to learn plaintext or sender/recipient linkage of *contents*. | All message content is encrypted end-to-end with keys the server never sees. The server only ever handles ciphertext + routing metadata. |
| **Malicious server (forgery)** | Tries to inject or modify messages, or hand out forged prekey bundles. | AES-256-GCM authenticates every message under a key derived from the X3DH shared secret; the server cannot produce a valid tag. Signed prekeys are signed with the publisher's Ed25519 identity key; a forged bundle fails signature verification. Identity binding is enforced by TOFU fingerprints (§9). |
| **Network attacker (passive/active)** | Reads, drops, reorders, replays, or injects traffic on the wire. | Transport is WSS (TLS) — see §2.3. The protocol itself assumes the transport is untrusted: GCM provides authenticated encryption, message counters + a replay window provide replay protection (§8), and reordering is tolerated by the receive chain. |

### 2.2 Out of scope

- **Endpoint compromise** — if a device or its keystore is compromised, that device's
  sessions are compromised. (Post-compromise security would require the full Double Ratchet.)
- **Side channels** — timing, power, electromagnetic, microarchitectural.
- **Metadata privacy** — the server necessarily learns who talks to whom and when.
  We do not implement sealed sender, cover traffic, or mixnet routing.
- **Denial of service** — beyond a bounded skipped-key cache (§8.3), DoS is not addressed.

### 2.3 Transport assumption

The relay server is reached over **WSS (WebSocket over TLS)**. TLS protects against passive
eavesdropping and casual tampering on the wire and is the *outer* layer. The E2EE protocol in
this document is the *inner* layer and does **not** trust TLS, the server, or the network for
confidentiality or authenticity of message contents.

---

## 3. Cryptographic primitives

| Purpose | Algorithm | Library | Notes |
|---------|-----------|---------|-------|
| Identity signing | **Ed25519** | PyNaCl (`nacl.signing`) | Long-term; signs prekeys. |
| Key agreement | **X25519** | PyNaCl (`nacl.bindings.crypto_scalarmult`) | Identity DH key, signed prekey, one-time prekeys, ephemeral key. |
| KDF | **HKDF-SHA256** | `cryptography` | Extract-then-expand. |
| Symmetric ratchet step | **HMAC-SHA256** | `cryptography` | Derives message key + next chain key. |
| AEAD | **AES-256-GCM** | `cryptography` | 12-byte random nonce per message, 16-byte tag. |
| Password KDF (storage, later session) | **Argon2id** | `argon2-cffi` | Not used by the wire protocol; protects the local keystore. |

All key material is 32 bytes unless stated. All public keys are the raw 32-byte encodings
(X25519 u-coordinate, Ed25519 compressed point). All signatures are 64 bytes.

### 3.1 Encoding conventions

- **On the wire:** every message is a Pydantic model serialized to **JSON**. All binary
  fields (keys, nonces, ciphertext, signatures) are **base64 (standard, with padding)** strings.
- **Within the protocol math:** binary fields are raw bytes.
- **Multi-byte protocol structures** (the X3DH KDF input, associated data) are built by
  **length-prefixed, version-tagged** concatenation as defined in §6 and §7 to remove any
  ambiguity about field boundaries.
- **Every wire model carries an integer `version` field** (currently `1`) so the format can
  evolve without ambiguity.

### 3.2 Length-prefix framing

Where this document writes `LP(x)` it means:

```
LP(x) = uint32_be(len(x)) || x
```

a big-endian 4-byte unsigned length followed by the raw bytes. This is used only for building
the byte strings that are fed into HKDF / signatures / GCM associated data, never on the wire
(the wire uses JSON). It guarantees that `LP(a) || LP(b) != LP(a') || LP(b')` unless
`a==a' and b==b'`, preventing concatenation-ambiguity attacks.

---

## 4. Identities and key material

Each user owns a long-term **identity** consisting of two key pairs:

```
IdentityKeyPair
├── dh   : X25519 key pair  (ik_dh_priv,  ik_dh_pub)    # used in X3DH DH steps
└── sign : Ed25519 key pair (ik_sign_priv, ik_sign_pub) # signs prekeys; anchors fingerprint
```

Rationale for two separate keys (rather than XEdDSA on a single key): it keeps the
implementation auditable and avoids the Ed25519↔X25519 birational conversion, at the cost of
one extra 32-byte public value per identity. This is an explicit, documented design choice.

### 4.1 Prekeys

Published to the server so peers can initiate sessions asynchronously:

```
SignedPreKey
├── key_id     : uint32
├── dh         : X25519 key pair (spk_priv, spk_pub)
└── signature  : Ed25519 signature by ik_sign_priv over  LP(b"SPK") || LP(spk_pub)

OneTimePreKey (OPK)
├── key_id     : uint32
└── dh         : X25519 key pair (opk_priv, opk_pub)
```

- The signed prekey is **rotated periodically** (e.g. weekly); the private key of the previous
  one is retained briefly to decrypt in-flight initial messages.
- One-time prekeys are generated in batches; the server hands out **at most one per session**
  and deletes it. When the server's OPK supply for a user is exhausted, sessions proceed
  **without** the OPK DH term (DH4 in §6 is omitted) — slightly weaker, still secure.

---

## 5. PreKeyBundle (published by the responder)

The responder (the party being contacted, "Bob") publishes a bundle. The server stores it and
serves it to initiators. Wire model: `PreKeyBundle` (see [shared/protocol.py](shared/protocol.py)).

| Field | Type (wire) | Bytes (decoded) | Meaning |
|-------|-------------|-----------------|---------|
| `version` | int | — | Protocol version (`1`). |
| `user_id` | str | — | Responder's account id (routing only). |
| `identity_key` | b64 | 32 | `ik_dh_pub` (X25519). |
| `signing_key` | b64 | 32 | `ik_sign_pub` (Ed25519). |
| `signed_prekey_id` | int | — | `key_id` of the signed prekey. |
| `signed_prekey` | b64 | 32 | `spk_pub` (X25519). |
| `signed_prekey_signature` | b64 | 64 | Ed25519 sig over `LP(b"SPK") || LP(spk_pub)`. |
| `one_time_prekey_id` | int \| null | — | `key_id` of the OPK, or null if none available. |
| `one_time_prekey` | b64 \| null | 32 | `opk_pub` (X25519), or null. |

**Initiator MUST verify** `signed_prekey_signature` against `signing_key` before using the
bundle. Failure aborts session setup (`SignatureVerificationError`).

---

## 6. X3DH — initial key agreement

Notation: `DH(a, B)` is X25519 scalar multiplication of our private scalar `a` with peer public
`B`. X25519 DH is symmetric: `DH(a, B) == DH(b, A)` when `A,B` are the public keys of `a,b`.

Roles: **Initiator = Alice** (has Bob's bundle), **Responder = Bob** (published the bundle).

### 6.1 Initiator (Alice) computes

Inputs: Alice's identity `(IK_A_dh, IK_A_sign)`, Bob's verified bundle
`(IK_B_dh, SPK_B, OPK_B?)`.

1. Verify `signed_prekey_signature` (abort on failure).
2. Generate a fresh **ephemeral** X25519 key pair `EK_A`.
3. Compute the DH terms:

   ```
   DH1 = DH(IK_A_dh, SPK_B)     # binds Alice's identity to Bob's signed prekey
   DH2 = DH(EK_A,    IK_B_dh)   # binds Alice's ephemeral to Bob's identity
   DH3 = DH(EK_A,    SPK_B)     # ephemeral ⨯ signed prekey
   DH4 = DH(EK_A,    OPK_B)     # only if an OPK was provided
   ```

4. Concatenate (no length prefix needed — every term is exactly 32 bytes, fixed order):

   ```
   KM = F || DH1 || DH2 || DH3 [|| DH4]
   ```

   where `F = 0xFF * 32` is the X25519 domain-separation prefix recommended by the X3DH spec.

5. Derive the 32-byte **shared secret** `SK`:

   ```
   SK = HKDF-SHA256(
            ikm  = KM,
            salt = 0x00 * 32,
            info = b"SecureHybridMessenger:X3DH:v1",
            L    = 32)
   ```

6. Compute the **associated data** that binds both identities to every message:

   ```
   AD = LP(IK_A_dh_pub) || LP(IK_B_dh_pub)
   ```

7. Wipe `DH1..DH4`, `KM`, and `EK_A` private key after deriving `SK`.

Alice sends an `InitialMessage` (§7) carrying `IK_A_dh_pub`, `IK_A_sign_pub`, `EK_A_pub`, the
ids of the prekeys she used, and her first ciphertext (encrypted with the session from §8).

### 6.2 Responder (Bob) computes

On receiving Alice's `InitialMessage`, Bob looks up the private keys for the referenced
`signed_prekey_id` and `one_time_prekey_id`, then computes the **same** terms with reversed
arguments:

```
DH1 = DH(SPK_B,  IK_A_dh)
DH2 = DH(IK_B_dh, EK_A)
DH3 = DH(SPK_B,  EK_A)
DH4 = DH(OPK_B,  EK_A)     # only if one_time_prekey_id was present
KM  = F || DH1 || DH2 || DH3 [|| DH4]
SK  = HKDF-SHA256(KM, salt=0x00*32, info=b"SecureHybridMessenger:X3DH:v1", L=32)
AD  = LP(IK_A_dh_pub) || LP(IK_B_dh_pub)
```

Because X25519 DH is symmetric, Bob derives an **identical** `SK` and `AD`. Bob then deletes the
consumed one-time prekey.

> **Invariant:** A passing `test_x3dh` requires `SK_Alice == SK_Bob` and `AD_Alice == AD_Bob`.

---

## 7. InitialMessage (X3DH handshake envelope)

Wire model: `InitialMessage`. Sent once, to open a session. It embeds the first
`EncryptedEnvelope` so the handshake and the first real message travel together.

| Field | Type | Bytes | Meaning |
|-------|------|-------|---------|
| `version` | int | — | `1`. |
| `sender_id` | str | — | Alice's account id. |
| `recipient_id` | str | — | Bob's account id. |
| `identity_key` | b64 | 32 | `IK_A_dh_pub`. |
| `signing_key` | b64 | 32 | `IK_A_sign_pub`. |
| `ephemeral_key` | b64 | 32 | `EK_A_pub`. |
| `signed_prekey_id` | int | — | Bob's SPK id Alice used. |
| `one_time_prekey_id` | int \| null | — | Bob's OPK id Alice used, or null. |
| `message` | object | — | The first `EncryptedEnvelope` (§8.4). |

---

## 8. Session and message encryption

After X3DH both parties hold the same 32-byte `SK`. `SK` seeds **two independent one-way key
chains**, one per direction, so the two parties never derive colliding message keys:

```
CK_A2B = HKDF-SHA256(SK, salt=0x00*32, info=b"SecureHybridMessenger:chain:A2B:v1", L=32)
CK_B2A = HKDF-SHA256(SK, salt=0x00*32, info=b"SecureHybridMessenger:chain:B2A:v1", L=32)
```

Role assignment of chains:

| Party | Sending chain | Receiving chain |
|-------|---------------|-----------------|
| Initiator (Alice) | `CK_A2B` | `CK_B2A` |
| Responder (Bob) | `CK_B2A` | `CK_A2B` |

### 8.1 Symmetric-key ratchet step

Each chain advances by one HMAC step per message, producing a one-time **message key** and the
**next chain key**:

```
message_key = HMAC-SHA256(chain_key, 0x01)
next_chain  = HMAC-SHA256(chain_key, 0x02)
```

After use, `chain_key` and `message_key` are wiped. Because HMAC-SHA256 is one-way, an attacker
who later compromises `chain_key_n` cannot recover any `message_key_i` or `chain_key_i` for
`i < n` → **forward secrecy** within the chain.

> `# TODO: full Double Ratchet` — a DH ratchet step would replace `SK`-seeded static chains
> with chains re-seeded from a fresh DH each round trip, adding post-compromise security. The
> session API exposes `their_ratchet_key` / `our_ratchet_key` placeholders for this.

### 8.2 Message number

Each message carries a monotonically increasing `message_number` (`n`, starting at 0) equal to
its index in the sender's sending chain. The receiver uses `n` to derive the matching key,
ratcheting its receive chain forward and caching keys for any skipped indices.

### 8.3 Skipped-key cache and limits

To tolerate out-of-order delivery, the receiver caches message keys for indices it ratcheted
past but has not yet seen. The cache is bounded by `MAX_SKIP = 1000` keys; a message whose
`n` would require skipping more than `MAX_SKIP` keys ahead of the current receive counter is
rejected (`MaxSkipExceededError`). This bounds memory and replay-cache DoS.

### 8.4 EncryptedEnvelope

The unit of an encrypted application message. Wire model: `EncryptedEnvelope`.

| Field | Type | Bytes | Meaning |
|-------|------|-------|---------|
| `version` | int | — | `1`. |
| `sender_id` | str | — | Routing only (not authenticated by GCM; see note). |
| `recipient_id` | str | — | Routing only. |
| `message_number` | int | — | `n`, index in sender's chain. |
| `nonce` | b64 | 12 | Random per-message GCM nonce (`os.urandom(12)`). |
| `ciphertext` | b64 | ≥16 | AES-256-GCM ciphertext **with appended 16-byte tag**. |

Encryption:

```
message_key, send_chain = ratchet(send_chain)     # §8.1
nonce       = os.urandom(12)
ciphertext  = AES-256-GCM(key=message_key, nonce=nonce, plaintext=pt, aad=AD)
n           = send_counter ; send_counter += 1
```

Decryption derives `message_key` for `n` (from cache or by ratcheting the receive chain),
then `AES-256-GCM_decrypt(message_key, nonce, ciphertext, aad=AD)`. A GCM tag failure raises
`DecryptionError` (this is the tamper-detection path).

> **Note on routing fields:** `sender_id`/`recipient_id` are transport routing metadata and are
> **not** covered by the GCM tag (the authenticated `AD` binds the cryptographic *identities*,
> §6.6, not the human-readable account strings). The cryptographic identity binding, not the
> id string, is authoritative. Later sessions may fold these ids into `AD` if desired.

### 8.5 Replay protection

The receiver maintains the set of already-accepted `message_number`s for the session. A message
whose `n` was already accepted is rejected (`ReplayError`). Combined with the monotonic counter
and the `MAX_SKIP` window, this prevents replay of captured envelopes. (GCM's per-message key
also means a replayed ciphertext can only ever match its original `n`.)

---

## 9. Identity verification — fingerprints (TOFU)

Trust on first use: the first time a peer's identity keys are seen they are pinned. Users may
verify out-of-band by comparing **fingerprints**.

```
fingerprint_input = LP(b"SecureHybridMessenger:fingerprint:v1")
                 || LP(ik_dh_pub) || LP(ik_sign_pub)
digest            = SHA-256(fingerprint_input)            # 32 bytes
```

**Display format:** the full 32-byte digest as uppercase hex, grouped into 16 blocks of 4 hex
chars separated by spaces, e.g.:

```
A1B2 C3D4 E5F6 0718 29AB CDEF 0011 2233 4455 6677 8899 AABB CCDD EEFF 0102 0304
```

The fingerprint binds **both** identity public keys, so a server that swaps either key produces
a visibly different fingerprint. A change in a pinned peer's fingerprint MUST warn the user.

---

## 10. Server control messages (relay protocol — implemented in a later session)

Defined now as Pydantic models so client and server agree on the schema. All carry `version`.
Transport is JSON text frames over WSS. These are **routing/relay** messages; their payloads
are already-encrypted envelopes or public key bundles — the server never sees plaintext.

| Message | Direction | Purpose |
|---------|-----------|---------|
| `RegisterRequest` | client → server | Publish identity public keys + a `PreKeyBundle` supply. |
| `RegisterResponse` | server → client | Ack / assigned id / accepted prekey count. |
| `FetchBundleRequest` | client → server | Ask for a peer's `PreKeyBundle` (consumes one OPK). |
| `FetchBundleResponse` | server → client | The peer's `PreKeyBundle` (or error). |
| `SendMessageRequest` | client → server | Relay an `InitialMessage` or `EncryptedEnvelope` to a peer. |
| `DeliverMessage` | server → client | Push a queued `InitialMessage`/`EncryptedEnvelope`. |
| `PresenceUpdate` | server → client | Peer online/offline notification. |
| `ErrorMessage` | server → client | Structured error (code + reason). |

`FileChunk` (§10.1) is carried inside `EncryptedEnvelope`-style flows for file transfer.

### 10.1 FileChunk

Files are split into chunks, each independently encrypted like a message. Wire model `FileChunk`:

| Field | Type | Meaning |
|-------|------|---------|
| `version` | int | `1`. |
| `file_id` | str | Random id grouping the chunks of one file. |
| `filename` | str \| null | Present on `chunk_index == 0` only. |
| `chunk_index` | int | 0-based. |
| `total_chunks` | int | Total count for reassembly. |
| `nonce` | b64 | 12-byte GCM nonce. |
| `ciphertext` | b64 | AES-256-GCM of the chunk plaintext. |

Chunk keys come from the same session chain as messages (each chunk consumes one `n`), or from
a dedicated file-transfer sub-chain in a later session. Marked `# TODO` in `session.py`.

---

## 11. Security notice

This protocol and its implementation are a **bachelor's monograph project**. While it composes
standard, well-reviewed primitives in a standard way (X3DH + a symmetric ratchet, after Signal),
it has **not** undergone independent security review or audit, omits post-compromise security
(no DH ratchet), and explicitly does not address endpoint compromise, side channels, or metadata
privacy. **Do not use it to protect real secrets.**

---

## 12. Test vectors required by the spec

Conformance is checked in [tests/](tests/):

- **X25519** — RFC 7748 §5.2 single scalar-mult known-answer test.
- **HKDF-SHA256** — RFC 5869 Test Case 1.
- **AES-256-GCM** — McGrew & Viega GCM Test Case 16 (256-bit key, with AAD).
- **X3DH** — simulated Alice & Bob derive identical `SK` and `AD`.
- **Session** — encrypt→decrypt round trip; out-of-order delivery; tamper (modified
  ciphertext) fails GCM auth; replay is rejected.
- **Fingerprint** — stable, identical for both parties, changes if a key changes.
