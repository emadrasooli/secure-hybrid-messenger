# SecureHybridMessenger

A cross-platform desktop **end-to-end encrypted messenger**, built as a
bachelor's monograph project. It implements a modern E2EE protocol — X3DH
(Extended Triple Diffie-Hellman) key agreement over X25519/Ed25519, followed by
an AES-256-GCM message session with a forward-secret HKDF/HMAC key chain. The
relay server is *honest-but-curious*: it routes ciphertext and prekey bundles but
can never read or forge message contents. The full protocol is specified in
[SPEC.md](SPEC.md), which is the source of truth for every implementation session.

The application targets Windows 10/11 end users (shipped as a PyInstaller `.exe`)
while being developed primarily on Ubuntu 24.04 in VS Code, with best-effort macOS
support. Cross-platform correctness is enforced from the first commit: all paths go
through `pathlib` + `platformdirs`, all file I/O is explicitly UTF-8, line endings
are pinned to LF via `.gitattributes`, and a GitHub Actions matrix runs the whole
test suite on **Ubuntu and Windows** (Python 3.11 and 3.12) on every push. The
project now spans the full stack: the protocol spec and cryptographic core, the
honest-but-curious relay server, a CLI client and a **Flet desktop GUI**, encrypted
local storage (SQLCipher with a documented fallback), and a packaging workflow that
produces standalone Linux and Windows executables.

---

## Architecture (ASCII)

```
                          +----------------------------------------+
                          |       Relay server (session 2)         |
                          |  FastAPI + Uvicorn + WebSockets        |
                          |  honest-but-curious: stores prekey      |
                          |  bundles, forwards opaque ciphertext    |
                          +---------------^----------^-------------+
                                  WSS/TLS |          | WSS/TLS
                       (transport, untrusted by the protocol)
                                          |          |
              +---------------------------+          +---------------------------+
              |                                                                   |
   +----------+-----------+                                        +--------------+-------+
   |   Client A (Alice)    |                                        |   Client B (Bob)      |
   |   Flet UI (session 3) |                                        |   Flet UI (session 3) |
   +-----------------------+        end-to-end encrypted            +-----------------------+
   |  shared/protocol.py    |  <----------------------------------> |  shared/protocol.py    |
   |  (Pydantic wire models)|       EncryptedEnvelope / X3DH        |  (Pydantic wire models)|
   +-----------------------+                                        +-----------------------+
   |       crypto_core/      |                                        |       crypto_core/      |
   |  primitives  identity   |                                        |  primitives  identity   |
   |  prekeys     x3dh        |   identical SK via X3DH, then          |  prekeys     x3dh        |
   |  session (ratchet)       |   per-message keys via HMAC chain      |  session (ratchet)       |
   +-----------------------+                                        +-----------------------+
   |  platform_paths/        |   keystore / db / logs / config        |  platform_paths/        |
   |  (platformdirs)         |   in OS-appropriate locations          |  (platformdirs)         |
   +-----------------------+                                        +-----------------------+
   |  SQLCipher store        |   encrypted-at-rest (session 4)        |  SQLCipher store        |
   |  (session 4)            |                                        |  (session 4)            |
   +-----------------------+                                        +-----------------------+

Layer dependency rule:  crypto_core depends on nothing in this repo (pure crypto).
                        shared/protocol depends only on Pydantic.
                        client/server build on top of both.
```

---

## Setup

> Requires **Python 3.11 or 3.12** (not 3.13 — some crypto wheels still lag).

### Ubuntu 24.04 / Debian (primary dev environment)

System dependencies for Flet window rendering and building wheels:

```bash
sudo apt update
sudo apt install -y python3-venv python3-dev build-essential \
    libffi-dev libssl-dev libgtk-3-0 libmpv-dev
```

Then the project:

```bash
git clone <repo-url>
cd secure-hybrid-messenger
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pytest
```

### Windows 10/11 (target deployment OS, occasional dev verification)

Install Python 3.11 or 3.12 from [python.org](https://www.python.org/downloads/)
(check **"Add Python to PATH"** during install). Then in PowerShell:

```powershell
git clone <repo-url>
cd secure-hybrid-messenger
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest
```

### macOS (best-effort)

```bash
brew install python@3.12
git clone <repo-url>
cd secure-hybrid-messenger
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
pytest
```

---

## Running tests

```bash
pytest            # full suite
pytest -v         # verbose (how CI runs it)
pytest tests/test_x3dh.py        # a single module
```

The crypto core is also statically checked:

```bash
pip install -e ".[dev]"          # installs mypy + pytest-asyncio pins
mypy --strict crypto_core         # crypto_core must pass --strict
```

The suite includes RFC/NIST known-answer tests (X25519 — RFC 7748, HKDF-SHA256 —
RFC 5869, AES-256-GCM — GCM spec Test Case 16), a full X3DH handshake producing an
identical shared secret on both sides, encrypt/decrypt round-trips, out-of-order
delivery, tamper detection, replay rejection, JSON wire round-trips, a localhost
relay + two-client integration test, and cross-platform writable-directory checks.

---

## Running the relay and CLI client

The relay (honest-but-curious) and a headless CLI client are runnable as of
session 2. With the venv activated, in **three terminals**:

```bash
# Terminal 1 — start the relay (defaults to 127.0.0.1:8765)
python -m server

# Terminal 2 — Alice
python -m client --user-id alice --keystore ./.keystore-alice

# Terminal 3 — Bob
python -m client --user-id bob --keystore ./.keystore-bob
```

In a client, set a recipient and type to send:

```
/to bob           # Alice: choose recipient
hello bob         # sends an end-to-end encrypted message to Bob
/fp               # show known peer fingerprints (verify out-of-band, TOFU)
/peers            # list online peers
/quit
```

Configuration (host/port/URL/log level) can also come from environment variables —
see [.env.example](.env.example). The server speaks `ws://` for local development;
put a TLS-terminating reverse proxy in front for `wss://`. The `--keystore`
directories above are just for trying two identities on one machine; omit
`--keystore` to use the OS-standard location via `platform_paths`.

---

## Running the desktop app (Flet GUI)

The graphical client renders a native window on Linux, Windows, and macOS. Start a
relay first (`python -m server`), then launch the GUI:

```bash
python -m client.ui
```

In the window: enter a **user id**, the **relay URL** (default
`ws://127.0.0.1:8765/ws`), and a **keystore passphrase**, then **Connect**. Add a
contact by user id, select it, and chat. The fingerprint button opens a dialog to
compare a contact's fingerprint out-of-band and mark it verified; if a contact's
identity key ever changes, the UI shows a prominent warning (TOFU). Identity, keys,
sessions, and full message history are persisted **encrypted at rest** and restored
on the next launch.

To try two identities on one machine, run two instances with different user ids
(each gets its own per-user encrypted store). The same passphrase unlocks the same
user's store across restarts.

> Storage uses SQLCipher (whole-database encryption) when its prebuilt wheel is
> available, and otherwise falls back automatically to plain `sqlite3` with
> application-level AES-256-GCM on every sensitive value. The passphrase is run
> through Argon2id; it is never stored.

---

## Building standalone executables

The desktop app packages into a single self-contained executable with
[`flet pack`](https://flet.dev) (which wraps PyInstaller). **PyInstaller cannot
cross-compile**, so each OS is built on its own machine.

```bash
pip install ".[build]"                       # pyinstaller + flet-cli
flet pack desktop_app.py --name SecureHybridMessenger -y
# -> dist/SecureHybridMessenger        (Linux/macOS)
# -> dist/SecureHybridMessenger.exe    (Windows)
```

For the Windows `.exe` without a Windows machine, push to GitHub: the
[build workflow](.github/workflows/build.yml) builds the app on both
`ubuntu-latest` and `windows-latest` and uploads each as a downloadable artifact
(it runs on pushes to `main`, on `v*` tags, and on manual dispatch).

> The keystore holds secrets **encrypted at rest** (session 4). Keystore
> directories, `*.key`, `*.db`, `dist/`, and `build/` are all gitignored.

---

## Cross-platform development notes

- **Day-to-day development** happens on Ubuntu in VS Code. The Flet UI window
  renders natively on the Ubuntu desktop (`python -m client.ui`).
- **Windows verification** happens via (a) GitHub Actions CI on every push, and
  (b) periodic manual testing in a Windows 10/11 VM. Microsoft provides free
  90-day evaluation VMs at
  <https://developer.microsoft.com/windows/downloads/virtual-machines>.
- The **Windows `.exe`** is built with PyInstaller (via `flet pack`). **PyInstaller
  cannot cross-compile** — the `.exe` must be built on Windows; the GitHub Actions
  `windows-latest` runner does this in [build.yml](.github/workflows/build.yml).
- **Never commit OS-specific paths.** All user-data locations (keystore, database,
  logs, config) resolve through the `platform_paths` helpers, which wrap
  `platformdirs`. Never hardcode `/tmp`, `C:\`, `~/`, or path separators.
- **Always pass `encoding="utf-8"`** to file I/O (Windows defaults to cp1252).
- **Line endings** are forced to LF by `.gitattributes` so Windows checkouts do
  not corrupt `.py`/`.md`/`.toml`/`.yml` files with CRLF.
- **SQLCipher fallback:** we depend on `sqlcipher3-wheels`, which ships prebuilt
  binaries for Linux **and** Windows (no system SQLCipher library required). If it
  ever fails to install on a given platform, the app will fall back to plain
  `sqlite3` plus app-level AES-GCM file encryption (storage layer, session 4).

---

## Project status

**Done (session 1):**

- [x] `SPEC.md` — full protocol specification (threat model, primitives, byte-level
      message formats, X3DH, ratchet, replay protection, fingerprints).
- [x] `crypto_core/` — primitives, identity + fingerprints, prekeys, X3DH, session
      ratchet, exceptions. Pure, no I/O. Passes `mypy --strict`.
- [x] `shared/protocol.py` — Pydantic v2 wire models (prekey bundle, X3DH initial
      message, encrypted envelope, file chunk, server control messages).
- [x] `platform_paths/` — cross-platform keystore/db/log/config directories.
- [x] `tests/` — RFC/NIST KATs + protocol/round-trip/tamper/replay/path tests.
- [x] `.github/workflows/test.yml` — Ubuntu + Windows × Python 3.11/3.12 CI matrix.
- [x] Project scaffolding: `pyproject.toml`, `requirements.txt`, `.gitignore`,
      `.gitattributes`, `.env.example`.

**Done (session 2):**

- [x] `server/` — honest-but-curious relay (FastAPI + WebSockets): register, fetch
      bundle (consumes one OPK), send/deliver, presence, structured errors. In-memory
      state with an offline message queue. Run with `python -m server`.
- [x] `client/cli.py` — `MessengerClient` async core (identity load/create, X3DH
      session setup, send/receive, TOFU fingerprints) + interactive CLI
      (`python -m client`).
- [x] `tests/test_integration.py` — localhost relay + two clients: offline→online
      X3DH initiation, bidirectional conversation, matching fingerprints, relay sees
      only ciphertext, replay + tamper rejection.

**Done (session 3):**

- [x] `client/ui/` — Flet desktop GUI (`python -m client.ui`), layered for headless
      testing: a Flet-free view-model (`state.py`) + controller (`controller.py`) and
      a thin view (`app.py`). Identity setup, contacts, chat, presence, and a TOFU
      fingerprint verify/warn dialog. UI state + controller unit-tested without a display.

**Done (session 4):**

- [x] `crypto_core.session` serialize/deserialize (pure) so sessions resume after a restart.
- [x] `client/storage/` — encrypted-at-rest store: Argon2id passphrase KDF, SQLCipher
      backend, and a plain-`sqlite3` + AES-256-GCM fallback. Persists identity, prekeys,
      sessions, contacts, TOFU state, and message history; wrong passphrase rejected.

**Done (session 5):**

- [x] `desktop_app.py` + [build.yml](.github/workflows/build.yml) — `flet pack`
      packaging into a standalone executable, built for Linux **and** Windows on CI
      and uploaded as artifacts. Validated locally on Linux (single 61 MB binary).

**Next:**

- [ ] File transfer (the `FileChunk` schema exists; wire it through the session).
- [ ] Full **Double Ratchet** (DH ratchet step) for post-compromise security
      (extension points marked `# TODO: full Double Ratchet`).
- [ ] App icon, signed installers, and a hosted relay deployment.

---

## Security notice

This is an **academic monograph project**. While it composes standard,
well-reviewed primitives in a standard way (X3DH + a symmetric-key ratchet, after
Signal), it **has not been independently audited**, omits post-compromise security
(no DH ratchet yet), and explicitly does not defend against endpoint compromise,
side channels, or metadata privacy (see [SPEC.md §2](SPEC.md) and §11). **Do not
use it to protect real secrets.**
