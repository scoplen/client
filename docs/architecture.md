# Client architecture

The desktop and [sssh](cli.md) use [Scoplen Engine](https://github.com/scoplen/engine)
to read the same encrypted inventory and enforce the same host trust and login
checks. The desktop installer includes a command built with its own version.
[Standalone sssh](https://github.com/scoplen/sssh) ships independently. Neither
command starts the installed desktop application.

| Component | Responsibility |
| --- | --- |
| [Desktop frontend](../web/app) | Renders state, collects input and sends typed commands. |
| [Application shell](../src-tauri) | Provides desktop configuration, signed updates, binding generation and the two executable entry points. |
| [Native runtime](https://github.com/scoplen/engine/tree/main/crates/scoplen-engine) | Registers workspace commands, events and binary channels and implements the CLI. |
| [Client core](https://github.com/scoplen/engine/tree/main/crates/scoplen-client-core) | Handles SSH, file transfers, local storage, account authentication and sync. |
| [Platform integration](https://github.com/scoplen/engine/tree/main/crates/scoplen-client-platform) | Wraps operating system APIs and keystores. This is the only crate permitted to use unsafe Rust. |
| [Terminal](../web/terminal/README.md) | Renders terminal bytes and sends input through a caller-owned transport. |

## IPC

The application shell exposes typed commands through Tauri. The generated
[TypeScript bindings](../web/app/src/ipc/bindings.ts) describe the command surface.
Binary channels carry terminal and transfer data. Session readiness arrives
separately from the first output, so a silent shell can still accept input.

The SSH transport sends keepalives after 30 seconds of inactivity and allows
three missed replies. This runs independently of window focus and rendering.
Interactive shells stream bounded frames without a lifetime byte limit. An
exec that collects a result buffers at most 8 MiB across stdout and stderr.
Sleep, loss of network connectivity and server-side session limits can still
end the connection. Use a remote multiplexer for work that must survive it.

The Linux monitor is opt-in per Local or Personal terminal. Rust checks the
store, session, live transport and readiness before and after each request.
A separate SSH session channel runs a fixed read-only command. It reads
aggregate Linux counters and root filesystem usage without sending PTY input.
The monitor accepts at most 4 KiB of output per sample and returns only typed
numeric fields. An unavailable channel or an invalid reading stops sampling
without closing the shell. The interface retains up to 20 samples while open.

Connection details keep at most 32 lifecycle events in memory. Event copying
includes timestamps, phase labels and retry numbers. It omits raw SSH output,
host identifiers and error text. The byte counts cover terminal output and
acknowledged input frames, including reviewed personal snippets. They exclude
SFTP, monitoring traffic and team snippets dispatched directly by Rust.

The frontend uses dedicated transient fields for passwords, passphrases and
interactive challenges. Rust keeps private keys, access tokens and decrypted
account packages out of the rendered state. It handles network access and
cryptography. A reconnect requires a new response to any interactive challenge.

**Run on active terminals** sends a single line and Enter to each selected
terminal. Check its prompt first. Only the current terminal starts selected.
Queued means the client accepted the input. Check each terminal for the
actual result. Retry only applies to rejected sends. If delivery is unknown,
inspect the terminal before sending again.

**Command history** holds up to 100 distinct commands from this panel in
memory per connection. Prefix a line with a space to skip history. Reconnecting
clears the list. Shell history and saved terminal output are separate and may
include commands echoed by the remote system.

## Data and privacy

Scoplen keeps a SQLCipher database for each Local or account namespace. The
default application data directories are `%APPDATA%\com.scoplen.client` on
Windows and `~/Library/Application Support/com.scoplen.client` on macOS.

A random 256-bit database key is protected by the macOS Keychain or by a TPM
or DPAPI on Windows. An optional local passphrase adds Argon2id protection.
**A forgotten local passphrase cannot be recovered.** Keep your account recovery
key private and offline. It is separate from the local passphrase.

**Hosts → Recent** can contain terminal output. Choose **Forget session** to
remove an ended session and its saved output from this device. Exported files,
local editor copies and recovery key files live outside the encrypted store.

When you use **Copy password** for a team invitation, Scoplen asks Windows to
exclude the password from clipboard history and cloud sync. On macOS it marks
the copy as concealed for clipboard managers that honor this convention.
Other apps can still read the current clipboard, and a manager may retain a
copy. Use a trusted device and replace the clipboard contents after pasting.
The public invitation link uses an ordinary copy. Send the password separately.

## Sync and connectivity

Direct SSH and local editing work without the sync service. After account and
key verification, the client synchronizes account changes in the background.
If notifications fail, it polls every 60 seconds. Offline changes wait for
reconnection. [Copying from Local](sync.md) requires a separate review of the
selected items, secrets and host fingerprints.

Desktop update checks are optional. The client sends no telemetry.
See the [security policy](../SECURITY.md) to report a concern.
