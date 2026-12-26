# Scoplen CLI (`sssh`)

This guide covers the command bundled with the desktop app. For a terminal-only
installation, see [standalone sssh](https://github.com/scoplen/sssh). Choose
one installation on your PATH and verify it in a new terminal with `sssh --version`.
The Windows installer adds its install directory to your user PATH. Restart
Windows Terminal or your editor if it was already running during installation.
Uninstall removes the entry only when Scoplen added it. On macOS, install the
`.pkg` for the application and `/usr/local/bin/sssh` together. With only a DMG
or app copy, invoke `/Applications/Scoplen.app/Contents/MacOS/sssh` directly.
The macOS installer stops when another installation owns `/usr/local/bin/sssh`.
Use the original package manager to remove that installation before switching.

## Choose a workspace

Run `sssh` in a terminal. If you have ready Personal workspaces on this device,
choose Local or the server and account shown in Scoplen. Then choose a saved
Login. If you only have Local, you go straight to its Logins. Press Enter at
either prompt to cancel. Your choice applies to this connection only.

Run `sssh profile list` to see Local, ready Personal profiles on this device
and the command-line default. The list reads only the Local catalog. Use
`--catalog-passphrase-file <path>` if you protected it with a local passphrase.
An installed profile does not prove that your device still has online access.

```sh
sssh profile list
sssh --profile local
sssh --profile <profile-uuid>
sssh host list --profile local
sssh host list --profile <profile-uuid>
```

For one command, pass `--profile local` or the device-local profile UUID.
For a shell session, set `SPL_CLI_PROFILE` to one of those values. In PowerShell
use `$env:SPL_CLI_PROFILE = 'local'` and clear it with
`Remove-Item Env:SPL_CLI_PROFILE`. On macOS use `export SPL_CLI_PROFILE=local`
and `unset SPL_CLI_PROFILE`. Substitute the profile UUID for `local` to switch.
An explicit flag takes precedence. Either setting skips the workspace prompt.
With neither set, named targets and `host list` use Local. An invalid or
unavailable selection stops the command.
For automation, pass the profile explicitly to avoid inheriting a shell choice.
The desktop selection, workspace operations and OpenSSH export are independent.

For automation, use `sssh profile list --json` and `sssh host list --json`.
These commands work alongside the desktop without starting a WebView or sync.
Each successful response is one JSON object with `version: 1`. Profile results
include `defaultProfile` and `profiles` with `id`, `kind`, and for Personal
entries, `origin` and `accountId`. Check that the configured default still
appears in the list. Host results include `profile` and one entry per saved
Login in `logins` with `loginId`, `hostId`, `host`, `username`, `address`,
`port` and `route`. Treat these values as private data, never as shell commands.
Read stdout only on exit 0. Listing failures write diagnostics to stderr and
exit 2 for invalid usage or 1 for an unavailable profile, store or I/O error.

## Set up Local from a terminal

In builds from this checkout, you can create Local and save a direct Login
without launching the desktop. Check `sssh --help` for `init` before using
these commands with an older installer. Close the desktop and other writers
first. Replace the address, key path and fingerprint with your own values.
Get the complete SHA256 host fingerprint independently from the server operator.

```sh
sssh init --profile local
sssh host add --profile local --name build --address build.example.com --user qa --port 2222 --identity-file ./id_ed25519
sssh host trust build --profile local --fingerprint "SHA256:<expected>"
sssh --profile local build uptime
```

`--identity-file` imports an unencrypted private key into the encrypted
workspace. For a password, replace the key option and path with
`--password-stdin` and pipe the exact bytes from a secret manager. A final
newline becomes part of the password. Never put credentials on the command line.
`host trust` verifies the first host key before authentication and refuses to
replace a different key. Use `--json` for structured setup results.

## Connect to a saved host

Once you have a verified Login, use the exact
name, address or Login ID. For example, for a saved
Host called `build` with a Login named `qa` on port 2222, run any of these.

```sh
sssh host list
sssh build
sssh -p 2222 qa@build
sssh qa@build:2222 uptime
sssh connect --profile <profile-uuid> <login-id>
sssh -- config
```

Use `connect` or `--` before a name that matches a subcommand. A supplied
username and port must both match. If multiple Logins or routes match,
choose a Login ID from `sssh host list`. IPv6 with a port uses `[address]:port`.
Account passwords are never CLI arguments. If Local is locked, run
`sssh --passphrase-file <local-path>` with no profile set to choose a workspace.
This file only unlocks Local. To unlock a protected Personal workspace, run
`sssh --profile <profile-uuid> --passphrase-file <personal-path>` and add
`--catalog-passphrase-file <local-path>` if Local is also protected.

Scoplen uses the saved connection and its own SSH implementation. This path
requires trusted host keys and credentials that can be used without prompts.
Use the desktop for interactive challenges, program approvals
and Organization sessions. No automatic reconnection, attached tunnels or
agent forwarding are started by the CLI. An interactive shell needs a terminal.
A remote command runs once, forwards standard input and streams standard
output and error separately. It returns the remote exit status. A connection failure or unknown result
returns 255. A remote command can also return 255. Check remote state before
retrying. Canceling either interactive picker returns 3.

## Use the desktop operations from a terminal

`sssh workspace list` discovers the native commands and events compiled into
this installation. Inspect the operation and its argument types before use.

```sh
sssh workspace describe inventory_hosts
sssh workspace run app_info
sssh workspace shell
```

Close the desktop before opening its data folder with `workspace run` or
`workspace shell`. These operations run the native workspace in the command's
own process. They need a graphical session and a system WebView for a hidden
local page and may open a system file picker or confirmation dialog. Ordinary
host and profile queries and SSH connections do not start a WebView.
Use `run` with one JSON object on standard
input. Use the persistent shell for profile selection, reviews, device setup,
SSH, file transfers and tunnels. Pipe one request per line, for example

```jsonl
{"id":1,"op":"account_profiles_snapshot"}
{"id":2,"op":"inventory_hosts","args":{"source":{"kind":"all"},"query":""}}
{"id":3,"op":"subscribe","args":{"events":["store-changed"]}}
{"id":4,"op":"interface_preferences","args":{"language":"zh-Hans"}}
```

Run `sssh workspace run interface_preferences` to see device preferences
and allowed choices. Supply one of `language`, `theme`, `scheme`,
`terminalScheme` or `custom` per call. A custom palette takes background,
foreground, cursor, selection and an array of 16 ANSI colors, all in
`#rrggbb` notation. The desktop reads them on its next launch. These settings
belong to the WebView on this device, independently of the selected account.
For terminal paste send the intended bytes with `session_input`. Reading
the system clipboard still requires an explicit action in a foreground window.

Use positive request IDs, match each reply by ID and keep the pipe open
until pending requests complete. A request can include `generation` to reject
a stale profile or `background:true` to keep reading while it runs.
`session_connect` streams channel messages using its request ID. For terminal
output, decode `message.base64`, match the first 16 bytes to the active
transport UUID, and pass only the remaining bytes to the terminal. A shell
can keep 64 terminals open alongside 32 other background operations. Send
input, prompt replies, cancellation and closure in the foreground so they
remain available even at these limits. Provide
secrets through a protected pipe, never as command-line arguments or in
shell history. Treat output as private. Use `review_local_sync` and inspect
the destination before calling `apply_local_sync`. Supply the exact selected
IDs and separate `secretIds` and `trustIds` arrays, even when empty.

## Generate or export an OpenSSH configuration

These commands work without opening the desktop.

```sh
sssh config generate --list-profiles
sssh config generate --profile local --dry-run
sssh config generate --profile local --yes
sssh config generate --profile <profile-uuid> --identity-file <login-uuid> <existing-key-path> --yes
```

Choose the device-local profile UUID printed by `--list-profiles`, rather than an Account or
vault ID. It reads only the selected existing Local namespace or ready Account's Personal
store, independently of the open desktop selection. The existing desktop data and key must
already be present. For a new Local workspace, start with `sssh init`.
Use the desktop for a required schema migration. Export does not start
synchronization or initialize missing data. `SPL_DATA_DIR` selects the same existing custom
data directory as the desktop, when needed.

For locally passphrase-protected data, use `--passphrase-file <path>`. Personal generation
may also need `--catalog-passphrase-file <path>` for the independently protected Local
catalog; listing uses only the catalog option. These files contain the complete nonempty
UTF-8 passphrase, including any spaces and final newline. Account passwords are not local
data passphrases. Passphrases are not accepted as argument values or printed.

Every generation prints the destination, a standalone Include line, compatible Logins and
their external authentication requirements, excluded rows, and each friendly alias outcome.
`--dry-run` stops after review without creating generated files or directories. Otherwise,
an interactive terminal must explicitly answer `yes`; noninteractive use requires `--yes`.
The reviewed compatible set may be partial or empty. Add the printed Include line to your
own OpenSSH config manually. Regenerate explicitly after inventory edits.

For a separate OpenSSH configuration, choose a new directory under an existing parent.
Use the same profile, passphrase and identity options as for generation.

```sh
sssh export --profile local --output ./office-ssh --dry-run
sssh export --profile local --output ./office-ssh --yes
cd ./office-ssh
ssh -F config <alias-from-review>
```

Review the resolved path, external sign-in requirements and exclusions first. A confirmed
export requires at least one compatible Login. It creates `config`, `known_hosts` and any
public Agent identity files. Keep this directory in place because the config uses absolute
paths. Existing destinations are refused. Export leaves the active Include untouched and
copies neither saved passwords nor private keys.

Run SSH from inside the directory as shown. Windows OpenSSH 9.5p2 passes a full
`-F` path containing spaces to ProxyJump's child process without quoting it.

Exit status is 0 for help, version, listing, successful review or publication; 1 for
store/unlock/verification/I/O/publication failures; 2 for invalid usage or noninteractive
publication without `--yes`; and 3 for declined interactive confirmation or EOF.
