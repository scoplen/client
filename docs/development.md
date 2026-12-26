# Build Scoplen

## Setup

Install rustup, the Node.js version in [.nvmrc](../.nvmrc) and the pnpm version in [package.json](../package.json). Use Xcode Command Line Tools on macOS or Microsoft C++ Build Tools and WebView2 on Windows.

One checkout is enough. Cargo fetches the revisions of
[scoplen/engine](https://github.com/scoplen/engine) and
[scoplen/proto](https://github.com/scoplen/proto) pinned in
[Cargo.toml](../Cargo.toml). The terminal-only build has its own
[instructions](https://github.com/scoplen/sssh#build).

```bash
pnpm install --frozen-lockfile
pnpm dev
```

On Windows, open a new PowerShell after installing Rust so `%USERPROFILE%\.cargo\bin` is present in `PATH`. Verify with `cargo --version`; an existing terminal can be repaired for the current session with `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.

`pnpm dev` starts the frontend on port 5192 and opens the application window against it. The frontend alone (`pnpm --dir web/app dev`) shows the startup error screen, because there is no core to answer; use it only for layout work.

Set `SPL_DATA_DIR` to run the application against a separate data directory, for example a temporary one; the default is the platform's application data directory. On macOS the key of each data directory is a separate Keychain item, service `com.scoplen.client`, account `local-database-key:<directory>`.

**Enable Sync** opens the self-hosted form first. **Sign in** and **Create account**
work independently of the build-time `SCOPLEN_HOSTED_PERSONAL_URL` setting.

| Build setting | Additional option |
| --- | --- |
| Unset or `https://on.airily.io/scoplen/create-instance` | Users can select **airily.io**. Only **Continue with airily.io** starts browser authorization. |
| Another absolute HTTPS URL with a host and optional path | **Open hosted setup** opens that URL. Omit credentials, query and fragment. |
| Empty or invalid | No hosted option. |

## Verify the native workspace

Use one full Engine revision for the runtime and both test dependencies.
Keep the runtime's default features disabled here. The desktop shell supplies
the Tauri context and version resources for both installed executables.
When upgrading, check that the root Cargo patches still match the Engine
revision of Proto. Update the lockfile and regenerate the TypeScript bindings
with `pnpm bindings`. Review both diffs before committing.

```sh
pnpm --filter @scoplen/app build
cargo test --locked --workspace --all-targets
cargo run --locked -p scoplen-client-app --bin sssh -- --version
cargo run --locked -p scoplen-client-app --bin sssh -- workspace describe inventory_hosts
```

The bundled command reports the desktop version. Use the same Engine revision
when comparing it with a standalone build. Keep a separate data directory for
tests and close either workspace before opening that directory in the other.

To test a first connection to a loopback peer and profile isolation, run
`pwsh -File scripts/test-cli-profile-process.ps1` on Windows or macOS. This
uses the test fixtures from the exact Engine checkout that Cargo resolved.
On macOS, first set `SCOPLEN_MACOS_TEST_KEYCHAIN=isolated` to keep test keys
in a separate keychain. The CI workflow also sets
`SCOPLEN_ENGINE_PREFERENCES` to that checkout's workspace script and runs
`web/app/test/workspace-preferences.test.ts` against the desktop readers.

## Desktop release candidates

The **Desktop release** workflow builds the desktop app and bundled `sssh`
from one revision for Apple silicon, Intel Macs and Windows x64. Set the desktop version
in `src-tauri/Cargo.toml`, its lockfile entry and `web/app/package.json`.
The shared libraries have their own version. Dispatch the workflow on
`main` with the exact release candidate version without the `v` prefix.
The unsigned Windows NSIS build runs without Apple credentials. It checks
installation, repair, command registration, startup and uninstallation.

Restrict the `macos-release` GitHub environment to the `main` branch.
Configure these environment secrets only for that repository.

| Name | Value |
| --- | --- |
| `APPLE_APPLICATION_P12` | Base64 PKCS#12 with the Developer ID Application identity |
| `APPLE_INSTALLER_P12` | Base64 PKCS#12 with the Developer ID Installer identity |
| `APPLE_P12_PASSWORD` | Password protecting both exports |
| `APPLE_NOTARY_KEY_P8` | Base64 App Store Connect team private key for notarization |
| `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_ISSUER_ID` | Matching key and issuer identifiers |

The build job runs without signing credentials. A separate runner signs
the command, app and package, requests notarization and staples the ticket.
A fresh runner checks Gatekeeper, command conflicts, installation, launch,
offline behavior and reinstallation. Inspect the final `desktop-release`
artifact, dependency inventory and GitHub attestations before publishing.
The workflow does not create a tag or publish downloads.

Use the `.pkg` for manual installs. Installing places Scoplen in
`/Applications` and links `/usr/local/bin/sssh` to the bundled command.
The package stops if another program owns the command. Keep the app in
that location and open a fresh terminal to run `sssh --version`.

## Signed desktop updates

Source builds use the public verification key in `src-tauri/tauri.conf.json`.
On macOS, updates require the application bundle. Running a standalone
executable from the build directory disables in-app updates.
The published `v0.1.0-rc.1` installers lack this key and require a
[manual upgrade](interface.md#desktop-updates).

Restrict the `desktop-updates` GitHub environment to `main`. Store
`TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` there.
Keep both out of the checkout and packages. Use the same Tauri signing
identity for release candidates and stable releases. Platform signing
and notarization are separate.

Build a strictly newer version. After installation checks, **Desktop release**
signs the Windows NSIS installer and the universal macOS `.app.tar.gz`,
both with the matching `sssh`. It signs `latest.json` and verifies all
signatures against the embedded key. Use the macOS `.pkg` for manual installs.

For an approved release, attach the tested packages, their `.sig` files,
`latest.json` and `latest.json.sig` to the same GitHub release tagged
`v<version>`. Keep filenames and signed bytes intact. Stable builds check
GitHub's latest stable release. Release candidates select the highest
stable or `-rc.N` version in the public release index. If either manifest
file is missing, the channel is unavailable. The signed version must match
the tag.

Administrators can set `{"disabled":true}` or
`{"manifestUrl":"https://mirror.example.org/scoplen/latest.json"}` in
`%ProgramData%\Scoplen\updates.json` on Windows or
`/Library/Application Support/Scoplen/updates.json` on macOS. Protect the
file with administrator-only write access. A mirror replaces GitHub discovery.
Serve the matching `.sig` beside the manifest. Changing a package URL requires
a new manifest signature from the trusted signer. Invalid policy blocks updates.
Use HTTPS URLs without credentials, queries or fragments.
