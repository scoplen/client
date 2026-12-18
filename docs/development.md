# Build Scoplen

## Setup

Install rustup, the Node.js version in [.nvmrc](../.nvmrc) and the pnpm version in [package.json](../package.json). Use Xcode Command Line Tools on macOS or Microsoft C++ Build Tools and WebView2 on Windows. Cargo fetches shared crates from [scoplen/proto](https://github.com/scoplen/proto).

```bash
pnpm install --frozen-lockfile
pnpm dev
```

On Windows, open a new PowerShell after installing Rust so `%USERPROFILE%\.cargo\bin` is present in `PATH`. Verify with `cargo --version`; an existing terminal can be repaired for the current session with `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.

`pnpm dev` starts the frontend on port 5192 and opens the application window against it. The frontend alone (`pnpm --dir web/app dev`) shows the startup error screen, because there is no core to answer; use it only for layout work.

Set `SPL_DATA_DIR` to run the application against a separate data directory, for example a temporary one; the default is the platform's application data directory. On macOS the key of each data directory is a separate Keychain item, service `com.scoplen.client`, account `local-database-key:<directory>`.

The manual creation entry opens <https://on.airily.io/scoplen/create-instance> by default.
Set `SCOPLEN_HOSTED_PERSONAL_URL` at build time to change it or set it to an empty
string to hide the entry. Other destinations have a neutral label.
Provide an absolute HTTPS URL with a host and optional path. Leave credentials, query, and
fragment empty. Native **Create account** and **Sign in** work for self-hosted servers
with or without this setting.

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

Development builds omit the updater key and cannot check for or install updates.
For each distribution channel, provision a dedicated Tauri signing identity
once and retain it across builds. Keep the private key and its password in
the signing environment (`TAURI_SIGNING_PRIVATE_KEY` and
`TAURI_SIGNING_PRIVATE_KEY_PASSWORD`). Never ship them with the application.
The public verification key is committed in `src-tauri/tauri.conf.json`. Keep the
private key and password out of the checkout. Release jobs sign only after the tested
packages are assembled, then verify the signed manifest against this public key.

```json
{
  "bundle": { "createUpdaterArtifacts": true },
  "plugins": { "updater": { "pubkey": "<Tauri public key>", "requireSignedVersion": true } }
}
```

Set the application version to a strictly newer version before building. The release
workflow uses the committed public key and the protected signing environment. Use
`pnpm tauri build --bundles nsis` on Windows and
`pnpm tauri build --bundles app` on macOS.
Keep the resulting NSIS installer or macOS `.app.tar.gz` alongside its
`.sig`. Tauri update signatures are separate from platform code signing
and notarization. Verify that each package includes the matching `sssh`.

Prepare one manifest in a new output directory using the same signing
environment. Supply a target, artifact and stable HTTPS URL for each platform.
For example, run the following with a signed Windows build.

```bash
node scripts/prepare-desktop-update.mjs 0.1.1 update-0.1.1 windows-x86_64 Scoplen_0.1.1_x64-setup.exe https://github.com/scoplen/client/releases/download/v0.1.1/Scoplen_0.1.1_x64-setup.exe
```

Append additional triples such as `darwin-aarch64 Scoplen.app.tar.gz <url>`
in the same invocation. The script creates `latest.json` and `latest.json.sig`
locally. When publishing an approved release, make every versioned package
available at its listed URL before exposing the two manifest files at
`https://github.com/scoplen/client/releases/latest/download/`. Preserve
the exact signed bytes. A missing manifest returns an unavailable channel.

Administrators can set `{"disabled":true}` or
`{"manifestUrl":"https://mirror.example.org/scoplen/latest.json"}` in
`%ProgramData%\Scoplen\updates.json` on Windows or
`/Library/Application Support/Scoplen/updates.json` on macOS. Protect the
file with administrator-only write access. The mirror must serve the matching
`.sig` beside the manifest and use the same signing identity. Invalid policy
blocks updates. Use HTTPS URLs without credentials, queries or fragments.
