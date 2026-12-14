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

## Signed desktop updates

Development builds omit the updater key and cannot check for or install updates.
For each distribution channel, provision a dedicated Tauri signing identity
once and retain it across builds. Keep the private key and its password in
the signing environment (`TAURI_SIGNING_PRIVATE_KEY` and
`TAURI_SIGNING_PRIVATE_KEY_PASSWORD`). Never ship them with the application.
Use a Tauri configuration overlay outside the checkout, substituting the
contents of the matching public key file for the placeholder.

```json
{
  "bundle": { "createUpdaterArtifacts": true },
  "plugins": { "updater": { "pubkey": "<Tauri public key>", "requireSignedVersion": true } }
}
```

Set the application version to a strictly newer version before building.
Use `pnpm tauri build --bundles nsis --config <overlay.json>` on Windows
and `pnpm tauri build --bundles app --config <overlay.json>` on macOS.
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
