# Development

## Setup

Install rustup, Node.js 24.16.0, pnpm 11, and the Tauri prerequisites for your platform. Then:

```bash
pnpm install
pnpm dev
```

On Windows, open a new PowerShell after installing Rust so `%USERPROFILE%\.cargo\bin` is present in `PATH`. Verify with `cargo --version`; an existing terminal can be repaired for the current session with `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.

`pnpm dev` starts the frontend on port 5192 and opens the application window against it. The frontend alone (`pnpm --dir web/app dev`) shows the startup error screen, because there is no core to answer; use it only for layout work.

The Tauri webview leaves `app.security.freezePrototype` disabled because the xterm.js renderer used by `@scoplen/terminal` installs a compatibility `toString` implementation during module initialization. Freezing JavaScript prototypes makes that import fail before React can render the startup screen.

The app's `dev`, `build`, `typecheck`, and `test` scripts build the workspace terminal package first. A fresh checkout therefore does not need a separate `web/terminal` build before starting the client.

The crates in `proto` are Git dependencies. Cargo fetches them through the git CLI when `CARGO_NET_GIT_FETCH_WITH_CLI=true` is set. If `scoplen/proto` is private, CI uses the `SCOPLEN_PROTO_TOKEN` repository secret with read access.

Set `SPL_DATA_DIR` to run the application against a separate data directory, for example a temporary one; the default is the platform's application data directory. On macOS the key of each data directory is a separate Keychain item, service `com.scoplen.client`, account `local-database-key:<directory>`.

Local work against the `proto` checkout uses a Cargo `[patch]` section in an untracked `.cargo/config.toml` (`scoplen-docs/02-workspace-and-repositories.md` §6). Never commit it.

### After moving or renaming the checkout

Cargo build scripts cache absolute paths. Reusing `target/` after moving the checkout can make Tauri report `failed to read plugin permissions` with the old directory in the missing file path. Other native dependencies can retain old paths too; reinstalling pnpm packages does not clear this Cargo cache.

Stop the running development process, then run this once from the new repository directory:

```bash
cargo clean
pnpm dev
```

The first launch rebuilds the Rust dependencies. A fresh checkout does not need this cleanup.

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

Before rollout, test a previous signed installation against a staging mirror.
Check opt-in background downloads, rejection of changed bytes and old
versions, and blocked installation during an active session. Confirm that
explicit installation restarts into the new version with profiles intact,
and run `sssh --version` from a new terminal.

## Disposable OpenSSH migration integration

Run with PowerShell 7, Docker, OpenSSH `ssh` and `ssh-keygen` available:

```powershell
pwsh -NoProfile -File scripts/test-openssh-import.ps1
pwsh -NoProfile -File scripts/test-openssh-export.ps1
pwsh -NoProfile -File scripts/test-openssh-export.ps1 -CliHelper
pwsh -NoProfile -File scripts/test-cli-profile-process.ps1
```

The script starts a pinned, owned OpenSSH container with a disposable public key and reads
that fixture's actual host public keys into an ordinary known-host source. Through
the public Inventory facade, its example imports a configuration with quoted paths,
ordered Includes, repeated aliases, wildcard/negated rules and ordinary known-host keys
into a nonempty encrypted inventory. It compares evaluated endpoint/user/port values with
the installed `ssh -G`, confirms unchanged reimport without object writes, then connects
the imported Login through the public session manager. Imported trust must avoid a first-use
prompt; the session verifies real command output, PTY resizing and an exact binary SFTP
upload/list/download. A reviewed source edit updates the existing Host and Login identities.
The importer must leave all source files unchanged. Success removes owned temporary files
and the container; failure stops the owned container and retains private diagnostics.

The export check creates an encrypted source key and disposable password, then asks the public
Inventory facade for a standard export. The installed unmodified OpenSSH client consumes that
configuration for real password, encrypted source-file, exact-key Agent and Jump command execution.
The Agent uses an owned socket or named pipe and advertises a decoy before the selected key;
the user's system agent is never changed. The native OpenSSH askpass program is the fixture
executable itself and reads only disposable prompt input. A Host with wrong independent trust
at the same endpoint and a Host without saved trust must both fail strict verification, including
on the non-default fixture port. Fresh import automatically recovers private-source and public
Agent rows; password rows explicitly select a saved password Credential. Successful runs
remove their owned container and files. Failed evidence remains local.

With `-CliHelper`, the test also checks `sssh` against the disposable SSH server.
It verifies exact Login selection, ambiguity and trust refusals, separate
output streams and a nonzero command exit status.
The export check repeats those connections through both the
generated Include and the standalone `sssh export` config. Export must leave the
active wrapper and fixture user config unchanged. Keep spaces in the export path.
Check its absolute path with `ssh -G`, then connect from inside it using
`ssh -F config` so the ProxyJump subprocess receives a single file argument.
On Windows or macOS the separate profile script uses the built helper with a
live Local store and two installed
Personal Accounts. It verifies exact passphrases, selected inventory, read-only
database access, refusal to replace files and continued desktop access. Package,
JSON/age and native file-picker acceptance remain separate.

`inventory::openssh::tests` covers explicit saved-Credential selection, unsupported implicit
identities, multiple-key choice, source/inventory changes, atomic refusal, route mapping,
complete unsupported reports, bounded input and recursive Includes. Trust regressions cover
conflicting and revoked keys, HostName changes and removing source trust while preserving
manual trust. Rendered import interaction and native file-picker acceptance are separate
from this public-core/OpenSSH check.

## Disposable SSH Agent forwarding integration

Run with PowerShell 7, Docker and `ssh-keygen` available:

```powershell
pwsh -NoProfile -File scripts/test-ssh-agent-forwarding.ps1
```

The fixture uses a fresh owned source Agent socket or named pipe with two disposable
identities, plus two pinned OpenSSH listeners. It never changes the system Agent.
The saved Login starts with forwarding off. A saved edit preserves the live choice;
reconnect captures the new opt-in and exposes exactly the selected public key.
Real second-hop SSH runs concurrently with binary SFTP and attached Local, Remote and
Dynamic traffic. Stopping Remote preserves Agent signing and Files. Agent management,
extensions and other-key signing must be refused
without reaching the source, and a source signing refusal must preserve later use.
Turning the saved flag off takes effect on reconnect. Closing a final held signature
must release its source connection and reject late terminal input. Successful runs
remove their owned container and temporary files; failed evidence remains local.

Targeted Rust tests cover preflight selection, target-only opt-in, reply ordering,
live authorization and forbidden forwarded operations. Login and Team authoring
interface tests cover disabled choices, consent preservation and clearing unsupported
saved flags. These tests do not establish rendered or native platform acceptance.

## Disposable Personal server integration

### Existing-Device password change

Use a new disposable strict HTTPS deployment with registration enabled, independently
for SQLite and PostgreSQL. The private descriptor has exactly `disposable: true`,
`origin` (`https://localhost:<port>`), `operator_lifecycle_verified: true` and
`ca_certificate` (an absolute PEM path). The operator supplies frozen binary evidence
separately; the client consumes only this bounded descriptor and CA, never server source.

```powershell
$env:SCOPLEN_LIVE_PASSWORD_CHANGE_DEPLOYMENT = '<absolute descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::password_change::live_existing_device_password_change -- --exact --test-threads=1
```

The scenario registers a new Account, installs two independent native Devices and uploads
a Personal Host before changing the password twice through the public Rust facade. Both
original Devices continue synchronizing signed encrypted edits of that Host after each
change, and a third Device admitted with the final password downloads the same Host.
It rejects the old password and checks immutable provenance, unchanged roots and Device
identities, monotone generation, continued native sessions and fresh Device authentication,
exact confirmation without an access session, and admission into the same Account/vault. The server's
separate acceptance owns browser logout, operator restart and cross-database transaction
fault evidence. Passing these checks does not establish native rendered Settings acceptance.

### Password registration and independent-device sign-in

Use a fresh empty disposable HTTPS deployment with Account registration enabled. The client
creates its own Account and independent Device identities through public APIs; no preconfirmed
profiles, invitation, existing device, SMTP or identity database seed is used.

The private descriptor has exactly `disposable: true`, `origin` (`https://localhost:<port>`) and
`ca_certificate` (an absolute PEM path). Set `SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT` to its absolute
file path. The descriptor is bounded to 8 KiB and the CA to 64 KiB. Test CA trust is confined
to this client; use a separate fresh descriptor/deployment for each database backend.

Run the Personal-only scenario on a deployment with team creation disabled.

```powershell
$env:SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT = '<absolute descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::live_personal_only_password_registration_and_device_sync -- --exact --test-threads=1
```

The scenario exports and confirms a generated recovery key before registration, authenticates
and installs the first Device, then rejects a wrong password on an independent Local directory.
After the documented first-denial cooldown, correct password sign-in admits a fresh Device to
the same Account/vault. Both devices rotate native refresh credentials, verify signed membership,
exchange reviewed encrypted Host data and a second-device edit, and durably acknowledge progress.
Local-only Hosts stay outside both Account stores; retained keys and synchronized data verify
after Account reopen. The same scenario registers an unrelated Account on the same server. Its
verified session lists only its own Personal vault; fresh authenticated requests in both
directions cannot read the other Account's vault keys and return the same not-found problem as
an absent vault. Reviewed Host uploads remain confined to their Account, and all three Devices
continue normal synchronization after the denied reads. This covers Personal discovery, key
reads and ordinary inventory separation.

To verify both Personal sync and team behavior, use a fresh disposable deployment with team
creation enabled and run the combined scenario.

```powershell
$env:SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT = '<absolute descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::live_password_registration_and_independent_device_sync -- --exact --test-threads=1
```

Both Devices create teams, discover the same current memberships and read an individual team.
One Device saves a name with its captured ETag. The other Device's stale edit is refused,
an unchanged-name save preserves the Resource, and explicit discovery agrees after reopening.
Nonempty membership snapshots survive real refresh and the existing Personal key/Host
synchronization checks. The unrelated Account discovers only its own team. Foreign-team reads
match the absent-team response in both directions, and foreign name updates return the fixed
unavailable-team failure. Ordinary Personal Host creation
refuses the Account's own Organization vault and preserves its inventory and outbound queue.
One successful creation response is deliberately withheld from the local reducer, retaining its
original unknown operation. After Account close/reopen, explicit replay confirms that same team without a duplicate
and preserves its original request bytes and retry deadline. Team inventory, invitations, asset
policy, foreign asset writes and the complete isolation matrix remain separate checks.
Local store protection uses test passphrases, not native keystore acceptance.
Passwords and account names are generated per run and are not printed. Successful owned client
fixtures are removed; failures retain the original encrypted stores and pending state.
This core integration check does not establish native desktop interaction, native picker or
macOS feature acceptance.

### Automatic Personal Host creation

With a fresh disposable HTTPS deployment and the same private account descriptor, run the
ordinary Add host intent on one signed-in Device and observe the second Device's open
inventory subscription. The two runtime owners use authenticated notifications. The scenario
verifies each Device's independent store, the received Host and default Login, the isolation
of an existing device-local SSH key, and denial for a different Account.

The standard disposable deployment uses `https://localhost:<port>` and listens on IPv4
loopback. The test routes the second Device through an IPv6 loopback relay on the same port.
The relay forwards encrypted traffic with the original HTTPS authority. During the outage
the relay closes that Device's notification and HTTP connections, while both inventories stay
open. The online Device uploads a Host and the disconnected Device saves locally. Verify both
Hosts arrive automatically after the relay reopens. Use the hostname-based fixture for this
network phase. Literal-IP hosted fixtures cover the sync-store stop and reopen path.

```powershell
$env:SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT = '<absolute descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::personal_add_host::live_personal_add_host_background -- --exact --test-threads=1
```

On a disposable deployment with team creation enabled, run the same check with the
second Account as a member of the first Account's Team. The Owner and Member both
receive an empty Team inventory after the Personal save. The Member still cannot read
the first Account's Personal vault keys.

```powershell
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::personal_add_host::live_personal_add_host_background_with_team_member -- --exact --test-threads=1
```

For the reconnect scenario, use an independently owned loopback deployment whose server
process can be stopped and restarted using the same configuration and data. Give the test a
new absolute checkpoint path under a private parent and run the second entry point.

```powershell
$env:SCOPLEN_LIVE_HOST_RESTART_DIR = '<absolute path to a new private checkpoint directory>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::personal_add_host::live_personal_add_host_background_and_reconnect -- --exact --test-threads=1
```

The controller waits for `stop.ready`, stops the owned server, and creates `stopped.ready`
once its process exits. After the test saves a Host offline and confirms durable queued work,
it creates `restart.ready`. The controller then restarts the same deployment. Both signed-in
Devices remain open and the second Device observes the Host on reconnect. Cleanup is the
controller's responsibility. These entries use the desktop's Rust inventory and notification
paths. Rendered desktop acceptance additionally requires opening both application windows.

The same disposable HTTPS descriptor also supports the named-team lifecycle check. It registers
two independent Accounts through public APIs, verifies invitation issue/recipient preview,
acceptance, member role/suspension updates, active self-leave, revocation and Owner dissolution.
Delivered responses are deliberately left unconfirmed locally to exercise original-request
confirmation, including acceptance after removal and dissolution after membership withdrawal.
Independent teams and Personal key state must remain intact.

```powershell
cargo test -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::team_membership::live_named_team_membership_lifecycle -- --exact --test-threads=1
```

### Personal credential synchronization and real SSH

Use the three-field disposable HTTPS descriptor above and an owned OpenSSH descriptor in the
same format as the browser-team check below. Its ownership label and exact loopback port must
match. These tests replace only that owned sshd's authentication configuration; do not point
them at a user-managed SSH server or run them concurrently with another consumer of that fixture.
The generated-key case permits only its generated public key and disables password,
keyboard-interactive and user-CA authentication. The password case requires password
authentication, disables public-key and keyboard-interactive authentication, and has no user CA.

The existing runner creates a separate owned fixture for either case. Use a fresh disposable
HTTPS deployment for each invocation, and run each case separately on SQLite and PostgreSQL:

```powershell
pwsh -NoProfile -File scripts/test-live-team-ssh.ps1 -Deployment '<absolute fresh deployment descriptor>' -Scenario PersonalGeneratedKey
pwsh -NoProfile -File scripts/test-live-team-ssh.ps1 -Deployment '<absolute other fresh deployment descriptor>' -Scenario PersonalPassword
```

`PersonalPassword` uses the existing disposable OpenSSH image's password setup, creates a
private UTF-8 password file without a final newline, and passes only its path to the native
consumer in `SCOPLEN_LIVE_PERSONAL_SSH_PASSWORD_FILE`. The password remains outside Git and
console output. The runner restores the previous environment, stops its owned container on
success or failure, removes its private fixture on success, and retains diagnostic files on
failure without printing their contents. Omitting `-Scenario` retains the Team check below.

For an independently provisioned owned fixture, the generated-key entry point remains:

```powershell
$env:SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT = '<absolute disposable HTTPS descriptor path>'
$env:SCOPLEN_LIVE_TEAM_SSH_FIXTURE = '<absolute owned OpenSSH descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::personal_inventory_ssh::live_password_device_generated_key_sync_ssh_and_sftp -- --exact --test-threads=1
```

The password entry point is
`personal_server::live_server::password_entry::personal_inventory_ssh::live_password_device_password_sync_ssh_and_sftp`;
it also requires `SCOPLEN_LIVE_PERSONAL_SSH_PASSWORD_FILE` to name the absolute private file
containing the owned sshd's password. It does not use that SSH password for Account sign-in.

In both cases the first Device registers through public APIs and uses ordinary Add Host to
save the shared password Credential or generate an Ed25519 Credential. Only the generated
key's returned public identity is installed in sshd. A real first connection confirms the
ordinary host key. Explicit review then selects exactly that Host, Login, Credential and
trust record, discloses the shared password or private-key content and grants upload
consent. The first Device closes before the second independently signs in with its password.
The production background owner downloads and acknowledges the same encrypted objects without
a foreground Sync now or Verify keys action. The second Device uses the synchronized Credential and
verified same-Account trust for a real shell, resize and 4,096-byte binary SFTP upload/download.
Account close/reopen repeats SSH and SFTP from retained keys and objects without control-plane
requests or another trust prompt. Each uploaded file has a unique name and is removed after its
roundtrip. Successful owned client stores are removed; failures retain private evidence.
Run separately on SQLite and PostgreSQL. This is public-core acceptance with test-passphrase
store protection; it does not establish native GUI, picker or platform-keystore interaction.
The ordinary CI test command does not enable `live-server-integration`, and its local OpenSSH
interop jobs do not run these HTTPS consumers. Compiling them through all-feature Clippy is
separate from executing them against each deployment backend.

The runner's parameter dispatch, private password handoff, environment restoration, owned
cleanup and failure diagnostics can be checked without Cargo compilation or Docker:

```powershell
node --test scripts/test-live-team-ssh.test.mjs
```

This executes the actual PowerShell runner with stub Docker/Cargo consumers and a local SSH
banner peer. It verifies runner behavior only; it is not HTTPS, SSH authentication or SFTP
acceptance evidence.

### Team inventory and permissions

Use a separate fresh deployment descriptor with the Organization inventory routes enabled:

```powershell
$env:SCOPLEN_LIVE_ACCOUNT_DEPLOYMENT = '<absolute descriptor path>'
cargo test -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::team_inventory::live_team_inventory_authoring_and_access_withdrawal -- --exact --test-threads=1
```

The public client registers two Accounts, synchronizes their independent encrypted Personal
Hosts, creates teams and accepts a named invitation. The owner authors Hosts, a Login, a
Group and independent view/connect policies. The member receives only the permitted complete
view and cannot edit assets; foreign-team reads and stale ETag updates are refused. Removing
and restoring Group membership withdraws and restores visibility. Deleting the view policy
removes the assets without deleting the independent connect policy. The same member owns an
independent team with an enabled permit-all custom policy; its Owner role and policy cannot
expand the other team's view, reveal a hidden Host, permit asset edits or resolve foreign ids.
Administrator removal withdraws a previously populated team cache and denies subsequent reads.
The remaining owned team still supports a complete view and actual Host reads and updates,
and an ordinary Personal edit still uploads successfully. Personal inventory, sync state and
keys remain separate. Run against fresh SQLite and PostgreSQL deployments; this core check
does not establish cross-team certificate authorization or rendered/native desktop interaction.

### Team certificate SSH and terminal-owned SFTP

Use PowerShell 7, Docker and a fresh disposable HTTPS deployment with Account registration,
team creation and the Organization local user-CA routes enabled. Supply the same strict
three-field deployment descriptor described above; run once against each database backend.

```powershell
pwsh -NoProfile -File scripts/test-live-team-ssh.ps1 -Deployment '<absolute descriptor path>'
```

The script starts an owned, pinned OpenSSH container on a random loopback port. The client
registers separate owner/member Accounts, creates a team, accepts its named invitation and
authors a Host, Login and separate view/connect policies through public HTTPS APIs. It
provisions the team's user CA and installs only its public key and exact scoped principal
in the OpenSSH fixture. Ordinary authorized-key and password login are disabled.

The recipient signs in with the same Account password on an independent second Device and
discovers the existing team. The public session manager accepts first-use Host trust, opens
a certificate-authenticated terminal, checks command output and resizing, then uploads,
lists and downloads an exact binary payload through Files on the same connection. Recent
retains the complete team source. The same Account then creates an independent team as Owner,
with its own Host, Login, enabled permit-all policy and real user CA. Another real SSH/SFTP
roundtrip confirms ordinary independent Host-key review and a certificate signed by that CA
with the exact team/Host principal. Both teams have proven usable certificates before refusal
checks. Supplying the Owner team's source with the Member team's Host is refused by the
client's complete source-bound view, before a request or CA lookup.

Removing the Member team's connect policy and refreshing its permitted view invalidates its
captured certificate locally, and a new certificate request is denied by the server. The
independent Owner team's captured certificate and cache remain usable for another real
SSH/SFTP roundtrip without a new Host-key prompt. The owned sshd trusts only that team's
public CA and exact principal for these checks; Personal inventory remains separate.
These assertions do not establish remote revocation of already issued direct certificates,
termination of unmanaged sessions or the complete cross-tenant server-request matrix.

The script requires exactly one passing live test. It restores its environment and removes
only its owned container; success also removes owned scratch files, while failure retains
private diagnostics. Compilation or fixture setup alone is not live acceptance. The check
does not establish native dialogs, rendered desktop interaction or macOS feature acceptance.

### Browser-authored team to native SSH

The separate browser-team check consumes assets already configured through the production
console. On a fresh disposable HTTPS deployment, register two test Accounts, sign in to the
console, create a team, invite and join the member, and save a Host pointing to the owned
OpenSSH fixture. Save its AccessProfile with username `smoke` and Direct route integer zero,
set the Host's `default_profile` to it, and grant the member explicit view/connect policies.

The private descriptor contains exactly `disposable: true`, `origin`, `ca_certificate`,
`organization_id`, `host_id`, `profile_id`, `owner_username`, `owner_password_file`,
`member_username` and `member_password_file`. The origin is `https://localhost:<port>`;
the CA and password file paths are absolute. Password files contain the test password's
raw UTF-8 bytes with no added newline. Use only disposable test credentials. The descriptor
is bounded to 8 KiB, the CA to 64 KiB and each password file to 4 KiB.

Keep the existing owned OpenSSH container alive and provide its separate descriptor with
exactly `disposable: true`, `container`, `owner` and `port`, using the ownership label and
loopback-binding format of `test-live-team-ssh.ps1`.

```powershell
$env:SCOPLEN_LIVE_BROWSER_TEAM_DEPLOYMENT = '<absolute browser-team descriptor path>'
$env:SCOPLEN_LIVE_TEAM_SSH_FIXTURE = '<absolute owned OpenSSH descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::browser_team_ssh::live_browser_authored_team_ssh_and_sftp -- --exact --test-threads=1
```

This path signs in to both existing Accounts on fresh native Devices, verifies the saved
Host endpoint/default Login and explicit Direct route, and reads the member's current team
view. The owner provisions the existing native CA if absent and installs its public trust
on the owned OpenSSH fixture. The member then runs the same real terminal and binary SFTP
checks above. The container ownership and exact loopback port must match the descriptor.
Each upload uses a fresh basename and deletes only that captured file after its roundtrip.
It does not create or repair team assets, invitations or policies. Success
removes its owned client stores; the fixture owner remains responsible for the server,
password files and OpenSSH container. Run once per database backend after actual console
acceptance. Compilation alone does not establish the browser-to-native workflow.

### Host Grant to native SSH

The separate Host Grant consumer checks existing team assets and an already provisioned user CA.
On each disposable SQLite and PostgreSQL HTTPS deployment, prepare the same owned OpenSSH Host,
Direct `smoke` Login and default Login reference described above. Give the member view permission
without an ordinary connect policy. Run the consumer three times, each with new local stores and
Devices: before creating a Grant, with a finite active Grant, and after withdrawing that Grant.
The producer manages Grants through public authenticated APIs; the consumer creates or repairs
no team assets, policies, Grants or CA.

The new private descriptor contains the ten browser-team fields above plus exactly
`expected_outcome` and `certificate_not_after`. Set `expected_outcome` to `issuance_denied` and
`certificate_not_after` explicitly to null before the Grant and after withdrawal. For the active
Grant, set `expected_outcome` to `ssh_sftp` and `certificate_not_after` to its effective cutoff as
an integer Unix second no greater than 253402300799. Keep the same descriptor, CA and password
file bounds and the same separate owned OpenSSH descriptor. All descriptors and credentials
remain in the private owned fixture outside Git.

```powershell
$env:SCOPLEN_LIVE_HOST_GRANT_DEPLOYMENT = '<absolute Host Grant descriptor path>'
$env:SCOPLEN_LIVE_TEAM_SSH_FIXTURE = '<absolute owned OpenSSH descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::host_grant_ssh::live_host_grant_ssh_and_sftp -- --exact --test-threads=1
```

The successful check performs normal Host-key review and automatic certificate issuance through
the real terminal before exercising the existing shell/resize/binary-SFTP roundtrip. It then
reads that source-bound cached certificate and checks its signed expiry against the Grant cutoff.
The denial checks first require a successful member CA read, then the exact issuance permission
failure and a retained original certificate operation for the same source, Host and `smoke`
with a dispatched-attempt deadline. A CA-read, connection, fixture, storage or other failure
does not count as a passing denial. Require exactly one passing live test in
each phase on each database. Broader interval, lifecycle, tenant and ordinary-policy cases belong
to the genuine server HTTPS matrix. These checks establish neither immediate revocation of
disclosed certificates nor existing-session termination, rendered interaction or native UI acceptance.

### Access request to native SSH

The separate D-150 consumer uses the existing prepared Host, Direct Login, user CA and owned
OpenSSH fixture. Its private descriptor contains the same twelve Host Grant fields plus exactly
`request_id`, `request_duration_seconds` and `request_reason`. Before applying, `request_id` is
explicitly null and `expected_outcome` is `issuance_denied`. After the independent administrator
approves the actual request, retain its exact canonical UUIDv7 in the active and withdrawn
descriptors. The active phase uses `ssh_sftp` and the effective certificate cutoff; withdrawal
uses `issuance_denied` with a null cutoff. Duration and reason must remain exact throughout.

```powershell
$env:SCOPLEN_LIVE_HOST_ACCESS_REQUEST_DEPLOYMENT = '<absolute access-request descriptor path>'
$env:SCOPLEN_LIVE_TEAM_SSH_FIXTURE = '<absolute owned OpenSSH descriptor path>'
cargo test --locked -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::password_entry::host_access_request_ssh::live_host_access_request_ordinary_ssh_and_binary_sftp -- --exact --test-threads=1
```

Each phase signs in on fresh encrypted stores and Devices. Before approval, an actual ordinary
terminal performs Host-key review and receives the authenticated exact-target certificate policy
refusal. Only that native refusal can enable the side-effect-free eligibility check. A separate
explicit preparation and submission creates the pending application. An independent administrator
must read and verify that application's requester, Membership and all four original fields before
approving it through the public API. The active consumer reads the approved history, selects a
currently visible matching Login, and explicitly opens a separate ordinary terminal with the
original Host and username. It then exercises the existing shell, resize and binary-SFTP
roundtrip and verifies certificate expiry. After Grant withdrawal, approved history remains
readable while a new Device's actual ordinary terminal must receive a typed policy refusal.

A successful consumer writes only its previously absent `request-client-before.complete`,
`request-client-active.complete` or `request-client-withdrawn.complete` beside the descriptor.
Each contains one compact JSON object followed by LF. Before reports exactly `request_id`,
`host_id`, `remote_user`, `duration_seconds`, `status`; active reports exactly `request_id`,
`status`, `ssh_sftp`; withdrawn reports exactly `request_id`, `status`, `issuance_denied`.
Completion evidence excludes the private reason and credentials. Require one passing test in
each phase on both databases; compilation does not establish genuine or rendered acceptance.
The ordinary TLS/H2 and SSH-peer regression also checks that asynchronous transport cleanup
preserves an authenticated certificate-policy refusal after inventory invalidation, while
authority withdrawal interrupts an unanswered Host-key prompt. Unexpected live refusal
assertions retain the existing safe terminal error and typed certificate failure.

### Local user CA revocation lists

Run `cargo test --locked -p scoplen-client-core --lib native_krl_binds` to check
authenticated CA selection, Device context, binary responses, wrong CA, malformed
metadata and unavailable membership against the local TLS/H2 peer. Run
`cargo test --locked -p scoplen-client-app --lib krl_publication` to verify that
publication keeps existing files intact and leaves no partial copies. The generated
command takes no filesystem path or serial list from the webview.

For native acceptance, review the CA in **SSH CA setup** and cancel a save, then
choose an existing file and confirm its contents remain unchanged. Save to a new
file, compare its bytes with the authenticated snapshot from the same team and CA
at the same version, and test the file using OpenSSH on an isolated host. Verify
host enforcement on a new connection separately from the already open session.

### Preconfirmed-profile integration

The opt-in `live-server-integration` feature checks retained admitted-device authentication,
refresh, sync keys, reviewed inventory, native notifications, history, SSH trust propagation and
three-device convergence against an independently running disposable server. It does not read
server source or seed the server database. It no longer invokes retired invitation or pairing
endpoints. This older fixture setup still requires preconfirmed profiles; it does not provision
them through the newer D-128 registration/password sign-in and independent installation APIs.

Provide a loopback `https://localhost:<port>` deployment and three independently admitted,
already confirmed disposable SQLCipher profiles for the same Account, with distinct device ids
and empty inventory. Close every source profile before running the checks. The profiles must
already contain valid neutral admission anchors; archived entry data, session markers and
cached bootstrap responses cannot substitute for them.
Provisioning these fixtures is external to this client, and a missing fixture is not passing live
verification. Use a fresh deployment/profile set for each scenario and database backend.

The private JSON descriptor has exactly `disposable: true`, `origin`, `ca_certificate` (absolute
PEM path), and `profiles` (three objects, each with absolute `store` and `key_file` paths). Each
key file contains exactly the corresponding disposable database's raw 32-byte key. These are
sensitive test fixtures; never use real user profiles, commit them, or print the descriptor or
keys. The integration test mutates these disposable stores in place. Source stores, SQLite WAL
sidecars and key files must remain under the fixture owner's control.

```powershell
$env:SCOPLEN_LIVE_PERSONAL_DEPLOYMENT = 'C:/private/disposable-personal.json'
cargo test -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::live_confirmed_personal_inventory_roundtrip -- --exact --test-threads=1
```

The check bounds descriptor/certificate reads and trusts the test CA only in its own TLS clients.
It authenticates the first retained device, verifies complete K-4 keys, performs reviewed signed
ciphertext upload/download/ACK and restores the original local copy offline. Before transfer and
after encrypted-store reopen, it expires only the local access cache and exercises real refresh
through explicit account queries, checking generation, credential rotation and the non-extending
refresh-family deadline. It never changes signed JWTs, server clocks or quotas.

The production background owners require real D-75 extended CONNECT context/auth/ready. Adopted
edits must upload and reach the connected peer within 15 seconds, before the polling fallback;
unadopted hosts stay local. Both other preconfirmed devices authenticate and bootstrap using their
own saved identities. The scenario verifies signed membership, retained three-version history,
explicit offline history restoration, actual SSH host-key trust propagation, and a bounded
three-device offline edit/deletion/convergence round. Stores reopen offline with the same keys,
objects, provenance and cursors. No retired admission is performed during this coverage.

### Personal consumer process restart

Use a separate fresh disposable deployment/profile set and run this Windows/macOS test alone:

```text
cargo test -p scoplen-client-core --lib --features live-server-integration personal_server::live_server::process_restart::live_personal_process_restart -- --exact --test-threads=1
```

The controller starts two actual consumer processes under its inherited native user context.
The first imports only the closed disposable SQLCipher fixture into a uniquely owned temporary
data directory and protects that fixture's key with the real platform provider. This setup
preserves an already confirmed device identity; it does not enroll a new one. Both consumers then
use `LocalData::start` and the same canonical native slot. The first authenticates, verifies keys,
adopts and synchronizes one Host, queues an offline edit, and exits normally. Another Host stays
local. The controller waits for the genuine access lifetime to reach the production 60-second
refresh threshold, bounded by 15 minutes and an absolute run deadline.

The second process's first network action is a production account query with persisted refresh;
no new challenge precedes it. Identity, keys, session generation, access rotation and the family
deadline must match across exit. The durable offline edit then uploads, decrypts and acknowledges;
real remote history verifies both versions. No keys or tokens enter process arguments,
environment or output. Failed or uncertain operations are not retried. Cleanup addresses only
the exited consumers' uniquely owned native slot; success removes owned temporary artifacts and
failure retains them. Source fixtures remain the owner's responsibility.

These opt-in checks require runnable confirmed fixtures. Compilation does not establish live
server, native desktop interaction, macOS, hardware signing or D-128 admission acceptance.

## Membership-only Personal key revisions

Confirmed devices accept later K-4 account-key revisions without replacing
their trusted account roots or private keys. Account signing/KEM ciphertexts and the recovery
blob must match their compact admission digests. Saved neutral anchors retain the opened
epoch/key set and, when present, the exact Personal wrapping digest. These persisted anchors
remain readable independently of archived entry formats.
The device ARK wrap can be randomized again only at a higher revision and must open to the
same retained ARK. Pending rotation, a different epoch or different keys still stops sync.

The encrypted `personal_sync` snapshot also holds the highest verified revision. Lower
revisions fail; an equal revision must retain the exact key projection (`wrapped_ark`,
account signing/KEM ciphertexts and recovery blob). Certificates and revocations can change
independently, so they are fully verified on every read rather than frozen into that
projection. This device must keep its exact original, unrevoked certificate. The existing
snapshot-generation, provenance, identity and credential transaction fences prevent a competing
process from saving an older result after another process advances the floor. Neutral admission
also retains the initial floor/projection before the first `personal_sync` snapshot exists.
Offline reopening revalidates the saved roots and artifacts.

The GET response has no enclosing account signature. This local floor rejects rollback
after this device has observed a revision; it does not prove that the server has disclosed
every update or revocation. It does not implement key rotation.

The focused public-API fixture uses genuine TLS 1.3/HTTP2, signed distinct-device certificates,
DPoP proofs and SQLCipher stores, including competing bootstrap operations:

```text
cargo test -p scoplen-client-core --lib personal_server::sync::tests::membership
```

## Retained admission and retired entry regressions

Invitation, replacement and pairing network code, desktop commands and archived codecs are
removed. Run the neutral-anchor, explicit revalidation and archived-data boundary checks:

```text
cargo test -p scoplen-client-core --lib personal_server::tests::admission
cargo test -p scoplen-client-core --lib personal_server::sync::tests::a_saved_bootstrap_without_neutral_anchors
cargo test -p scoplen-client-core --lib personal_server::sync::tests::revalidation
cargo test -p scoplen-client-core --lib store::personal::tests
pnpm --filter @scoplen/app test -- personal-settings
```

Coverage includes offline reopening with saved anchors, metadata-only status without writes,
opaque and oversized archived payload preservation, rejection of session or cached-bootstrap
admission, immutable origin/Account/vault/device/key ownership, and fenced atomic revalidation.
Revalidation failures retain original bytes, including stale profile/auth generations, substituted
roots, revoked certificates, revision rollback, unsupported rotation and failed publication.
Fixtures construct public K-2 artifacts and signed K-4 updates without retired DTOs or proofs.
Retained fresh-challenge, JWKS, invalid-response, refresh, account, sync, history and notification
regressions remain applicable alongside the separate password sign-in entry flow.

The retained-device fixtures also issue signed access tokens with one or more Organization
memberships. Personal authentication, Account queries, refresh and key bootstrap continue for
the same Account and Device when that discovery snapshot changes. Negative controls retain
Account, Device, proof-key, issuer, signature and scope checks; membership alone grants no
Organization operation. These tests exercise public shared token codecs and real TLS peers,
not production Team invitation or authorization support.

## Team creation, discovery and name settings

The Rust core exposes explicit current-membership reads, one retained team creation per
Account store and conditional name updates. Tests extend the existing independent TLS 1.3/H2
peer using public shared codecs, real signed access tokens and fresh DPoP proofs:

```text
cargo test -p scoplen-client-core --lib personal_server::sync::tests::teams:: -- --test-threads=1
```

Coverage checks complete Account-bound pages and individual Resources, fresh scope admission,
exact durable request retention before dispatch, unchanged Personal keys, explicit same-request
retry after store reopen, rollback, malformed replies, unknown commits, metadata failure, original
deadline expiry and failed local dispatch/confirmation. Name-setting cases capture exact ETags,
send one PATCH without hidden refresh or replay, reject malformed or mismatched success,
require explicit refresh after conflict or uncertainty, and preserve Personal data and creation
recovery. Missing write scope leaves discovery and Personal bootstrap available.
Only verified first-attempt unchanged
results can return to prepared; a later denial cannot erase an earlier unknown outcome. The
separate opt-in public HTTPS scenario above exercises these consumers against a disposable
deployment. Neither peer tests nor core HTTPS checks establish native UI or macOS acceptance.

The native commands are `teams_page`, `team_settings`, `update_team_name`,
`pending_team_creation`, `prepare_team_creation`, `submit_team_creation` and
`discard_team_creation`. Regenerate bindings after changing them.
They retain the existing profile-generation boundary. Roles and confirmed historical creation
metadata never authorize shared assets, and discovery does not start a Team inventory context.
Frontend tests cover explicit refresh/review, keyboard focus, localized failures and closing
the editor. `team-settings-profile.test.tsx` uses the actual Account generation boundary and
generated commands to reject late reads and saves after profile replacement. The existing
public HTTPS scenario covers two-Device conditional updates, stale edits, no-op updates,
reopen and foreign-Account denial against each database backend.

## Named team invitations and membership

The core retains independent invitation, acceptance and dissolution operations in the encrypted
Account store before dispatch. Explicit retries reuse their original key, bytes and precondition;
uncertain operations cannot be replaced before the receipt window expires and current status is
reviewed. A historical acceptance never supplies current membership authority. Invitation preview
and acceptance bind the canonical server and designated Account; member edits, removal and active
self-leave use the exact reviewed validator without automatic replay.

```text
cargo test -p scoplen-client-core --lib personal_server::sync::tests::team_lifecycle
pnpm --filter @scoplen/app test -- team-membership
```

The TLS/DPoP peer checks durable dispatch, reopen and original receipts, unknown/rollback outcomes,
failed local commits, current role/status changes, stale validators, removal before confirmation,
expiry and older Device scopes. Frontend tests cover explicit review/retry, transient uncontrolled
password fields, native copy intents, destructive confirmation and actual Account-generation
replacement. The native invitation password and link copy commands use the platform text clipboard;
only an explicit reveal returns a password to its transient control. Clipboard errors contain no
platform diagnostics. Regenerate bindings after changing the lifecycle commands.
The Team Settings regression follows acceptance through a fresh membership read, the existing
assets refresh and an explicit Login connection intent for the same Organization.

## Password registration preparation and HTTPS

The public Rust preparation API uses the production D-127 profile, not a cheaper test KDF:

```text
cargo test -p scoplen-client-core --lib personal_server::registration:: -- --test-threads=1
```

The suite independently opens all generated wrappers, checks the real verifier/password
binding, create-new recovery export and explicit confirmation, failed SQL commits, exact
original bytes and fresh submit/confirm proofs across reopen, every terminal-confirmation field,
immutable/oversized pending records, existing-profile preservation and captured-store fences.
The suite serializes its genuine derivations, while production uses a process-wide fail-fast
slot. Recovery output on Windows inherits the chosen directory ACL; Unix asserts mode 0600.
No tokens, admission anchors or usable sync state may result from preparation or historical
confirmation. A request handed to a sender is conservatively unknown even if the caller drops
it without transmitting. A trusted unchanged Submit result instead requires the explicit Retry
action with fresh challenge/proof; its durable generation and rate deadline survive restart.

The independent loopback TLS 1.3/H2 peer verifies real shared request codecs and both signatures,
fresh challenge/proof binding, exact business bytes and native credential-free headers. Tests
cover historical success, dropped replies, restart/exact confirmation, trusted unchanged failures,
explicit retries, missing receipts, malformed/oversized/duplicate/inexact responses, cache/media
metadata, redirects, untrusted TLS, timeout, cancellation, future drop, profile replacement and
failed result transactions. These checks do not run production-server or native-picker acceptance.
The same suite drives the public `install_registration_profile` API over this real TLS/H2 peer.
The peer independently verifies ordinary Device signatures, JWT/JKT binding and every fresh DPoP
request before serving K-4 derived from the original encrypted public registration artifacts.
Installation tests cover original Device/private keys, separate encrypted files and keystore slots,
Local/Account namespace isolation, equal object UUIDs, two Accounts, selection/reopen generations,
valid higher membership revisions, revoked/corrupt/missing keys and certificates, authentication
denial, bad JWTs, target rollback, root publication failure, process reopen and exact retry.
Cancellation/future drop/timeout and root replacement retain unusable candidates; SQL identity,
generation and replacement guards and independent no-keystore local passphrases are exercised.
The suite also asserts that the installation future can run on a native Send executor.

The desktop uses generated commands for registration preparation, native recovery export and
confirmation, real password sign-in and Device admission, explicit exchanges, installation and
Local/Account selection. `AccountProfilesBoundary` binds all
context-sensitive commands to the captured generation, and a successful profile change remounts
the Shell. Native request admission drains before replacement; native file dialogs have a bounded
15-second drain failure that preserves the selected profile. Stop targets one operation ticket
and preserves its durable pending state. Existing retained-account roots remain accessible.
`web/app/test/account-registration.test.tsx` checks the actual frontend command surface, recovery
gates, unknown-result recovery, explicit Retry, cancellation, independent local passphrase input,
and obsolete invoker/event rejection using Tauri IPC mocks. Sign-in coverage checks transient
password clearing, no recovery-export step, explicit admission, unknown-only confirmation, safe
SignInRequired restart and existing-profile refusal. These are interface tests, not native
picker or real-server acceptance. Regenerate bindings with `pnpm bindings` and Chinese font assets
with `pnpm fonts` after command or message changes. On Windows installations where the `python3`
app alias is unavailable, run the same supported script with `python scripts/build-cjk-font.py`.

Same-catalog replacement/re-entry after Device revocation, Team contexts and macOS/native acceptance
remain incomplete.
These Rust tests substitute isolated in-memory keystore
slots for native key providers; they do not establish native keystore, picker or platform UI
acceptance.

## Native Personal notification fault tests

The independent TLS 1.3/H2 peer verifies context, authentication, and ready messages with fresh
token-bound DPoP for direct `CONNECT` and a proxy-translated `GET` context. It exercises fragment
reassembly, complete message limits, text and invalid ordering, close replies,
bounded handshake timeout, fresh reconnect, durable refresh, typed revocation and stale-session
invalidation. Runtime tests cover no network before bootstrap, initial catch-up, coalesced hints,
foreign-vault hints, remote apply without a feedback loop, adopted local edits, 60-second fallback,
FIFO confirmed adoption, rotation during an active pull, and replacement/shutdown during a sent
write. A separate cancellation test checks serialization with the synchronous commit boundary.

```text
cargo test -p scoplen-client-core --lib personal_server::sync::tests::notification
cargo test -p scoplen-client-core --lib personal_server::background::tests
```

## Upload source admission regressions

Run the native source-admission and related file-access tests with:

```bash
cargo test -p scoplen-client-core --lib session_files::tests::
```

On Windows, these tests create real file symlinks and verify their reparse attributes.
The replacement regression deterministically substitutes a symlink between the path
preflight and the production handle-admission step; it does not rely on a timed race.
Enable Windows Developer Mode or use an account with the Create symbolic links privilege.
A permission error fails the tests; an unavailable symlink fixture is not passing evidence.
An ordinary-file test also checks that replacing the path after admission does not
redirect reads from the retained handle. Unix additionally checks FIFO rejection.

## Desktop context-menu paste

The terminal and edit menus use `paste_text` only on explicit Paste. The native
command checks the foreground main window before and after reading plain text.
It also works at unlock, before a profile exists. The IPC limit is 1 MiB of UTF-8.
The terminal separately checks the framed input size, transport and multiline
approval. Edit fields can cancel the paste before the browser strips line breaks.
Do not retry a rejected native read with the WebView clipboard API.

The following checks use synthetic text and leave the system clipboard untouched.

```text
cargo test -p scoplen-client-app --lib commands::tests::paste
pnpm --dir web/app exec vitest run test/session.test.tsx test/hosts.test.tsx -t "native text only|native edit-menu"
```

## Remote text preview checks

```text
cargo test -p scoplen-client-core --lib preview
pnpm --filter @scoplen/app test -- session-files
```

The independent SSH/SFTP peer checks complete UTF-8, empty and exact-cap text, bounded short
reads, progressing reads beyond one step deadline, stalled-request timeout, EOF growth and
shrinkage, type/size/modification changes, control/encoding refusal,
malformed EOF-probe packets, cleanup refusal and cancellation followed by a fresh channel.
Manager checks cover serialized admission, live terminal input/resize, cancellation, the
60-second absolute deadline and late replies after transport replacement. The public OpenSSH
Files fixture also checks real UTF-8, empty and exact-cap previews, binary/control/link/folder
and permission refusals, continued terminal input/resize and absence of local preview files.
The frontend suite covers literal rendering, localized refusal/retry, tab/transport fencing,
late cancellation, queue admission and keyboard focus after delayed directory loading.
Rendered English and Chinese checks cover literal text, empty/error/retry states, long file
and connection names, narrow-window content scrolling and visible keyboard closing controls.

## Native drop checks

```bash
cargo test -p scoplen-client-core --lib file_drop
cargo test -p scoplen-client-core --lib session_transfers
cargo test -p scoplen-client-app --lib file_drop
```

Core regressions exercise whole-batch capacity, FIFO order, invalid later sources, duplicate
names, file-type refusal, expiry/replay and context/transport races while local opening is
blocked. The absolute-deadline regression returns a refusal and re-reserves every queue slot
before releasing the blocked opener. The disposable OpenSSH Files fixture exercises admitted
batches through the public session manager and ordinary per-item transfer behavior. Frontend
component tests cover path-free event hit testing, stale views, modal refusal and localized
feedback. Synthetic coordinates and direct manager calls do not establish native drag
acceptance. Before marking the native-drop roadmap outcome complete, perform real file drops
on scaled Windows and Retina macOS, including empty directories, resizing, zoom and refusal
outside the Files list.

## Upload continuation checks

```text
cargo test -p scoplen-client-core --lib session_files::uploads
cargo test -p scoplen-client-core --lib session_manager::transfers
cargo test -p scoplen-client-core --lib session_transfers
pnpm --filter @scoplen/app test -- session-transfer-queue
```

The independent SSH/SFTP peer records actual WRITE offsets and retained handles across
repeated pauses, separately from validation READ requests. Regressions cover first-Pause
staging verification, metadata-preserving source/staging prefix changes, pathname replacement,
changed targets, staging-read refusal and uncertain admission, cleanup, cancellation and lost
publication replies. Queue tests exercise fresh FIFO executions, retained capacity and stale
messages. The disposable OpenSSH Files example also exercises upload Pause/Resume through
the public queue with later queued work, terminal input/resize and exact saved bytes.
These checks do not establish cross-transport or process recovery, immutable source/staging
files, inode identity, or physical-platform UI acceptance.

## Two-host file comparison checks

Run `pwsh -NoProfile -File scripts/test-ssh-session-files.ps1 -CompareOnly`
to run the comparison checks with two disposable OpenSSH containers. The ordinary
Files CI job includes these checks. Each terminal uses the login revision returned
by inventory. The source preview resolves `./project/config.toml` over SFTP and
both transports read that absolute path. Lines 1 and 500 must both appear as
changes. No additional connection is needed for the preview or comparison.

Run `cargo test --locked -p scoplen-client-core --lib file_compare` for alignment,
current-profile admission and complete-read checks. The OpenSSH example also accepts
`--compare <second-port>` after its ordinary host, port and password-file arguments.
Use two separate disposable servers for the same test hostname on different loopback
ports. Both servers need the `smoke` account and `/tmp/scoplen-comparison-empty`.
For manual setup, create a readable 500-line `project/config.toml` under the
source login's Home and at that same absolute path on the peer. Make just the
first and last lines different, with distinct numbered lines in between.
Put `retries = 1`, `timeout_ms = 250` (2500 on the second server), and `[pool]` on
successive lines of `/tmp/scoplen-comparison-changed`, each with a newline. Create
`/tmp/scoplen-comparison-missing` on the first server only. The example connects
using the exact login from search, then checks the changed line, identical empty
files and the missing file on the second host through the same two transports.

## Recursive directory-copy checks

The OpenSSH Files script also withholds the server's successful rename reply
for the first of two uploads. It checks the original published bytes, an
interrupted second upload, and the retained unknown result after a fresh shell
opens. Use only the script's disposable loopback fixture for this check.

```text
cargo test --locked -p scoplen-client-core --lib directory_copy
cargo test --locked -p scoplen-client-core --lib session_transfers::tests
pwsh -NoProfile -File scripts/test-ssh-session-files.ps1
```

Folder copies reuse the original terminal's authenticated connection and one FIFO item.
The complete source scan has independent tree limits: 10,000 entries including root, depth
32, 16 MiB retained metadata, and a 300-second absolute deadline. Remote enumeration reads
to EOF without inheriting the browser's entry, metadata or batch limits. The manifest retains
parent indices, individual remote/native names and bounded metadata rather than complete
paths per entry. Native collision keys apply to files and directories together.

The core tests cover manifest/path budgets, 1,100-entry flat scans, local nested enumeration,
file/directory case and normalization collisions, selection reservation and expiry, invalid
name correction, abandoned picker completion, single-use admission and transport replacement.
Faulted SFTP peers cover an incomplete listing, the absolute enumeration deadline despite
responsive individual requests, changed source metadata after a confirmed file, lost mkdir
and child-publication acknowledgements, and write refusal with only owned staging cleanup.
Queue regressions retain one identity and capacity slot across 32 child publications, reject
Pause/Resume and reopen cancellation only after a confirmed effect. The OpenSSH Files fixture
uses the public queue for binary, Unicode-name and empty-file/folder/root copies in both
directions, a file larger than the shallow comparison's 64 MiB hash cap with bounded-buffer
byte verification, terminal input/resize during the active folder upload, more than sixteen
children, existing-root refusals, link refusal and a 1,025-file flat download.

Only the current file owns staging. Known failures preserve previous files and directories;
cleanup never recursively removes the new root. A lost mkdir or publication acknowledgement
retains Unknown for explicit review without replay. Blocking local publication clears its
effect fence only after the original owner observes the result; losing that observation
retains Unknown. These checks do not establish source snapshots, ancestor confinement,
native folder-picker or rendered Windows/macOS acceptance.

## Standalone tunnel checks

```text
cargo test -p scoplen-client-core --lib forward_manager::tests
cargo test -p scoplen-client-core --lib forward
pnpm --filter @scoplen/app test -- tunnels
pwsh -NoProfile -File scripts/test-ssh-local-forward.ps1
pwsh -NoProfile -File scripts/test-ssh-dynamic-forward.ps1
pwsh -NoProfile -File scripts/test-ssh-remote-forward.ps1
```

Core regressions cover frozen configuration and Login identity, concurrent peers and
half-close, pending channel opens, capacity and deadlines, occupied listeners, target
refusal, idle and active SSH loss, preparation cancellation, stale replies, traffic
coalescing, retained snapshots, store release and shutdown admission. The disposable
OpenSSH check disables session channels on its forwarding listeners and verifies binary
payloads, EOF trailers, exact counters, Direct and Jump authentication, owned resource
release and a separate usable terminal. It requires Docker and `ssh-keygen`.

Frontend checks exercise generated commands and events, view changes, fixed identity,
secret-input cleanup, stale revisions and replies, deletion during a run, keyboard
operation and English/Chinese states. Synthetic IPC and browser rendering do not establish
native desktop or complete C7 acceptance. Failed OpenSSH runs retain private diagnostics
in their owned temporary directory and stop the owned container; successful runs clean up.

Remote additionally checks exact delivered-channel metadata, Streamlocal/Agent refusal,
bounded local resolution/connect, late resolver fencing, fixed-port acknowledgements and
unknown registration/cancellation. Its disposable OpenSSH fixture uses `MaxSessions 0`
and actual incoming connections to client-owned TCP services. Direct and Jump runs require
two peers to deliver a prefix before either can continue, then verify binary payloads,
half-close in both directions and exact counter direction. The fixture covers encrypted-key
and Interactive preparation, occupied ports, forwarding denial, local refusal/recovery,
requested versus actual `GatewayPorts` scope, Stop, SSH loss, complete parent release and
an independent terminal. Only the fixture's container/listeners and private scratch files
are inspected or changed; it needs Docker and `ssh-keygen` in addition to the Rust toolchain.

## Login-attached tunnel checks

```text
cargo test --locked -p scoplen-client-core --lib session_manager::forwards::tests
pwsh -File scripts/test-ssh-attached-forwards.ps1
```

The target Local or Personal Login's selected Local TCP, Remote TCP and Dynamic SOCKS definitions run on
its authenticated terminal transport. Their default Logins and Jump-hop attachments do not
select another connection. The independent run registry still owns admission and traffic
snapshots; attached snapshots additionally identify their terminal and transport. Missing,
unsupported, busy and refused definitions have separate results while the terminal remains
usable. Remote tunnels can also be started independently with their complete-route ownership.

One bounded incoming receiver dispatches Agent channels to the selected identity and TCP
channels only to acknowledged exact Remote endpoints. Controlled public-session tests cover
duplicate tuple refusal before another request/cancel, unsupported and mismatched channels
without a local dial, binary half-close and counters, registration refusal/timeout/Stop,
and cancellation refusal/timeout with late-channel rejection. Unknown registration or
cancellation retains Failed/ShutdownFailed without closing the terminal or retrying.
Stop during held local resolution must close that delivered peer before releasing a late
resolution result, with no local dial and a usable shell.

`session_forward_list` and `session_forward_stop` require the current profile, terminal and
transport. Stopping an attachment ends only its local forwarding and peers, and suppresses that
definition across reconnects of the same logical terminal. Closing the terminal discards this
process-local choice. Transport replacement settles old attached resources before starting
eligible definitions again. Existing independently started tunnels keep their own lifetime.

The Docker fixture exercises public `run_target` with Direct and Jump routes, with binary SFTP,
Local/Remote TCP and SOCKS roundtrips alongside the shell. It verifies distinct exact Remote
endpoints, duplicate tuple refusal, per-entry failures, ignored
Forward defaults and Jump-hop attachments, both Stop paths, old listener/peer release,
eligible recreation on Direct and Jump and independent-run survival. The owned target's OpenSSH
log must show exactly six authentications: two independent runs, two Direct terminal transports
and two Jump terminal transports, with forced network interruption between each terminal pair.
The Jump log must show exactly three authentications: one independent run and the original and
replacement terminal parents. Its container and successful temporary data are removed.
An old Remote run may retain an unconfirmed-cancellation warning after forced transport loss;
the fixture requires that exact historical result rather than claiming confirmed cancellation.
New eligible Remote runs and their peers use the replacement transport; explicit Remote Stop
remains effective and does not interrupt shell/SFTP or other tunnels.

The published D-148 shared adapter preserves confirmed parent network loss through the Jump
byte stream. The terminal uses its existing bounded reconnect policy and current trust and
credentials; normal shell completion and local shutdown retain their non-retry semantics.
Replacing the transport opens a fresh shell and does not restore remote processes.

Core tests and generated-command checks do not establish rendered or native Windows/macOS
interaction acceptance.

## Generated files

| File | Regenerate with | When |
| --- | --- | --- |
| `web/app/src/ipc/bindings.ts` | `pnpm bindings` | A command or a type it uses changes |
| `web/ui/src/fonts/scoplen-serif-sc.woff2` and `.json` | `pnpm fonts` | `web/app/src/messages/zh-Hans.ts` changes |
| `src-tauri/icons/*` | `pnpm icon` | The mark geometry changes |

Tests fail while the bindings or the font are out of date.

## Writing interface copy

Add the English message to `web/app/src/messages/en.ts` first, then write the Chinese in `zh-Hans.ts` as natural Chinese, not a sentence-by-sentence translation, using the vocabulary of `scoplen-docs/11-client-architecture.md` §4.1. Use ICU plural and select forms rather than concatenating strings.
