# Architecture

The canonical architecture is `scoplen-docs/11-client-architecture.md`. This page records how this repository realizes it.

## Layers

```text
web/app (React)  ── typed commands, binary channels ──  src-tauri  ──  scoplen-client-core
      │                                                                      │
   web/ui (design system)                              web/terminal (@scoplen/terminal)
                                                            │
                                               caller-owned Uint8Array streams
```

- `web/app` renders state and sends intents. It never performs cryptography or talks to the
  network. Private keys, decrypted account packages and tokens remain in Rust. Dedicated transient SSH/passphrase inputs are the narrow secret-input exception. Ordinary state
  never carries these values.
- `src-tauri` adapts commands to `scoplen-client-core` and owns windows. Its capability file (`src-tauri/capabilities/main.json`) grants the main window only Tauri's core defaults and the application's own commands. The content security policy in `tauri.conf.json` allows only the application's own resources and IPC.
- `scoplen-client-core` holds every behavior, so it is the same on both platforms and testable without a window.
- `scoplen-client-platform` is the only crate that may contain `unsafe` code or FFI; it is denied by default there too and allowed per module with each block documented.

The shared libraries, Pageant and ssh-key patches are pinned to published `proto@a94554e`,
including D-137 Organization inventory/view, group/policy and user-CA contracts, and the
P-256 short-scalar import correction. D-138 permits an absent verified SSO fact in ordinary
password-Account connection context; it does not invent an SSO authentication time.
D-139 adds parsed inspection of source-IP-dependent connect policies for the initial
local-user-CA issuance boundary.
Fresh Device authentication obtains team scopes; refresh preserves
or narrows the retained family's ceiling.
It retains the D-127/D-128 password-account contracts,
shared strict JSON problem reader, kind-8 descriptor validation and the D-121 asynchronous challenge API with
zeroizing response custody. D-116 adds the object-safe
`Signer::sign_async` hook, awaited by concrete SSH authentication. The built-in agent signer
runs each serialized signing exchange on Tokio's blocking pool. Existing synchronous signers
retain the default hook; other blocking providers need their own override. SSH and agent wire
bytes remain unchanged.

Organization session descriptors retain their exact owning Organization and positive view
revision through Personal bootstrap and offline restoration. Personal sync still selects its
own vault and keys. The separate team assets path captures canonical origin, Account, selected
Organization, its inventory vault, revision and a fresh pull generation. It fetches only the
complete `/view`, stages at most 32 MiB of encoded objects with a 4 MiB per-response limit, then
atomically replaces that team's projection in dedicated SQLCipher tables. An absent former
object is withdrawn locally, without a Personal object write or server tombstone. The
revision-bound ACK is sent only after publication; an uncertain ACK preserves the complete
publication with unconfirmed progress. Partial, foreign or invalid responses never publish.

The open-store background owner repeats a complete pull for each explicitly viewed team at
least every 60 seconds, even when its revision is unchanged. Team hints invalidate only the
captured team's projection and accelerate its pull; membership hints invalidate tracked team
projections before fresh descriptor discovery. Store replacement cancels the owner, and each
pull generation fences late responses. Reopening the encrypted store retains the cache but
requires online current-view revalidation before exposing its rows. Personal notifications
and object progress remain separate. Settings offers View assets with explicit complete-empty,
updating, failure, lost-membership and unconfirmed-ACK states.

`personal_server::teams::authoring` keeps administration separate from the synchronized view.
Nine typed collections reuse public shared codecs and operation-specific Device scopes. Every
live resource read captures its complete fields and strong ETag. A replace or delete sends the
original If-Match once; it does not fetch a newer version or retry silently. The renderer disables
another uncertain or conflicting mutation until an explicit refresh and review. Seven inventory
forms exclude Personal credentials and server-owned trust attribution. Local groups contain
Membership ids, IdP groups stay read-only, and ordinary access rules use the shared pure Cedar
generator for one independent view or connect permission without dependency grants.

`store::team_authoring` durably retains each team's original POST key, resource id, canonical body,
first dispatch time and exact confirmed response in the encrypted Account database. Identity,
Device, Organization, payload and phase checks guard dispatch and completion. An unknown result
survives reopening and only explicit confirmation can send the same original request. A later
refusal cannot settle an earlier lost response. The local receipt supplies no current authority;
each send authenticates and authorizes again. Expired uncertainty is reviewed before archival.
No Organization administration write enters Personal objects or changes Personal sync cursors.

`TeamSshSetup` displays only native public CA material, safe original-request recovery state and
Rust-derived setup rows for independently visible same-team Hosts and Logins. Public-key and
principal fields remain selectable read-only text. Creating a CA uses a durable native preparation
and its exact original confirmation. The renderer constructs no principal and never edits sshd.
The displayed manual configuration requires validation with `sshd -t` before reload.

The client lockfile retains HPKE and P-256 0.14, `crypto-bigint` 0.7.6 and `ctutils` 0.4.5 for
RUSTSEC-2026-0387, without the former 0.5.5 bigint/P-256 0.13 dependency path. Updating the shared
pin requires checking the client's own transitive lockfile; the shared repository's lockfile
does not constrain consumer resolution.

Native text clipboard access stays in the platform crate through `arboard` 3.6.1
(`MIT OR Apache-2.0`), with default features disabled and only Windows/macOS targets enabled.
Its Windows dependencies `clipboard-win` 5.4.3 and `error-code` 3.4.0 declare `BSL-1.0`.
Their standard Boost Software License 1.0 texts were reviewed against the
[Boost license](https://www.boost.org/LICENSE_1_0.txt): `error-code` includes its LICENSE,
and `clipboard-win`'s exact published source revision supplies its
[LICENSE](https://github.com/DoumanAsh/clipboard-win/blob/ed27008ae5d1f10cfbb266de039f0fb35fd05a56/LICENSE).
`deny.toml` permits this license only for those exact crate versions; upgrades require review.

## IPC

Commands are declared in `src-tauri/src/commands.rs` with `#[specta::specta]`. `pnpm bindings` writes `web/app/src/ipc/bindings.ts` from them; a test fails when the committed file differs from what the commands generate, so the frontend and the core cannot drift.

Streams use Tauri channels carrying raw binary frames: `FrameSender` on the Rust side (`src-tauri/src/frames.rs`) and `frameChannel` on the frontend (`web/app/src/ipc/frames.ts`). Frames arrive intact and in order; nothing is encoded as JSON.

The interactive `session_connect` command has a separate typed readiness channel.
It sends once authentication, optional PTY allocation, and the shell request
succeed. The view becomes connected on that notification, independently of
terminal output. Ended and unsubscribed views ignore late notifications.

Keyboard-interactive preparation resolves an explicit kind-8 Credential on each
saved target or Jump Login. Missing Credential references retain the existing
local-material selection policy. Ordinary authentication continues only from valid
partial success advertising keyboard-interactive. Rust retains the same reviewed
connection, preserves RSA rejection metadata, and opens channels only after full
success. Unsupported further factors fail explicitly.

Each hop's authentication has a 300-second absolute deadline after trust, including
key passphrase entry. Every server challenge has a 120-second reply deadline capped
by that budget. Pending metadata checks its deadline, expected answer count, response
kind and one-use prompt id under the response lock. `session_respond` also names the
active transport. Cancellation and errors discard pending state and release the chain.
Uncontrolled, echo-aware DOM fields are the dedicated transient input boundary;
literal server text remains separate from trusted hop identity. Both echo policies
are sensitive. Answers become zeroizing Rust values at IPC, never enter snapshots
or stored records, and are not reused by reconnect. Zero-prompt requests require
an explicit empty response.

## Terminal package

`web/terminal` builds `@scoplen/terminal`, a framework-agnostic custom
element and a React binding. The desktop consumes its local workspace package.
K-8 specifies a versioned npm artifact for native Console terminal and playback use.
The source and sink boundaries accept
`Uint8Array` frames (including Web Streams); subscriptions receive an
`AbortSignal` and must provide cancellation. The element serializes sink writes,
enforces bounded output/input/pending-write limits, and cleans up source
subscriptions when disconnected. The package has no Tauri or client-core
dependency, so the native Console can adopt the same API. xterm.js core
renders ANSI terminal state and bounded scrollback; the search addon, profile,
clipboard, and explicitly confirmed broadcast APIs remain inside this boundary.
`TerminalWorkspace` stores session-agnostic tab and nested split layout state;
the caller binds terminal elements and transports to each pane. Renderer
initialization has an accessible bounded text fallback and reports a typed
error when host capabilities are missing. Unicode 15 widths and bounded rendered-state
serialization are implemented. C4 tracks the remaining renderer, image, native IME and
complete interoperability acceptance.
The package copies xterm's stylesheet into its distribution and loads it inside
the terminal custom element's shadow root, so the renderer styles are scoped to
the component in both desktop and browser consumers.

## Saved terminal workspaces

The Rust `workspaces::Workspaces` facade creates, lists, opens and tombstones
device-local Workspace objects in SQLCipher. The internal version-four layout
stores ordered binary terminal trees, each tab's focused slot and the selected
tab or Hosts, explicitly selected saved tunnels and each terminal's Files state.
Its fifth CBOR map field covers exactly the terminal slots with null for closed
panels or opaque directory bytes for open ones. Paths retain 1 to 4096 bytes,
without NUL or display-text substitution. Terminal SessionSpecs keep only Login
references; tunnel specs retain the selected Forward and Login. Create validates the
entire definition before writing; Open resolves every current dependency
before returning complete trees with fresh runtime session identifiers. Neither
operation reserves or connects a transport. The four generated `workspaces*`
commands run against the captured `ProfileRequest`; a replaced or unavailable
profile cannot apply an old request to the new store.

Trees are bounded to eight leaves per tab, three branch levels and 64 total
slots including at most 16 saved tunnels, within the existing object and 64 KiB
layout limits. Unsupported layouts, including versions one through three, remain
byte-identical and deletable.
Missing dependencies make Open unavailable. Foreign Workspace metadata is omitted
from the list, and foreign reads and deletes are refused. New saves stay local;
they do not adopt existing inventory into sync.

`shell.tsx` binds each layout leaf to an ordinary `SessionTerminal` with its own
SSH transport, prompts and output. Flat keyed wrappers stay under one stable DOM
parent; `terminal-layout.ts` calculates their rectangles without remounting
terminal elements when a sibling splits or closes. Equal halves retain a minimum
320 by 240 CSS pixels per pane, including its header, and scroll inside smaller
windows. The shell moves actual input focus separately from layout selection and
checks the selected pane before restoring focus after a connection prompt.

Closing a pane awaits its output checkpoint before collapsing the parent to its
surviving child. Whole-tab and window close use the same per-pane controllers;
failed checkpoints keep the affected panes for retry or explicit discard.
Explicit Workspace Open appends fresh ordinary sessions and preserves existing
ones and starts selected saved tunnels through the ordinary ForwardManager. Startup,
unlock and list do not restore connections automatically. A terminal's Files panel
waits for its first ready transport before listing its saved directory through the
same SessionManager connection. Shell captures panel/path intent without retaining
file contents or jobs. Failed directory requests retain the selected path with explicit
Retry/Home; later transport replacement closes Files through its ordinary lifecycle.
Saved output, remote processes and transfer queues are not restored. Native interaction
and application/system restart acceptance remain separate roadmap outcomes.

## Selected-terminal snippets

The existing Rust `snippets` facade owns saved definitions, validation and nonsecret
Text/Integer/Choice preparation. `SessionSnippets` presents one prepared command and
an ordered snapshot of one to 64 existing session/transport pairs. The shell enumerates
tabs in display order and panes in depth-first order through getters registered by
ordinary `SessionTerminal` views. Only ready live connections are candidates. The current
pane is the only default; each target retains its Host/Login label and tab/pane location.
These getters expose existing connection state without owning or reserving sessions.

Changing variables or selection discards the review. Explicit confirmation sends the
exact prepared bytes plus one CR through the existing profile-bound `sessionInput`,
sequentially with one invocation outstanding. Captured readiness guards refuse known
stale targets without substituting their replacement transports. Surviving targets
continue after individual failures. A queue acknowledgement displays Sent to terminal;
known pre-invocation unavailability displays Not sent. Any failure after invocation
displays Result unknown, because a generic IPC failure does not establish queue handoff.
Diagnostic strings never determine execution status.

The originating dialog's existing mounted and exact-transport guards stop later sends
after close, pane/transport replacement, active-tab or Account changes. Late replies
cannot update a replacement dialog. Review and outcomes are transient React state;
there is no execution job, retry owner, additional lease, automatic connection or remote
exit-status collector. Secret definitions remain redacted and read-only. No shared
contract, generated IPC or production Rust change is required for this target selector.
Public-session OpenSSH evidence and simulated frontend lifecycle tests remain separate
from rendered/native feature acceptance.

## Team name settings

`personal_server::teams` resolves the selected team's current Account-bound Resource and
returns only its display metadata and exact strong ETag through `TeamSettingsView`. The
existing captured `ProfileRequest` and session checks bind reads and updates to the Account.
An explicit Save validates the shared name codec and If-Match profile, signs the actual PATCH
target and sends one request. Only a complete matching 200 Resource with valid HTTP metadata
can replace that team's displayed metadata. Personal identity, inventory and sync are unchanged.

The existing Teams view retains the captured edit transiently. Conflict or uncertain completion
requires an explicit fresh read and review before another Save; no durable mutation job,
automatic retry or silent ETag replacement is created. The editor's local revision suppresses
late replies after Close, while the existing Account boundary remounts the view on generation
changes. Roles remain display values and server authorization is authoritative. Missing write
scope leaves discovery and Personal use available. Creation keeps its separate durable recovery.
Rendered/native acceptance remains separate from frontend simulation and HTTPS verification.

## Local data

`scoplen-client-core::store` is the SQLCipher store. It is opened with a raw 32-byte key, so SQLCipher runs no key derivation of its own; a wrong key fails on the first page. Migrations in `store/migrations.rs` run at startup in one transaction, and a store with a newer schema than the build knows is refused rather than modified. Replicated objects are kept as their deterministic CBOR envelopes with per-field clocks. A local write is stamped with the next device clock, applied to the stored object, merged with the stored version through `scoplen_model::merge`, validated, and committed; subscribers hear about it only after the commit. The store also enforces the 100,000-objects-per-vault limit (D-36). Objects created before sync enrollment have no vault.

`local_key` decides how the database key is protected: by the platform keystore (`scoplen-client-platform::keystore`), by the keystore plus a passphrase envelope (`scoplen_crypto::LocalDatabaseKeyEnvelope`), or by the passphrase alone on a system without a keystore. Setting or changing the passphrase rewraps the same key, so the store is never re-encrypted. `local_data` is the state machine the interface drives: open, needs passphrase, needs a new passphrase, or unreadable. An unreadable store is renamed and kept, never deleted.

Windows keystore deletion opens only the slot's exact current-user name in the Platform Crypto
Provider. Key opening uses `NCRYPT_SILENT_FLAG`; deletion uses the provider's default flags.
`NTE_BAD_KEYSET` from that key-open call confirms absence. If opening the provider or key
instead returns `NTE_DEVICE_NOT_READY`, software cleanup additionally requires
`Tbsi_GetDeviceInfo` to report exactly `TBS_E_TPM_NOT_FOUND` and the protected file to be
absent or successfully authenticated by DPAPI. A present TPM or any other detection failure
does not permit cleanup; TPM, unknown, damaged or unreadable files remain untouched. Once a
native key handle is open, every deletion error is returned without this fallback. The native slot is
checked even for DPAPI or missing blobs: an earlier TPM wrapping attempt can leave a native key.
Once native deletion succeeds or absence is confirmed, the adapter removes the blob. A file
removal failure is returned; deletion can be retried against the now-absent native slot.
The native deletion and file removal are separate operations. TPM-backed deletion still
requires acceptance on a real TPM-equipped device.

`repository` gives typed access to every object type of `04-object-model.md` §4. A record is a read view of a stored object; a change names only the fields it sets, with `Edit::Clear` writing `null` to clear an optional field (D-57) and map changes naming the entries to set or remove. Because a change touches only its own fields, fields this build does not know survive every write. Credential secrets are never part of a record: `credential_secret` reads one when a connection needs it, and a change containing a secret is redacted when formatted. Gateway networks are authored by the organization's server and are read-only on a device.

The C3 independent-object facade builds on those typed records rather than
letting the interface edit raw fields. AccessProfiles, Credentials, and local
Routes have separate redacted DTOs and input validation. Profile creation or
replacement and the Host default reference are committed together, while
deletion checks Forward, Workspace session, jump-route, profile, and route
references first. Shared credential input material is wrapped in `SecretVec`;
device-bound password input is written to the device-local credential table.
Creating a device-bound key asks the platform crate to generate a P-256 key,
protect the scalar in a per-credential macOS Keychain or Windows keystore slot,
and return an opaque `device-keystore-v1:<credential-id>` handle. The
credential object stores this device's OpenSSH public key in its `devices` map;
the local table stores only the handle. Connection planning validates the
handle, resolves it just before signing, and wraps the returned scalar in
`SecretVec`. Hardware-bound credentials never accept pasted material, and
`SecurityKey` returns a typed unsupported-capability error until the
libfido2/WebAuthn interaction boundary is implemented. Neither private form
is ever present in a result, debug representation, or IPC error.
Managed Routes remain readable but reject local create, update, and delete
operations until the organization client owns them. Profiles and Routes whose
references were tombstoned by another device remain visible as orphaned items;
the restore command writes the missing object through the normal model path,
while deletion removes the dependent object after the usual reference checks.

After every committed change the shell sends the frontend a `storeChanged` event with the type and identifiers of the changed objects; `useStoreChanges` (`web/app/src/ipc/store-events.ts`) subscribes to it. `LocalData` keeps the listener attached to whichever store is open, so events continue after unlocking or starting with empty data.

`SQLCipher` is built with a vendored, statically linked OpenSSL on both platforms, so a build never links a system OpenSSL by accident.

## OpenSSH migration

`inventory::openssh` reads a bounded configuration/include tree, evaluates first-value
Host rules for concrete aliases and maps representable results to existing Host,
AccessProfile, Credential, Route and TrustRecord objects. Include evaluation restores its
outer Host state. The importer accepts `*` and `?` Include patterns in lexical order;
character classes, Match and unsupported directives report source/line information and
exclude affected aliases. ProxyCommand must fit the existing literal-argument transport;
shell operators/expansion are not converted. Jump hops must name imported Direct aliases.

The safe preview contains source paths, evaluated values, identity choices and effects,
without key bytes or passwords. Existing Credentials pass ordinary material preflight;
an unusable implicit identity leaves the row awaiting an explicit choice. Public source
keys create exact-key Agent Credentials and private OpenSSH source keys create shared
Credentials inside SQLCipher, retaining the connection-time encrypted-key unlock policy.
Only ordinary exact known-host endpoints or literal HostKeyAlias associations create imported trust. Conflicting keys of one
algorithm and keys marked revoked are withheld; unsupported trust entries remain reported.

Migration 22 adds `openssh_import_sources`, an encrypted device-local ledger from canonical
root source and source object key to object identity. It never enters synchronized object
fields. Reimport retains stable identities, preserves unrelated fields and emits no model
writes for unchanged rows. The preview fingerprints all read source bytes and the relevant
mapped/selected objects; confirmation replans, compares the projection and rechecks the
inventory revision inside the immediate commit transaction. Object changes, implicit
metadata, source mappings and stale source-trust tombstones commit together before events.
For each retained alias the source's current trust set replaces its previous imported set;
manual trust and inventory for aliases absent from the source remain unchanged. This is
an explicit migration workflow, not automatic bidirectional file synchronization.

The same module previews standard OpenSSH export from a read-only inventory snapshot and
the local source ledger. Its DTO contains only display data and paths. Password export emits
an external prompt; Agent export writes the exact public identity sidecar; software-key export
compares the actual resolved private-key public half with an existing source file and references
that file without copying it. Encrypted source public halves can be checked without unlocking.
Source bytes and current inventory bind the preview; confirmation replans before creating files.
Only compatible Direct and Direct-hop Jump Logins are included, with complete per-row exclusions
and no route downgrade when a required hop is unavailable.

Stable per-Host HostKeyAlias values scope ordinary current-policy trust independently from
endpoint equality. Unsupported saved trust semantics exclude the associated Host; absence of
saved trust permits ordinary external first-use review. The importer accepts constrained
password/publickey preferences, IdentitiesOnly yes, IdentityAgent none and literal HostKeyAlias, preserving exported
authentication and trust associations. Password import requires an explicit saved Credential.
The profile-bound native command chooses a parent folder and creates a fresh timestamped child;
all files use create-new writes. Failure cleans only that newly owned child and reports its path
if cleanup fails. No external private source file or existing destination is changed.

The `sssh` client opens an existing Local or installed Personal profile through
`OpenSshExportProfile`. Connections default to Local. The CLI resolves an exact
saved Login, checks its route revision against preparation and rechecks the
profile before starting a shell or a single exec. It refuses interactive
credential and trust prompts. The terminal mode guard restores local input
and output when the session ends. SSH output is never sent to a desktop pane.

Both OpenSSH export commands require an explicit profile and use the scoped generation
snapshot, including the current profile binding and friendly alias resolution.
`config generate` publishes a complete generation through the Settings wrapper.
`export` rechecks the chosen parent and unoccupied destination after confirmation
and writes a standalone directory with the same scoped writer. It requires a
compatible Login, leaves the wrapper untouched and never switches the desktop.

### Native workspace commands

`sssh workspace` uses the same Specta registry as Tauri. A local, hidden
window dispatches application commands with a captured profile generation.
There is no listener, arbitrary plugin invocation or caller-supplied IPC
header. The desktop and a persistent CLI engine take an exclusive data
directory lock before starting the profile catalog. Discovery needs no lock.

### Hosted setup and local data

Only an explicit action in the official build starts browser setup. Rust
registers a fresh verifier at the fixed HTTPS exchange endpoint. The browser
receives only its SHA-256 challenge and locale. After browser confirmation
the initiating profile polls for a server origin or a D-182 registration
grant. The existing setup parser validates the original bytes in memory.
Registration, recovery key custody and device admission remain native.
Failure or cancellation never triggers automatic registration replay.

Local copy reviews are single-use, expiring and bound to the active
destination. Rust checks both encrypted stores again, remaps references,
requires separate secret and SSH trust selections and commits the copies,
source receipts and initial sync queue atomically. Local remains independent.

## Desktop updates

The native Tauri adapter owns the desktop update channel. The WebView can
request an update action for an exact version. It cannot provide an artifact,
URL or trust key. Rust verifies the signed manifest before platform selection
and Tauri checks the package signature and bound version before staging
and again at installation. The in-memory candidate belongs to the device.
Account switching cannot change its source. Installation fences new profile
requests and refuses existing activity without cancelling it.

## Account identity

All users enter through one sign-in form. Teams are discovered after
authentication. Hosted Personal creation opens the configured HTTPS page
in the browser and uses the same native setup review as self-hosting.

Migration 11 adds neutral, device-local admitted provenance with immutable canonical origin,
Account, Personal vault and device bindings. The row stores compact root/certificate, revision,
key-projection, encrypted-artifact and opened-epoch-set anchors; it does not duplicate every
historical epoch ciphertext. `personal_sync` remains the complete verified bootstrap snapshot.
Identity roots, device keys, origin and account ownership cannot change in place once admitted.
Each store belongs to one immutable Account; the independent Rust profile catalog described below
selects stores. Native D-126 profile/Team switching remains incomplete.

Runtime authentication, account reads, bootstrap, inventory and trust require saved neutral
admission anchors, verified locally against the retained private roots. The archived entry decoder
and conversion path are removed. Historical session markers, cached bootstrap responses and
completed pairing checkpoints cannot install admission. Active identity reads select bounded
private material and current metadata, excluding `enrollment_request` and `paired_handoff`.
Orphaned archived entry status uses only an existence query against `personal_pairing`.
Historical tables, columns and payload bytes remain unchanged in SQLCipher.

A retained profile without anchors can explicitly revalidate its current device authority when
its original device keys, ARK and private Account roots remain available. The operation uses
ordinary signed-device authentication and complete K-4 verification; all previous certificate,
revocation, revision and epoch evidence remains binding. Credentials stay transient until a
FULL-synchronous IMMEDIATE transaction checks the unchanged identity, auth generation, device
keys and snapshot bytes, while the caller holds its captured open-profile generation fence.
The transaction installs neutral anchors, session and bootstrap together. Failure leaves the
original profile unchanged. This path does not confirm pending D-128 operations or receipts.

Status performs no network work or mutation. It verifies saved anchors, reports explicit
revalidation for retained keys without anchors, and reports retirement for orphaned archived
entries. The
production enrollment, invitation replacement, recovery export and pairing APIs, IPC and Settings
controls are removed. Fresh registration and password sign-in remain unavailable until D-128 is
implemented, and Settings says so without an inert registration form.

The Rust-only registration preparation surface is independent of those retired entry paths.
`prepare_registration` consumes an owned `SecretVec` password on a blocking caller, admits at
most one process-wide D-127 derivation without a wait queue, and uses the published shared
password, hierarchy, certificate and K-4 codecs. It generates new operation/Account/Personal
vault/Device ids, independent software Device signing/KEM keys, Account roots, random ARK,
epoch-one vault key and recovery key. Password, Device and recovery wrappers open to the same
ARK; both private roots reconstruct exactly and the Personal wrap opens to the generated key.
Only then are deterministic `Pregister` bytes and their additional Account signature retained.
Passwords, AuthSecret and KEK are never stored. Reopening revalidates the signed exact bytes,
available private roots, Device/recovery wraps and Personal key without another derivation.

Migration 12 adds `personal_registration`, separate from `personal_server`, device key pairs,
admission anchors and sync snapshots. Preparation refuses profiles with current or archived
Account setup material. Pending software private material is redacted, zeroizing and protected
by SQLCipher; no hardware-backed/non-exportable signer or KEM provider is claimed. The pending
Device id never replaces `Store.device_id()`, which still owns account-free local writes.
Local objects remain local. The separate confirmed installer creates an isolated Account store;
preparation never rebinds the existing singleton.

Recovery export writes only to a new native-selected path and flushes the file before durably
marking it saved. Unix uses mode 0600; Windows inherits the destination directory ACL, so the
caller must choose a private location. Failed writes or marker commits preserve the pending
keys, leave confirmation false and may leave an incomplete file; the next attempt needs a new
path. No user-owned export is overwritten or deleted. A separate explicit operation confirms
keeping the saved key. Both markers and the exact captured operation are required for submit.

`registration_challenge` chooses `submit` only for a never-dispatched, recovery-confirmed
preparation. `registration_request` signs a fresh shared D-128 proof and FULL/IMMEDIATE-commits
the unknown marker before returning any Submit request to a caller. From that point cancellation,
lost responses and restart preserve the original signed bytes and keys and select only `confirm`
unless a trusted result independently establishes that this exact Submit made no business change.
Exact bounded committed confirmation binds kind, operation, digest, all ids and revision using
the shared validator and stores only historical outcome. Neither it nor a JWT installs neutral
admission, ordinary tokens, sync/upload authority or an active profile. Pending records cannot
enter retained-device revalidation. All local actions fence the original open-store generation
and operation id; immutable pending business bytes and monotonic state also have SQL constraints.
`exchange_registration` owns one explicit Submit, Confirm or Retry action in Rust. Its native
HTTP path uses verified TLS 1.3/H2, no proxy/cookies/redirects/automatic retries, bounded shared
codecs, exact cache-prevention/media metadata and shared strict problem decoding. Typed errors
never expose server detail, keys, request bodies or network diagnostics. Both exchanges are
independently bounded by the transport deadline. Cancellation or profile replacement stops I/O;
captured store and exact-record comparisons fence key use, dispatch and result transactions.
Dropping the future after Submit handoff preserves uncertainty.

Migration 13 adds monotonic dispatch and unchanged generations plus a durable retry deadline.
The original phase, business bytes and keys never reset. Only a complete trusted Submit problem
with the exact registered status/code/changed/retryable profile may mark that dispatch unchanged.
The separate Retry action then obtains a fresh Submit challenge/proof, increments dispatch and
retains the older unchanged evidence. A timeout, TLS/connect failure, cancellation, redirect,
malformed or unknown problem never earns retry permission after handoff. A Confirm response
cannot mark the original Submit unchanged, even when it reports no business change or no receipt.
Attempted preparations remain retained; changing usernames or discarding their keys is outside
this boundary. Independent password sign-in and installed-Account password changes use separate
pending records and native commands.

Migration 14 adds an encrypted Local-owned `account_profiles` catalog, durable `profile_selection`
generation and an immutable `account_profile_binding` in each Account store. Account identity is
the composite canonical origin and Account id. At most 128 Accounts are retained on one device;
each receives a random device-local directory under `accounts/<profile-id>/`, its own SQLCipher
key and platform keystore slot. Without a keystore the caller must separately provide that
profile's local passphrase; no Account password is reused automatically. This argument unlocks
existing protection or creates the no-keystore fallback. It does not add a passphrase to an
already unlocked keystore-backed profile. The immutable binding
includes original operation, Device, vault, complete signed registration payload and exact receipt.
An ordinary `Store::open` rejects a bound Account store; the contextual factory verifies the
binding before migrations and cannot replace existing identities or use another Account's Store.

`PersonalServer::install_registration_profile` requires a current Local `ProfileLease` and exact
positive phase-two confirmation. A durable reservation precedes key/file work. The new store
retains the original generated Device id and private material but initially has no admission,
tokens or usable sync state. Ordinary challenge/Device authentication verifies same-origin JWKS
and the full JWT identity/scope binding; fresh DPoP protects complete K-4 session, Account-key and
Personal-vault-key reads. The original signed registration anchors Account roots, Device
certificate, encrypted key artifacts and epoch-one Personal key. Higher membership revisions with
the same supported roots/key generation and valid wraps are legal. Unsupported root/epoch changes,
revocation, substitution or incomplete bootstrap fail closed.

After verification a FULL/IMMEDIATE target transaction checks original provenance, private keys,
auth generation and previous anchors/snapshot, then installs admission, tokens and bootstrap
together. A second FULL/IMMEDIATE Local transaction marks the catalog entry ready, advances the
selection generation and archives the exact confirmed pending record. Unknown registrations
cannot be deleted. Clearing only this completed record permits preparation of a second Account.
A crash between these transactions retains both the original pending record and the reservation;
retry reopens the same target and reauthenticates against current K-4 before publishing it. Once
publication completed, catalog provenance permits a fresh explicit installation retry without
repeating registration. Receipt and JWT alone never grant admission.

`AccountProfiles` starts after Local unlock with the native Personal background runtime. Safe
listing exposes metadata only; the last durable selection is a reopen hint. Every explicit
Account/Local reopen allocates a fresh Store Arc and durable owner generation. Consumers capture
opaque leases and resolve bounded operations with `with_current_store`; foreign or old leases
fail before executing. Bounded private signing also holds the exact profile and root Local locks;
network waits hold neither. Cancellation, root replacement and profile selection stop pending
installation, and final transactions reject stale results. Switching cancels the old Personal
background owner before publishing the new one. No inventory is copied, adopted or uploaded.
The native profile commands and generation-bound frontend invokers preserve this Rust boundary
through desktop Account selection, sessions and Team context.

Migration 26 adds Account-only password replacement. `begin_password_change` reads the
immutable installation provenance for the original username/generation, verifies retained
roots and the enrolled Device, and normalizes both passwords through shared D-127 before
any network or KDF work. A complete old-password bootstrap is projected into the existing
K-4 validators, preserving revision floors, known revocations, recovery and Personal epochs.
The old password wrapper must open the retained ARK and roots. A fresh salt and checked
positive-u64 successor wrap that same ARK; reopening verifies it before Account signing.

The Account's SQLCipher pending row retains exact protected bytes, signature, original public
anchors/Device reference, capability expiry and monotone dispatch/unchanged evidence.
FULL-synchronous IMMEDIATE transactions record unknown before Submit dispatch. Every exchange
uses a fresh challenge and the original enrolled Device signing key. Trusted unchanged Submit
problems allow explicit Retry; Confirm failures never prove the original Submit unchanged.
Unknown work cannot be deleted or replaced, including after expiry, cancellation and restart.
Commit atomically saves its exact receipt, redacts the capability and raises the credential
floor, encoded as unsigned big-endian eight-byte data. Historical confirmation can never lower
that floor or alter authentication, immutable installation provenance, Device or vault state.
Status also one-way redacts expired capabilities. Confirmation requires original retained keys,
without requiring a current native access session or current online Device authorization.

Migration 8 adds a monotonically increasing authentication generation, the verified scope ceiling,
single-use refresh claim and an optional Retry-After deadline, alongside the saved absolute family
expiry. Initial authentication accepts exactly D-107's initial scope set. An explicit
key-verification or sync action refreshes when the access lifetime received from the server, capped by the verified JWT
expiry, has at most 60 seconds remaining. Status, offline key reads, inventory reads and recovery
never initiate refresh. The active background owner refreshes before reconnecting near expiry.

A FULL-synchronous IMMEDIATE transaction captures the current credentials and consumes them
locally before refresh I/O. Other processes cannot claim the same credential. Success verifies
same-origin JWKS, signature, issuer/audience, account/device/JKT, Personal membership shape,
scope subset and non-extending absolute refresh expiry before a generation/identity/device-key
CAS atomically publishes both new tokens. A fresh signed-device exchange also has a durable
generation fence; a late refresh or authentication response cannot overwrite a newer session.
Protected requests recheck the local generation before sending, and a 401/403 invalidates the
matching session without clearing offline keys or inventory.

Cancellation, crash, malformed or unverifiable success, lost response and unknown commit leave
the refresh claim spent. Recovery is an explicit fresh challenge, never an old-token replay.
Only an exact noncached no-store/no-cache unchanged nonce problem allows one immediate retry
with a fresh proof; an exact unchanged storage or rate-limit problem restores the claim for a
later operation. A rate limit requires a canonical decimal Retry-After between 1 and
300 seconds and persists its deadline. A connector failure proven to precede transmission also
restores the claim. Rejected or unverifiable responses never
restore it. Legacy sessions lacking a verified scope ceiling require fresh authentication;
their identity, original artifacts and saved bootstrap are retained.

`PersonalServer::query_account` is an explicit read-only operation for D-99/D-113. It reuses
the same native refresh owner, validates the issuer/account/device/JKT and exact `account:read`
scope, and binds a new token-specific DPoP proof to each GET. The TLS 1.3 transport bounds the
profile to 4,096 bytes and device statements to 6,291,456 bytes; shared codecs require exact
cache-prevention metadata and the profile's matching ETag. Redirects, compressed responses,
duplicate metadata and wrong media types fail locally. This action does not bootstrap sync
keys, move inventory or mutate device membership.

The entire statement set is decoded and verified against the locally retained account signing
key. Every certificate must bind that account; duplicate certificate and revocation device ids
are rejected, all revocations are applied, and the active set must contain the exact retained
current-device certificate. No response-provided key becomes trusted. Names and platforms are
signed claims; the set cannot establish a malicious server's completeness or freshness and is
not used to bypass K-4 anti-rollback or rotation validation.

Migration 9 stores the raw bounded profile/device responses and local manual-query completion
time as one SQLCipher snapshot. Cryptographic verification and durable publication run off the
async executor. A single FULL-synchronous statement replaces both only while the original
authentication generation, unexpired token, origin, account and retained identity still match.
Failure or a stale session preserves the prior snapshot. `personal_account_snapshot` reverifies
the saved statements locally even after authentication expiry; it never initiates refresh or
network I/O. Safe IPC carries only account id/email, active signed names/platforms/ids and the
current-device flag plus the local query time, without certificates, keys or credentials.

`PersonalServer::bootstrap_sync` is the Rust-only K-4 retained-identity boundary. It revalidates the
retained access token against same-origin JWKS, its account/device ids and device thumbprint,
expiry, and both `keys:read` and `sync:read` scopes. Its separate HTTP/2-only client requires
TLS 1.3, verifies platform trust, and sends canonical CBOR with a fresh DPoP proof bound to
each method, URI, token, and signing key. No redirects, cookies, proxies, or retries are used.
Each complete response is independently capped at 4 MiB; server-announced quotas never
change this budget. Session descriptors, including unknown kinds, are retained verbatim.

The bootstrap reads `POST /sync/v1/session`, `GET /sync/v1/keys`, and the retained Personal
vault's keys. It verifies neutral admission anchors, the account signature, signed device list and
revocations, exact local certificate, device ARK wrap, encrypted account signing/KEM keys,
recovery ARK, and Personal epoch key using shared `scoplen-crypto` constructions. Decrypted
material must equal the retained private material. Membership-only revisions may advance while
the anchored account ciphertexts, recovery artifact and complete Personal epoch-key projection
stay unchanged. This device's unchanged ARK may have a fresh valid wrap. The persisted revision
floor prevents rollback after restart; admitted provenance anchors its first bootstrap. All
retained Personal epochs remain available for older envelopes. New or pending key rotation
returns the distinct `RotationRequired` result and preserves the old snapshot. Other vaults
are metadata only.

Migration 5 adds a single encrypted `personal_sync` snapshot with the raw session/account/vault
responses. A FULL-synchronous transaction publishes all three only while the original
admitted context, private material, device keys, authentication generation, unexpired access token,
and prior snapshot generation still match. A competing authentication or bootstrap cannot publish a
stale result. `load_sync_bootstrap` decodes and cryptographically revalidates all artifacts on
restart without requiring network or an unexpired token. Its secret key handle stays in Rust;
there is no IPC export or automatic inventory migration.

`sync_personal_inventory` is a separate Rust-owned one-shot action (D-112). The caller names the
retained vault and exact object ids whose upload was confirmed. Existing local object references
must already belong to that vault or be explicitly selected; references never expand selection.
Migration 6 adds immutable K-1 adoption copies, per-object base sequences and dirty markers,
and separate applied/confirmed-ack cursors. Adoption, copies, ownership and queuing commit together
with FULL synchronous durability. Every subsequent local write, tombstone and restoration marks
an adopted object dirty inside its normal transaction. New objects stay local until selected.
The immutable copies restore as new local ids; references within the restored selection are
remapped at known K-1 reference fields only. Opaque secrets, unknown fields, device ids, and
account ids are preserved. Device-local credential secrets and handles are not duplicated.

Each cycle requires `keys:read`, `sync:read` and `sync:write` and refreshes the verified bootstrap.
It pulls before writing, separates canonical query parameters from the DPoP target, checks the
Personal envelope's epoch and certified signer against its response metadata, verifies signatures
and AEAD, and checks the decoded object's id/type/schema and tombstone. All objects on a page
must validate before one immediate transaction merges fields, advances the local HLC, queues
unpublished local differences, updates bases, and advances the applied cursor. Notifications
follow commit. Cursor compare-and-swap prevents another store from publishing stale progress.
Unknown object types and fields retain their K-1 representation.

Only after the page is durable does the client acknowledge its applied cursor. A larger server
ack maximum cannot move either local cursor. An uncertain acknowledgement retains the applied
cursor and earlier confirmed ack; the next cycle rechecks the feed before acknowledging.
Local migration 32 adds a nullable per-vault success time. Record the device
clock at a verified final acknowledgement only when the cursor is current
and the outbox is empty in that transaction. Preserve the previous time on
partial pages, failed requests and local edits. No earlier sync time is inferred.
The complete response budget is 9 MiB, individual envelopes at most 1 MiB, change pages at most
eight objects, and writes at most eight objects / 4 MiB further limited by session announcements.
Each cycle bounds pages, batches and conflict retries. `more` reports a safe continuation point.
The HTTP Date header must be present and the device wall clock within the specified forward-skew
limit before writes. The native background owner schedules bounded continuations and recovery
cycles only for already adopted Personal objects.

`PersonalSyncRuntime` starts at native startup and follows local-store unlock, creation, reset
and shutdown independently of Settings. It remains inactive until a saved bootstrap passes
offline identity/key-anchor verification. Store replacement cancels the old future and its
HTTP requests, reconnect delays and HTTP/2 driver. A cancellation guard serializes each synchronous
local commit with store replacement and shutdown; late old responses cannot commit or publish status.
Store authentication/bootstrap watches wake
the owner; object subscriptions schedule only a dirty adopted outbox. Remote-only apply and the
cycle's own bootstrap signals do not create a self-triggered loop. Manual inventory requests
wait at the same FIFO operation mutex, preserving their exact reviewed object/version selection.
Background requests always carry an empty adoption list and never consume a review ticket.

Notifications use platform certificate verification, TLS 1.3, negotiated HTTP/2 extended CONNECT
and the shared D-75 context/auth/ready codecs. A fresh DPoP proof binds the opening method reported
by the server, the canonical HTTPS target, current access token and retained device key.
An ingress that forwards extended CONNECT as a classic WebSocket upgrade causes the server to
report `GET`. The native client signs that method over the same verified HTTPS origin. It bounds
each reassembled message to 16 KiB before CBOR parsing and closes on text, invalid ordering or
oversized data. Credentials are sent only in the first binary auth message. Control frames and
bounded close handshakes remain active. Thirty-second Ping/Pong checks detect a silent socket.
Each reconnect uses fresh credentials/proof and schedules catch-up, with exponential delays
capped at 60 seconds. If a local operation holds the mutex, retry after 250 ms and preserve
the connection failure count. An unavailable socket enables polling every 60 seconds.

Hints coalesce; they never advance the durable change cursor. Typed revocation invalidates only
the captured token/generation and fences further requests; a 1008 close alone does not revoke.
Rotation hints increment a store key-retrieval fence checked before every next sync request.
Each new cycle retrieves fresh keys; an unsupported rotation pauses with a safe actionable state.
Responses are rechecked against current authentication before local apply. Sent writes retain
the existing unknown-outcome/pull-before-retry rules. Local editing, offline keys and SSH remain
independent of network or authentication failures.

Writes contain only encrypted signed K-1 objects. Confirmed assignments update bases and clear
only the exact sent version; a concurrent local edit stays dirty. Write assignments never advance
the applied cursor. Complete request-bound 409 conflicts decrypt and merge before a bounded
retry. A transport failure, malformed success, or uncertain commit preserves the queue; every
subsequent attempt pulls and merges instead of replaying the old batch. This path still supports
membership-only account changes and the retained Personal epoch set; key rotation remains incomplete.

An exact unchanged `410 sync.cursor_expired` triggers full snapshot reconciliation. Snapshot
pages contain at most 32 objects, each HTTP response at most 9 MiB, and the entire pass at most
32 MiB of response bodies, 100,000 objects, and 60 seconds. Body accounting includes ignored
extensions. Query-bound cursors, unique ids across pages, signer/epoch bindings, signatures,
AEAD, tombstones and K-1 validation must all succeed before any inventory mutation. The session's
announced vault sequence is the fixed baseline: the final snapshot cursor must equal it. A
newer sequence safely aborts as concurrent activity; the next bounded cycle obtains a fresh
session. There is no unbounded automatic retry and no cross-page snapshot token in this contract.

Migration 7 adds append-only encrypted recovery copies, each with its own id. A single FULL
synchronous immediate transaction compares the old applied cursor, re-reads current local
objects, merges every present remote object with concurrent local edits, removes missing clean
objects, preserves missing dirty objects as recovery copies, and adopts the final snapshot
cursor. A missing object with no confirmed base or a base beyond the last confirmed ACK is
also preserved conservatively. This includes newly adopted objects that have never uploaded;
they are not silently re-created on the server. The complete transaction rolls back on any
validation, ownership, capacity, or cursor failure, with no notifications before commit.
After server restore, a snapshot can lower the expired cursor; confirmed ACK evidence is clamped
to that snapshot position in the same transaction. Only then is the snapshot acknowledged.
An unknown ACK result retains the committed inventory, recovery copies and earlier confirmation.

Recovery copies are distinct from original adoption copies and remain immutable across restarts
and restores. Restoring exact copy ids creates fresh local ids, remaps known references between
the selection, and clears tombstones without creating sync entries. Multiple historical copies
of one original cannot be restored in one selection. Device secrets and keystore handles remain
at their original device-local ids and are never copied to restored ids. The new objects require
a fresh D-112 review and confirmation before upload.
Recovery-history reads are independently bounded to 100,000 copies and 32 MiB of stored K-1
envelopes. A bounded SQL length/count check runs before decoding; exceeding either limit returns
the explicit resource-limit state without silently truncating the history or deleting copies.
The reconciliation transaction checks that same budget before committing new copies. If the
new history would exceed it, the complete pass rolls back, preserving the old inventory,
cursor and previously readable copies for local restoration. History pagination and management
are separate future work.

`PersonalInventorySettings` is the secret-free desktop facade. A single local read transaction
returns object names/categories, shared-secret presence, immutable-copy metadata, dirty counts,
and separate applied/acknowledged decimal-string positions. Preview names exact local ids and
missing existing references; it never expands the selection or opens a connection. A valid
preview retains only object digests, the store path/device/vault, and a random one-use ticket
in Rust for at most five minutes. The ticket, not any object bytes or secrets, crosses IPC.
The adoption transaction compares every selected object's current bytes and ownership to that
review before committing any copy, ownership change, or queue entry. Competing edits therefore
require another review. Manual sync without a ticket can only synchronize existing Personal
objects. Native restore runs the same core local transaction on the blocking pool, retains
original snapshots, creates new local ids, and emits normal store notifications after commit.
The UI makes no network request and never retries an uncertain network intent automatically;
it reloads only local metadata after any result, including an unknown write outcome.

Personal TrustRecords currently require manual/imported provenance naming this account and a
verified active device. Missing/cross-account/revoked-device provenance and CA/policy records
stop with `TrustReviewRequired` before adoption or page application; the complete trust-replication
and reconfirmation UI is a separate outcome. Organization-only inventory is not adopted here.

## Tier-0 inventory and OpenSSH onboarding

Migration 3 adds `implicit_objects`, an encrypted, device-local visibility marker for tier-0 AccessProfiles and Credentials. Creating a host marks its login and credential implicit in the same transaction. Inspecting a host promotes its login; inspecting a private-key login promotes that credential, while password and agent credentials remain implicit. Using the same private key for a second host reuses and promotes the credential in the host creation transaction. The marker does not replicate and does not change the object format. `areas()` reports Keys only after a private-key credential becomes explicit.

Hosts offers Import OpenSSH for both empty and existing inventories, and Export OpenSSH for
the complete current profile. Rust owns file access, migration evaluation, authentication
preflight and reviewed writes; the frontend only renders the report and sends explicit choices.
The migration behavior and source ledger are described in OpenSSH migration above. The
remaining helper commands, JSON/age export and full C10 acceptance remain incomplete.

The Add Host `GenerateKey` intent creates a fresh software Ed25519 identity in
Rust using the existing random source and OpenSSH encoder. Its private key and
public-key metadata are saved with the Host, implicit Login and implicit Credential
in one store transaction. Generation does not scan existing credentials for reuse; imported
keys keep the existing bounded reuse behavior. Only the public key and redacted
metadata are returned to the frontend. Reopening the encrypted store resolves
the same saved Credential through the ordinary connection preparation path.
Public-key installation on the remote host remains an explicit user action.

## SSH session routes

`scoplen-client-core::connection` resolves an AccessProfile into an endpoint,
Route, and device-local credential material, then owns the concrete
`scoplen-ssh` connection and session channels. The Tauri `session_connect`
command retains the negotiated connection and resolves host-specific trust before authentication.
New, changed, or unverifiable keys require explicit confirmation; wildcard-only and CA records
do not authorize raw host keys. Personal manual/imported records require the retained account's
signed source certificate. Account-query and sync-key snapshots contribute a union of verified
revocations, and each entrance rejects removal of its previously observed revocations. A revoked
origin remains replicable when relayed by an authenticated active signer but cannot authorize
SSH without a separate active-device confirmation of the same key. Local-only confirmations
remain usable offline. Every accepted key records this device and, when verified, its account;
the per-hop Verified event carries safe source metadata to Connection details. Password
and OpenSSH Ed25519, ECDSA P-256/P-384/P-521, and RSA private-key
authentication, one command, and an optional PTY shell are available now.
Direct connections and saved SOCKS5 or HTTP CONNECT routes use the same
target-host trust check. A proxy route may pair a separate username with a
password Credential; probe and session setup resolve the same pair. The
username and resolved password are validated before dialing. The proxy
receives them over plain TCP, without transport encryption; the target SSH
connection still verifies its host key and encrypts its traffic. Proxy
endpoints must be `host:port` or `[IPv6]:port` with a non-zero port. The shared SSH engine
bounds proxy setup and SSH handshakes separately at ten seconds. Proxy
rejection and timeouts remain typed failures, and an accepted proxy cannot
override target-host trust.
Encrypted keys use a one-time passphrase entered after host-key review. The
Tauri command moves it immediately into a zeroizing secret container, and the
core decrypts on a blocking worker before selecting the existing signer. The
key file, passphrase, bcrypt salt, and round count are bounded before the KDF
runs; closing the session drops the waiting connection future before remote
authentication or shell setup continues, though a running blocking derivation
may finish before its secret is released.
No passphrase is stored or returned over IPC. The imported ECDSA key's actual
curve determines the shared signer.
RSA queries the shared connection's bounded, cached `server-sig-algs` selection
before authentication: it uses SHA-512 when advertised, SHA-256 when that is
the strongest advertised choice, and SHA-512 once when the result is unknown.
A SHA-1-only advertisement fails before authentication; a rejected SHA-2
attempt does not retry another hash or password. Host-key trust remains a
prerequisite to all credential use.

Agent Credentials retain their saved `public_key` in the resolved plan. Before
any network access the core validates a supported raw OpenSSH public key; only
after host-key trust succeeds does it connect to the system agent. The platform
crate selects the Unix `SSH_AUTH_SOCK` or a local Windows named pipe and exposes
a bounded synchronous byte interface backed by an async local I/O task. The
shared `AgentClient`, framed channel, and `AgentSshSigner` own protocol messages
and signatures. The core requires the exact public-key blob to appear among
the agent identities; it never substitutes a first identity or another credential.

The core retains at most four native authentication workers for synchronous agent setup and
identity listing. Concrete authentication awaits the shared D-116 signer hook, whose complete
serialized signing exchange runs on the blocking pool. One absolute ten-second client deadline
covers agent connection, all partial local reads/writes, identity listing, and SSH authentication. Dropping
the authentication future aborts agent I/O and notifies the worker, which discards
its result; only a live caller restores its connection and advances to Open.
The shared hook releases an awaiting caller on cancellation while a running blocking exchange
retains channel ownership until completion or its underlying I/O deadline. It adds no agent
transport deadline or asynchronous setup guarantee; the native guard and deadline remain in place.
This path adds no unsafe code, protocol format, IPC field, private-key export,
Pageant discovery, or forwarding permission. RSA agents use the existing bounded
SHA-2 discovery and never retry with SHA-1 or a password.

The client pins the same proto revision for its shared crates and its Cargo
`pageant` patch because a Git dependency does not inherit the proto workspace's
local patch.

Output is delivered as bounded binary frames (8 MiB aggregate per session),
and command/input fields are bounded at 64 KiB. The desktop session view uses
`@scoplen/terminal` to interpret ANSI/VT output. A process-local session
registry routes bounded input frames and close requests to the owning SSH
channel; disconnecting the tab closes that channel. Remaining credential providers
and complete workspace restoration remain
later connection slices.

After local profile and trust-record preflight, each `session_connect` attempt
owns a `session_lifecycle::SessionHistoryLease` with a store-generated UUIDv7,
independent of the frontend transport ID. Normal completion and an explicit
close during preparation record `Closed`; error returns and externally dropped
futures record `Failed` through the lease's drop
fallback. Opened and closed `SessionChanged` events refresh the existing Recent
view. A separate registration guard releases the process-local transport ID on
every exit, including future cancellation. Invalid profiles and locked stores
are rejected before creating a history row.

Recent reconnect resolves an ended Terminal record to its still-live
AccessProfile and Host in the core, without opening a socket or writing history.
The Hosts view passes that profile to the ordinary Connect entry point. The
connection owner then performs current preflight and host-key verification and
records a fresh attempt. Active records, Files/Forward kinds, and deleted
profiles or hosts fail lookup without creating a new session.
The Hosts source navigation remains available as a horizontally scrolling row
when the window is narrower than the desktop sidebar breakpoint, including at
the desktop window's minimum width.

## Independent tunnels

`forward_manager::ForwardManager` owns standalone Local, Remote and Dynamic Forward runs separately from
`SessionManager`. Start validates a saved definition and fixes its endpoints and complete
saved connection plan synchronously, including a display-safe target Login context. The
common preparation executor retains per-hop trust and authentication. It opens no session,
shell or PTY. Editing inventory after Start cannot change that run's connection or identity.

Each Local or Dynamic run owns one numeric-IP listener, at most 32 accepted or opening peers, and the target
SSH connection with its Jump parents. Peers open independent `direct-tcpip` channels with a
15-second deadline, then copy both directions concurrently with half-close and 32 KiB buffers.
Traffic snapshots are coalesced at 250 milliseconds and expose decimal-text counters and
revisions. Sixteen runs may be live, with at most 32 completed snapshots retained. A retained
snapshot holds only a weak store identity; completion releases its observer and strong store
ownership. A failed connection never triggers reconnect.

The generated `forward_start`, `forward_list`, `forward_snapshot`, `forward_respond` and
`forward_stop` commands bind actions to the exact open store and run. Prompt replies also
require the current one-use preparation token. Stop fences new peers and replies, then
settles the listener, peers and complete SSH chain. Store replacement drains all owners;
application exit first permanently fences Starts and waits under one 35-second cleanup
budget. A failed owner does not skip awaiting the other owners' cleanup. Unix-socket
forwarding remains separate work.

Dynamic uses the shared SOCKS4/4a/5 CONNECT codecs, with an absolute 15-second negotiation
deadline and application-only counters. Its immutable configuration contains no fixed target.
The unauthenticated listener disclosure remains visible in the editor and running view.

Remote creates no local listener. After authentication, its owner requests the exact saved
remote address and nonzero port under a 15-second deadline; the adapter's fixed-port `Ok(0)`
acknowledgement preserves the requested port. The owner exclusively drains delivered channels,
admitting only matching TCP endpoint bytes and ignoring originator fields for local selection.
At most 32 peers include resolution, connection and copying. Each peer resolves the captured
local target and tries at most 16 raw candidates within one absolute 15-second budget;
cancellation fences late resolution results. Counters measure successful application writes:
local-to-SSH is uploaded, SSH-to-local is downloaded. Stop fences admission, cancels peers,
attempts the exact remote cancellation tuple for one second and closes the complete route
regardless of the result, within the shared 35-second shutdown budget. Unknown outcomes retain
a shutdown failure rather than claiming that the remote port is free. Snapshots expose the
requested endpoint and no purported actual bound address, because server policy can override it.

## Login-attached tunnels

The target Local or Personal Login captures its saved Local, Remote and Dynamic definitions
for the terminal's authenticated connection and owned Jump chain. Attached runs borrow that
connection without closing it. The same registry identifies each terminal/transport owner,
and explicit Stop remains suppressed across reconnects of the logical terminal.

`IncomingForwardingService` owns the transport's original bounded incoming receiver. Agent
channels retain the selected identity's existing worker limits; exact requested TCP endpoint
bytes select only acknowledged, unstopped Remote runs. Unknown, unsupported and excess channels
close in bounded workers while dispatch keeps serving other channels. Resolution, target
connection and counted copying reuse the ordinary Remote path and 32-peer bound.

Each Remote tuple is reserved before its request and remains unavailable for reassignment
until transport teardown. Stop fences its local peers first, then attempts the original
tuple's cancellation once for at most one second if registration was acknowledged. An unknown
registration or cancellation ends with Failed/ShutdownFailed and a retained rejecting tuple;
the terminal and other services remain usable. Its warning explains that the remote listener
may remain until the owning terminal closes. Independent Remote cleanup still closes its
complete route. Reconnect releases old transport owners before starting current eligible
definitions; it does not retry forwarding on the same transport.

## Session upload sources

The native picker supplies an upload path; Rust performs an ordinary-file preflight,
opens it once and validates the resulting handle before reading. Unix retains
`O_NOFOLLOW | O_NONBLOCK`. Windows uses `FILE_FLAG_OPEN_REPARSE_POINT` and rejects
`FILE_ATTRIBUTE_REPARSE_POINT` on the opened handle as well as non-regular files.
Replacing the final component with a link or reparse point after the path preflight
therefore cannot admit its target as the upload source.

This protects the final component only. Ancestor directories resolve normally,
including ancestor links or reparse points; the preflight does not pin their identity
or distinguish an ordinary-file replacement before opening. Once admitted, the
retained handle prevents later path replacements from redirecting reads. It does not
exclude writers or provide an immutable snapshot. Existing size and modification-time
checks can detect some changes while queued or transferring, but edits preserving
the compared metadata can escape them, and writes can race later checks.

## Native file-drop uploads

The native window event is the only drop source-path entry. The application emits its own
typed `SessionFileDrag` event with a view identity, bounded count, normalized position and
optional opaque ticket. The frontend never subscribes to Tauri's path-bearing drag events.
This describes normal product IPC, not framework-wide isolation of a compromised renderer.
Native paths and selected handles stay transiently in Rust and never enter status or storage.

One armed context per window freezes the logical session, ready transport, queue, remote
directory bytes and Files view identity. A Drop replaces any earlier ticket and expires after
30 seconds. Consuming it takes the native paths once and atomically reserves every required
queue slot before opening sources through `open_upload_source`. All files and target names
must validate, and duplicate target bytes reject the batch. The final append rechecks ticket,
deadline and connection under the same context/queue locks, appends every item contiguously,
then starts the existing worker. Rejection drops every selected handle and reservation without
dispatching that batch. Admission is atomic; later remote execution remains per item.
Source preparation shares the ticket's absolute deadline: even if a local filesystem call
remains blocked, expiry returns a refusal and releases every reserved slot and completed
source handle. A later result from that call is discarded without queue admission.

The current single full-window webview must match native bounds at origin zero. Wry's macOS
points and Windows physical coordinates are normalized against bounds in that same platform
space; the frontend multiplies by its current viewport and hit-tests only the visible list.
Resize, scale, viewport, layout, modal and view changes revoke pending intent. Cleanup and
expiry identify their own context/ticket, and cannot erase a replacement. Leave after Drop
does not cancel consumption. Admitted items preserve their destination after Files is hidden.
Real scaled desktop drops on both supported platforms remain required acceptance evidence.

## Session download checkpoints

The Rust session transfer queue owns selected resources and paused download checkpoints.
Each checkpoint retains its original SFTP session and remote file handle, source attributes,
same-directory private local partial and read/write handle, native destination baseline,
absolute confirmed offset and streaming SHA-256 state. Paths, handles and digests never enter
IPC. A download completes 1 MiB segments with the published `download_to` range-end API and
four pipelined 32 KiB reads; Pause waits for normal segment completion, flush and local sync.
It does not cancel and reuse a poisoned SFTP session. Paused items retain an outstanding slot
but release the execution permit. Each retained channel also consumes the peer's channel
budget; refusing another channel does not evict existing checkpoints.

Resume allocates a fresh execution, keeps the item identity and moves it to the FIFO tail.
At dispatch, it checks source size and available non-access-time attributes, local native
partial identity and exact length, and the selected destination. It hashes both confirmed
prefixes again before seeking the retained local file and continuing the original remote
handle from the absolute offset. Prefix verification uses bounded buffers but rereads the
entire confirmed prefix on each resume. These reads never increment payload progress.
An open handle and metadata are not an immutable snapshot, and prefix hashes cannot prove
an unread suffix is unchanged or exclude writes after validation. Sources must remain stable.

An owned download task settles cancellation and cleanup even when the transport actor ends.
Native file identity and ordinary-file checks gate both partial deletion and publication;
a path replaced by another file is preserved and cleanup uncertainty is projected. These
checks followed by unlink or rename are not filesystem compare-and-swap. Disconnect and
session close discard checkpoints after cleanup settlement; no item is replayed over a new
transport. Unknown publication remains an explicit acknowledgement-only result.

## Session upload checkpoints

The queue enables upload Pause only after ordinary exclusive `WRITE | CREAT | EXCL` staging
creation succeeds and a separate read-only open of that owned pathname has matching private,
zero-length ordinary-file attributes and returns EOF on an empty-file read. An associated
remote STATUS refusal closes any known read handle and retains ordinary upload without Pause.
Malformed or uncertain admission ends the attempt and follows owned staging cleanup;
staging creation is never retried to obtain read capability.

Uploads finish 1 MiB bounded `upload_from` segments with four pipelined 32 KiB writes. Pause
and Cancel wait for the current segment to finish normally. Each completed segment captures
the write-handle baseline; Pause additionally waits for supported `fsync` and verifies both
local and remote confirmed-prefix digests. The Rust checkpoint retains the original SFTP
session, write/read handles, private staging path/baseline, admitted local source handle and
metadata, absolute offset, SHA-256 state, target baseline and original replacement consent.
Paused uploads retain capacity and release execution. Resume keeps the item identity,
allocates a fresh execution at the FIFO tail, rechecks source/staging/target and both prefixes,
then seeks the retained source and continues the original write handle at the actual offset.
Validation reads never advance payload progress. Access-time changes caused by reads are
ignored; changed source, staging or target refuses continuation or publication.

Cancellation and transport/session expiry settle retained staging cleanup. Failure cleanup
rechecks the current pathname against the last confirmed write-handle baseline before removal;
a detected replacement or unverified baseline preserves the path and reports possible staging.
These checks and removal are separate filesystem operations. A new transport cannot inherit a checkpoint. Publication
refuses Pause/Cancel, and a lost rename reply stays Unknown without automatic replay.
SFTP v3 has no stable file identifier or compare-and-swap: matching attributes and prefix
hashes do not prove inode identity or an immutable snapshot, an unchanged unread suffix,
or absence of later concurrent writes. Cross-transport and durable continuation remain open.

## Local-editor working copies

`session_editor` projects one process-local working copy per logical terminal;
`session_manager::editor` retains its native destination, opaque original remote path and
captured transport. Edit locally uses the existing download FIFO and safe local publication
with the complete 256 KiB UTF-8 policy applied before commit. The platform layer launches a
fixed text editor with literal arguments after the copy is saved, independently of the
remote extension. A launch failure leaves the saved copy available for explicit reopening.

Rust periodically checks the selected local copy and reports detected saves without network
work. Explicit upload reopens the selected path, including after an editor's atomic-save
replacement, validates text and retains the ordinary upload source handle. The selected
transfer captures an independent remote target, so a local basename cannot redirect it.
The existing FIFO, source metadata checks, native remote-replacement review, staging and
publication semantics remain authoritative. This adds no immutable snapshot guarantee.

Five profile-bound native commands expose only editor identity, bounded display names,
state, fixed issues and associated queue identities. `useSessionEditor` observes on demand
with one snapshot request outstanding and discards obsolete replies; hiding Files does not
own or stop the Rust observer. Stop and owner replacement end further upload authority while
preserving the user-selected ordinary file and external editor. A new connection or process
does not restore that authority. File contents and native paths never enter the projection.

## Directional recursive directory synchronization

Rust compares the relative source tree between an existing native folder and the connected
terminal's current remote directory. Explicit Upload/Download retains the original profile,
logical session and transport. The complete plan includes ordinary and empty directories,
file Create/Changed/Same and directory Create/Existing actions. Target-only entries remain
untouched. Complete-tree scanning reuses the folder-copy entry/depth/metadata budgets;
equal-size files require complete SHA-256 comparison within the existing read and time
budgets. Comparison writes nothing, retains bounded metadata rather than open file handles,
and rejects incomplete listings, unsupported types and lossless-name/collision failures.

Apply rechecks the complete tree and every retained baseline without hashing again. One
FIFO slot owns the reviewed tree; only an all-Same/Existing plan uses no slot. The worker
consumes that plan without discovering extra files, creates parents first and opens only
the current source file. Ordinary fresh replacement confirmation and single-file private
staging, verification and publication remain authoritative. Refusal or the first failure
stops the job and preserves completed changes; the operation is not a tree transaction.

Incremental progress records confirmed created directories, created/updated files, Apply-
verified Same skips, aggregate bytes and the current or first failed relative display name.
It does not depend on the separate new-root copy workflow's root-created flag. Cancellation,
uncertain-result acknowledgement and transport ownership retain the existing queue rules;
directory-wide pause, durable continuation, deletion and bidirectional merging are absent.
Prepare/Apply/Discard expose only bounded safe rows and identities. Native paths, contents
and comparison digests remain in Rust; hiding Files does not cancel admitted queue work.

## Localization

Messages are ICU MessageFormat catalogs in `web/app/src/messages`. English (`en.ts`) is the source; every other catalog has its type, so a missing key fails type checking, and the catalog tests format every message. The interface language is chosen in the core (`Locale::negotiate`) from the system's preferred languages: Simplified Chinese for `zh-Hans` and Simplified-script regions, otherwise English. A language setting arrives with Preference objects (roadmap C2).

## Design system

`web/ui/src/styles.css` defines the tokens of `scoplen-docs/18-visual-identity.md` as semantic names (`background`, `foreground`, `primary`, `muted-foreground`, `border`, `ring`, `attention`) for Tailwind. Light and dark follow the system; increased contrast raises secondary text and borders to the full foreground; reduced motion removes transitions and animation. Fonts are bundled; none is loaded from a third-party service. Chinese headings use a subset of Noto Serif SC at weight 600 containing exactly the characters of the Chinese catalog.

## Device-local records

Records that never replicate (`04-object-model.md` §4.9) live in the same encrypted store, in their own tables (migration 2): this device's half of device-bound credentials, as a stored secret or a keystore handle; the device key pair, created at sync enrollment; the session history, limited to the 1,000 most recent sessions; saved scrollback; and window geometry. None of them is an object, so sync never sends them. Device-key handles are opaque references to platform slots and are invalidated when the credential is deleted or changed away from a device-bound key. Secrets resolved from either the encrypted table or a platform slot come back as `SecretVec`, which is zeroized when dropped and redacted when formatted. The main window's size and position are saved when it closes and restored at the next launch if they are still on a display.

## Saved terminal output

Saved terminal output is a bounded, versioned snapshot of rendered xterm state and dimensions,
kept in the device-local `scrollback` table. `SessionManager::save_output` binds a checkpoint
to its logical owner, current attempt, generated history UUID and exact store Arc, with a
monotonic sequence. `LocalData::with_store` holds the replacement boundary during the bounded
write. The store validates Terminal history, the 1 MiB encoded limit and grid dimensions before
one transaction writes and evicts oldest snapshots to a 64 MiB aggregate limit. History prune
and forgetting remove snapshots atomically; late calls cannot resurrect them. Neither output
nor input enters sync or error diagnostics; snapshot Debug output is redacted.

The terminal package owns serialization after queued rendering drains. The desktop checkpoints
every five seconds. A `TerminalSnapshotSizeError` distinguishes the size limit from
other failures. Closing stops the transport and waits for its final ordered output before
saving and unmounting. A failed final save preserves the view and offers explicit
discard only for the affected attempt.
Recent loads snapshots only through View output into an offline read-only terminal. Restoring
suppresses parser-generated replies and input, and rejects attaching a live source or sink
until complete. Explicit Reconnect creates a new normal attempt while retaining the display.
Window close is requested again only after saves succeed, so native geometry and shutdown hooks
remain active. The window capability includes close and destroy because Tauri's
`onCloseRequested` completes an allowed native close through its internal destroy command.

## No network while sync is disabled

`scripts/check-offline.sh` runs the built application on macOS under a sandbox profile that kills the process on any IP network operation. The application must open its local data, render, and stay idle for 15 seconds; a control run of `curl` under the same profile must be killed. CI runs it on every change. On Windows the same core runs, but no equivalent check exists on hosted runners.

## Launch verification

With `SPL_SMOKE_TEST=1`, the application exits with status 0 once the frontend reports that its first screen rendered (the `shell_ready` command), or `SPL_SMOKE_LINGER_SECS` seconds after that, and with status 1 after 90 seconds otherwise. CI runs a release build this way on macOS and Windows.
