# Changelog

All notable changes to the Scoplen desktop client are recorded here.

## Unreleased

- Enable Sync from Local. Confirm the browser request on airily.io and
  connect another computer without copying the server address.
- Copy selected Local data into an account without a temporary archive.
  Review host fingerprints and shared credentials separately.
- Discover native operations with `sssh workspace list` and run them
  individually or through a persistent JSON Lines session.

- Sign in through one Account page and create a hosted Personal instance on
  airily.io from the same page.
- Check for signed desktop and CLI updates in Settings. Opt in to background
  downloads and restart when sessions and tunnels are closed.

- Install `sssh` with Scoplen. Select a saved Login from a terminal, connect
  by name, run a remote command or generate an OpenSSH configuration.
- Match a typed address and port exactly in Find or connect. Wait for the full
  set of matching Logins before offering a default action.

- Fix a desktop crash when starting a folder copy from an idle queue. Resuming transfers
  and cleaning up paused transfers also run on the application's async runtime. The folder
  review focuses selection and name errors and takes you to Transfers after queueing.

- Show the current remote folder before opening the local folder picker in Compare folders.
  Focus the direction above the reviewed folders, or the reason comparison stopped.
  Press Tab to scroll the complete list of changes with the keyboard. After queueing,
  keep focus on the results list when a job stops and its Cancel button disappears.

- Keep a newer OpenSSH Include when another process publishes during desktop review.
  Refresh the preview before confirming Generate or Clear again. Run the standalone
  export command example from the exported directory to support Jump routes on Windows
  when the directory name contains spaces. Show copyable Windows paths and describe
  the current profile consistently for both Local and Personal.

- Export compatible Local or Personal Logins to a fresh OpenSSH directory with
  `sssh export`. Review the aliases, sign-in requirements and excluded rows before
  writing. Existing files and the active Include stay unchanged. Saved passwords
  and private keys stay out of the export.

- Explain when the Hosts menu cannot prepare a connection and offer a retry for the same host.
- Show a localized message when Files cannot read a directory through the desktop bridge. Try again reopens the same directory.
- Keep keyboard focus in Files when a previewed file disappears and respect a control selected while the listing refreshes.
- Keep the current SSH shell open when clipboard access fails during Copy, Copy all or Paste.
- Show a message in Recent when the desktop cannot look up a session for reconnect. The same entry can be retried.
- Restore Reconnect and Forget in Recent after the owning client exits unexpectedly. Unfinished sessions with unverified ownership show Status unknown and retain saved output.
- Preserve a terminal input failure in Recent when the tab is closed during cleanup.
- Explain a full terminal input queue and how to recover in a new shell after the connection closes.
- Forget an ended session from Hosts → Recent to remove its record and saved output from this device.

- Open the joined team's current assets directly after accepting an invitation.

- Generate standard OpenSSH configuration with the `sssh config generate` console helper.
  Explicitly list or select an existing device-local Local or ready Personal profile,
  supply local passphrases through exact UTF-8 files, and review every compatible Login,
  exclusion and friendly alias before explicit publication. Reuse Settings' stable Include
  and atomic generation without changing the desktop selection, migrating data, starting
  synchronization, or writing the user's OpenSSH config. Keep the desktop as Cargo's
  default binary and carry the helper alongside it in application bundles. On macOS,
  unattended commands report when the existing Keychain item requires user interaction.

- Start Login-selected Remote TCP tunnels on the existing Local or Personal terminal's
  authenticated SSH transport, alongside shell, Files, Local/Dynamic tunnels and the
  selected Agent identity. Route only exact acknowledged endpoints to captured local
  services, reject duplicate tuples without another request, and preserve explicit Stop
  through reconnect. Stop never closes the terminal; uncertain registration or cancellation
  keeps a warning that the remote listener may remain until its owning terminal closes.
  The owning terminal's Login tunnels list shows the requested remote listener, the fixed
  local service and the SSH server's control over the actual listening interfaces.

- Explicitly select the read-only Team Snippet library from an Organization terminal,
  with Personal remaining the default library. Require a complete Ready view and
  confirmed matching ACK, review supported typed values once, and send the exact
  command only to selected existing same-team terminals. View or origin changes
  invalidate review and stop later sends; individual target changes remain Not sent.
  Secret definitions stay inspection-only with hidden defaults.
  Team Snippets with negative Integer defaults retain their complete definitions
  and can be prepared for review.

- Import Organization CSV and Direct OpenSSH files in Settings > Data with an
  explicit team, complete Ready/Blocked preview, explicit Ready selection and
  final metadata disclosure. Retain exact encrypted batches across uncertain
  results and restart, confirm only the original key/body inside its initial
  24-hour window, and require current inventory review before expired archive.
  Historical confirmation remains separate from current view/ACK and connection
  authority. Local and Personal imports retain their existing workflows.

- Change the installed Account's password in Settings with the current password
  and original Device keys. Preserve the Account, Device, ARK, recovery and vault
  keys; sign out browser sessions while retaining native Device access. Keep exact
  encrypted pending state through uncertain results and restart, with explicit
  original-result confirmation, unchanged retries and historical acknowledgement.

- Save and reopen each Workspace terminal's Files panel and exact remote directory
  with internal layout version four. List only after ordinary trust/authentication,
  on the terminal's new SSH connection. Keep failed paths available for Retry, Home
  and Close, preserve existing sessions and never resume old transfers or send `cd`.
  Earlier layouts remain unchanged, unavailable and explicitly deletable. Rendered
  and native restart acceptance remain separate.

- Authenticate Local and Personal Logins with their generated platform-keystore
  P-256 device Credentials. Validate the saved public identity before connecting,
  retain ordinary per-hop Host trust, and reuse Direct/Jump terminals, Files and
  reconnect while keeping private material on this device. A missing local key
  never selects another credential.

- Fetch Local and Personal SSH passwords through explicitly selected command
  Credentials. Review each hop's Host key and exact command before execution;
  keep bounded output only in zeroizing authentication memory. Jump hops fetch
  independently, reconnect requires fresh approval, and cancellation releases
  the directly owned helper. Other providers remain separate.

- Fetch transient OpenSSH software private keys with `field=private_key` through
  the same command confirmation and bounded runner. Validate format, supported
  algorithms and encrypted-key KDF parameters before requesting a passphrase.
  Wrong-passphrase retry keeps the fetched key and reviewed SSH connection;
  Direct/Jump authentication, additional factors, SFTP and reconnect reuse the
  existing client paths without saving keys or passphrases.

- Opt Local and Personal Logins into forwarding one explicitly selected Agent
  identity, with a capability disclosure, target-only scope and clear setup refusal.
  Keep terminal, SFTP and attached Local/Dynamic tunnels on their existing connection;
  reconnect captures saved changes and ending the attempt stops pending Agent I/O.
  Team forwarding and Pageant discovery remain unavailable.

- Adopt the published `proto@93053d4` incoming SSH channel receiver ownership API,
  keeping all shared libraries and dependency patches on that revision. This upgrade
  does not enable desktop agent forwarding.

- Preserve an authenticated team SSH policy refusal while closing its failed transport,
  so Review access can use the original Host and username. Authority withdrawal still
  interrupts pending connection preparation.

- Manage named device-local terminal profiles in Settings, with font, cursor and
  scrollback controls and editable/resettable Default. Target Logins choose an
  exact profile through the custom selector. Changes update live, hidden and saved
  output panes in place; missing names use Default with a hint. Global colors keep
  their existing settings and persistence.

- Adopt the published `proto@f493ece` Host Grant contracts and audit resource kind.
  Keep every shared library and the Pageant and ssh-key patches on that revision;
  this dependency update does not add a desktop Grant management workflow.

- Find exact case-sensitive text in each terminal's retained scrollback and read-only
  saved output. Add Previous/Next, local keyboard shortcuts and focus return while
  preserving the terminal, connection and independent pane queries. Find uses the
  session header so matches stay visible throughout the terminal.

- Save and explicitly reopen mixed terminal/tunnel or tunnel-only Workspaces with
  selected saved Local, Remote and Dynamic definitions and their captured Logins.
  Validate every dependency before opening, preserve existing sessions and runs,
  and show independent tunnel start results through the existing Tunnels owner.
  The version-three profile left earlier definitions unavailable and deletable;
  temporary runs and native restart acceptance remain separate work.

- Start temporary Local TCP, Remote TCP and Dynamic SOCKS tunnels without creating a saved
  definition. Keep Start without saving separate from Save, show temporary runs with their
  fixed Login and endpoints, and reuse ordinary SSH preparation, traffic counters and Stop.
  Admit only the active Local/Personal inventory and its actual connection dependencies.

- Add explicit generated OpenSSH configuration in Settings > Data with reviewed compatible
  Logins, friendly Host aliases and stable UUID aliases. Generate complete independent files,
  atomically publish a stable Include, and support regeneration and clearing the last entry.
  Keep external authentication and the user's own OpenSSH configuration independent.

- Add reviewed Local/Personal Scoplen JSON/age import and export in Settings > Data.
  Omit secrets by default; encrypt explicitly included passwords, software keys and Snippet
  defaults with a confirmed passphrase. Remap references, retain destination-bound source
  receipts, require imported-trust consent and commit inventory/ownership/sync changes atomically.

- Update the encrypted local-store engine to SQLCipher 4.20.0 with SQLite 3.54.1,
  fixing the WAL page-size memory disclosure covered by RUSTSEC-2026-0459.

- Resolve validated team certificate revocation and issuance-limit refusals without silently
  replacing the original request. Retain uncertain results, and show localized next steps in
  the terminal and SSH setup before an explicit new connection.

- Extend real team SSH/SFTP acceptance across mixed Owner/Member roles with independent CAs,
  source-bound certificate caches and connect-permission withdrawal. The remaining team's
  certificate still opens SSH and transfers files after the other team's access is removed.

- Use themed dropdowns throughout inventory, tunnel, snippet, history and team forms,
  preserving grouped choices, keyboard operation, disabled states and required validation.

- Move OpenSSH import and export to Settings > Data > Import and export, keeping
  the Hosts toolbar focused on search and adding hosts. Existing migration previews,
  confirmations, reports and native file/folder pickers are preserved.

- Extend public-client team inventory acceptance with mixed Owner/Member roles, an independent
  permit-all policy and tenant-scoped membership removal. Existing authorized views and writes
  stay bounded to their team; the remaining owned team and Personal sync remain usable.

- Add an opt-in public-client journey for password sign-in, synchronized generated Ed25519
  credentials and real Personal SSH/SFTP, including explicit upload consent, automatic
  second-Device download, ordinary trust replication and offline Account reopen.

- Add an opt-in public-client acceptance path for existing browser-authored team assets.
  Independent Device sign-in reads the saved Host/Login and permissions, then exercises
  real certificate SSH and terminal-owned binary SFTP without recreating those assets.

- Replaced the Windows native title bar with themed controls in the tab strip. Dragging,
  double-click maximize, minimize, restore and ordinary close remain available; startup and
  local unlock also retain window controls. macOS keeps its native traffic lights.
- Replaced the native Account selector popup with the shared themed Select component,
  including keyboard navigation, typeahead, selected state and focus return. Switching
  still requires confirmation; choosing the active profile leaves sessions untouched.

- Added reviewed standard OpenSSH config and known-host export for compatible Direct/Jump
  Logins. Passwords stay external prompts, exact Agent identities export public sidecars,
  and software keys reference verified existing files without copying private keys. Independent
  HostKeyAlias trust, complete per-Login refusals, source/inventory rechecks and fresh-directory
  writes preserve the reviewed meaning. The importer recognizes the constrained generated
  authentication and trust-alias forms; passwords need explicit saved-Credential selection.
  Managed Includes and JSON/age export remain incomplete.

- Added repeatable OpenSSH migration into existing inventories, with source-order Host and
  Include evaluation, explicit usable identity choices, saved Jump/command Routes and
  ordinary known-host association. Create/Update/Unchanged review commits source identities
  and object changes atomically; reimport preserves IDs and refreshes source-owned trust
  while keeping manual trust and absent-alias inventory. Unsupported source semantics are
  reported without rewriting the files. Managed Includes and JSON/age export remain open.

- Added named team asset CRUD, local membership groups and access policy management. Original
  creates remain durable across uncertain responses; edits and deletes use their captured ETag
  and require explicit review after conflicts or uncertain completion. Normal access rules use
  the shared Cedar generator for independent view or exact-user connect permissions.

- Added SSH CA setup and explicit original-request recovery. Administrators can create the team's
  user CA, inspect its actual public key and the exact native Host/Login principal mapping, and
  configure sshd manually after `sshd -t`. The client never changes remote configuration.

- Added View assets for each discovered team, with a Rust-owned complete current-view pull,
  independent encrypted cache, background refresh and permission/membership withdrawal.
  Partial or mismatched pages never publish; server acknowledgement follows complete local
  publication. The dialog distinguishes empty, updating, unavailable and unconfirmed states.
  Manage assets, Access rules and SSH CA setup extend the same selected-team entry.

- Added software Ed25519 key generation when adding a host. The host, Login and
  private-key Credential save together in the encrypted store. Copy public key
  provides the public half for manual installation on the remote host and reports
  clipboard failures with a retry; generation never connects automatically.

- Compare existing local and remote directory trees in an explicit upload or download
  direction, including nested and empty folders. Review every file and directory action,
  preserve target-only data and genuinely skip content-identical files. Apply rechecks the
  complete plan and admits one FIFO job with ordinary fresh replacement review and confirmed
  created/updated/skipped counts. Refusal, cancellation and uncertain results stop later work
  while retaining completed changes. Replace the earlier sixteen-file shallow profile;
  native folder-picker and rendered platform acceptance remain unverified.

- Added explicit local editing for complete remote UTF-8 files up to 256 KiB. A native-selected
  working copy opens in the platform text editor; saved-change detection never uploads by
  itself. Upload changes uses the original remote target and existing queue/replacement
  confirmation. Stopping or losing the connection retains the local copy. Native editor
  and picker interaction remain separate platform acceptance.

- Added explicit Team name editing with a Rust-verified current Resource and captured ETag.
  Save sends one conditional update and replaces only that team's verified metadata. Stale
  and uncertain edits require explicit refresh and review; Account changes and Close suppress
  late results. Missing write scope leaves discovery and Personal use available. Existing
  creation recovery remains independent; rendered/native acceptance remains separate work.

- Updated every shared library and the Windows Pageant patch to published `proto@4576b7a`,
  including the conditional Team name contract and `orgs:write` scope. Fresh Device
  authentication obtains the new scope; refresh cannot expand an existing session's ceiling.
  This dependency adoption does not enable the Team name editor on its own.

- Added explicit Snippet target selection for up to 64 existing ready terminals in
  the current Account, including same-Login split panes and other tabs. Review
  captures the complete command and ordered targets; sending uses each original
  transport once and shows individual local acknowledgements, unavailable targets
  and uncertain results. Closing the source dialog or changing its Account, tab or
  transport stops later sends. It opens no connections and retries no input.
  Secret variables and rendered/native feature acceptance remain separate work.

- Added terminal-only split Workspaces with independent ordinary SSH panes,
  remembered focus, keyboard pane selection and checkpoint-aware pane/tab close.
  Layout changes retain surviving terminal DOM and transports. New version-two
  saves capture complete trees and focus; older tab-only definitions remain
  unavailable and explicitly deletable. Files/tunnel restoration, divider dragging,
  detached windows and native restart acceptance remain separate work.

- Updated the shared protocol pin to `2ac0767` and the SSH engine to russh 0.65.0,
  including authentication keepalive and signing-refusal fixes. The Windows Pageant
  build patch remains pinned to the same shared revision; credential selection and
  host-key review keep their existing behavior.

- Added device-local saved terminal-tab Workspaces with Rust-validated deterministic
  layouts, current-profile inventory checks and explicit Open/Delete. Open appends
  fresh ordinary SSH sessions while preserving existing tabs. Unsupported definitions
  and missing dependencies remain visible; saved-output tabs cannot be saved as live
  connection intent. This records the initial tab-only layout; new saves use the
  terminal-pane profile above.

- Correct terminal character widths with Unicode 15 data, preserving ordinary
  combining cells across input chunks, cursor reports, wrapping and restored output.
  The generated tables add no runtime dependency; grapheme-cluster width changes
  and native platform rendering acceptance remain separate work.

- Added saved single-line Snippets with Rust-owned Text, signed Integer and exact
  Choice validation, literal one-pass preparation and generated profile-bound commands.
  Preview and send use the current terminal's existing transport fence; local send
  acknowledgement does not claim a remote exit result. Retained Secret definitions
  redact defaults and stay read-only. Secret and multiline execution remain incomplete.

- Added Teams to Personal account settings with explicit membership discovery, team creation,
  retained-request recovery and paginated results in English and Simplified Chinese. Roles
  remain display metadata; invitations and shared inventory are not available in this panel.

- Added Rust-owned team creation and current-membership discovery with generation-bound native
  commands. One canonical request and original retry deadline survive uncertain outcomes and
  encrypted-store reopen. Explicit retry confirms the same creation; verified discovery binds
  every Resource to the authenticated Account. Personal identity, keys and sync remain separate;
  Team inventory switching, invitations and shared assets remain incomplete.

- Accepted signed Organization membership snapshots during retained Device authentication,
  Account queries and native refresh, preserving independent Personal identity and sync keys.
  Membership snapshots do not authorize Team operations or relax Account, Device or proof-key checks.

- Extended public HTTPS password acceptance to independent Accounts on one deployment, checking
  Personal vault discovery, symmetric foreign-key-read denial and separate encrypted inventories.

- Added an opt-in public HTTPS integration check for password registration, independent-device
  sign-in, native refresh and bidirectional encrypted Host synchronization using fresh deployments.

- Added native desktop Create account with real preparation, native recovery export and explicit
  confirmation, Submit/Confirm/Retry, real password Sign in and explicit new-Device admission,
  retained pending recovery and independent profile installation.
  The header selects Local and ready Accounts. Profile changes close SSH, Files transfers and
  tunnels, drain outstanding native requests, remount views and fence old commands/events by the
  captured generation. Existing retained-account databases keep their identity and access.
  Existing catalog Accounts open their saved profile without replacing its Device or data.
  Same-catalog re-entry after Device revocation, Team contexts and macOS/native acceptance remain incomplete.

- Added Rust-owned independent Account profile installation and selection. The encrypted Local
  catalog reserves one immutable directory per canonical origin/Account id, with separate local
  key protection and the original registration Device. Exact historical confirmation must be
  followed by fresh Device authentication and complete verified K-4 before admission, tokens and
  bootstrap commit together. Failed or interrupted publication retains the original keys and
  reservation for reauthenticated retry. Local and other Accounts remain separate, and fresh
  generations fence old leases and background owners. Team switching remains incomplete.

- Added a Rust-owned D-128 registration HTTPS driver with explicit Submit, Confirm and Retry
  actions, verified TLS 1.3/H2, bounded shared codecs/problems and typed cancellation/failures.
  Every proto dependency uses published `183cc5c`, including its shared strict JSON problem reader.
  Durable dispatch evidence permits a fresh explicit retry only after a trusted unchanged
  Submit result; lost responses, restart and absent receipts preserve exact unknown state.
  Success records historical commit only; the separate verified profile installer establishes
  current authority. Desktop UI, password login and full admission remain incomplete.

- Added Rust-only password registration preparation with the real D-127 derivation, independent
  software Device keys and locally opened password/Device/recovery/root/Personal wrappers.
  A separate SQLCipher pending record retains exact signed business bytes, mandatory recovery
  save/confirmation and conservative unknown handoff state through restart. Exact receipt
  confirmation records historical outcome only. Desktop UI, password login and full admission
  remain incomplete; admitted devices retain their existing authentication and sync paths.

- Updated the single shared proto revision to published `a604b72` password-account contracts,
  removing retired invitation and pairing protocols from resolved dependencies. Retained
  signed-device authentication and Personal sync remain supported; password registration,
  sign-in, device admission and full profile switching remain incomplete.
  The dependency policy explicitly accepts the Apache-2.0 LLVM exception used by Cedar's
  `ar_archive_writer` build dependency.

- Removed archived invitation and pairing codecs from the client and its test fixtures.
  Saved neutral admission anchors still verify offline; profiles without anchors require
  explicit current-device revalidation. Status leaves archived payloads unread in SQLCipher,
  and historical session flags or cached bootstrap responses cannot grant admission.

- Added explicit retained-device revalidation in Personal account settings. Original device,
  ARK and private Account keys anchor ordinary signed authentication and complete K-4 checks;
  temporary credentials, neutral provenance and bootstrap install atomically in the captured
  profile generation. Known certificates, revocations, revision and epoch evidence survive.
  Failed verification preserves the original data without enabling sync or uploads. Retired
  entry protocols and pending D-128 receipt confirmation remain separate.

- Retired Personal invitation enrollment, invitation replacement, and device pairing from
  the desktop UI, IPC and network paths. Confirmed historical profiles convert offline to
  verified, immutable account provenance; unfinished or invalid setups retain their data
  without gaining access. Existing admitted devices can still authenticate and synchronize.
  Live checks now require disposable, already confirmed profiles. Registration, password
  sign-in and full multi-profile switching remain incomplete.

- Added saved Dynamic SOCKS4/4a/5 CONNECT tunnels alongside Local TCP tunnels, with
  explicit Login and numeric bind selection, remote hostname resolution, fixed
  running configuration and application-only traffic counts. Negotiation, channel
  opening and copying share bounded peer capacity; an absolute handshake deadline
  prevents fragmented input from renewing negotiation. The editor and running view
  explain the unauthenticated proxy's access, and Dynamic saves clear fixed targets.
  Stop, SSH loss, store replacement and exit use the existing forwarding lifecycle.
  Local and Dynamic share run limits; Remote, Unix-socket and ad-hoc modes remain open.

- Added saved local TCP tunnels with explicit Login selection and independent
  Start/Stop, host-key and authentication preparation, fixed running configuration,
  bounded concurrent peers, half-close and traffic snapshots. Tunnels keep running
  across view changes and release their listener and SSH route on Stop, application
  exit or local-store replacement. Failed runs require a new Start. Automatic startup
  remains incomplete.

- Added an opt-in Personal process-restart integration check using two real consumer processes,
  the platform secret provider and one owned encrypted data directory. It waits for the genuine
  access lifetime, refreshes directly after restart, verifies retained identity and refresh-family
  bounds, and synchronizes a durable offline Host edit with signed history and acknowledged
  progress. Desktop-window and platform acceptance remain separate checks.

- Fixed Windows keystore deletion to check the exact current-user native slot before removing
  its protected file. An unavailable native probe permits software cleanup only when Windows
  independently confirms no compatible TPM and the file is valid DPAPI or absent. An opened
  native key's deletion failure, a present but unavailable TPM, other provider failures and
  unverified files remain errors with the file retained. Repeated deletion remains safe after
  confirmed absence.

- Fixed terminal menu paste to honor bracketed-paste mode and normalize line endings.
  Pending clipboard reads cannot enter a replacement connection or offline view. Paste
  now waits for its bounded primary input write and reports failures without duplicate errors.
  Broadcast target or mode changes invalidate pending paste reads and secondary copies,
  preventing old input and errors from reaching newly selected targets.

- Added saved Interactive (OTP/PAM) Logins for targets and Direct Jump hops without
  stored answers. Accepted password/key/agent factors may continue into Interactive;
  ordinary rejection never falls back. Per-hop authentication and per-request reply
  deadlines, ordered echo-aware inputs, and attempt-bound one-use replies fence stale
  answers across cancellation and reconnect. Credential kind 8 is a breaking pre-Stable
  registry extension and requires updated clients.

- Added upload pause and explicit continuation on the same live SSH transport. Private staging
  keeps exclusive write creation and admits a separate read handle before enabling Pause;
  an associated read refusal preserves ordinary upload. Pausing settles a bounded segment
  and verifies both confirmed prefixes. Resume keeps the original handles, checks source,
  staging and destination, and joins the FIFO tail with a new execution. Changed files refuse
  continuation; uncertain publication remains Unknown. SFTP attributes and hashes do not
  establish immutable files or inode identity. Cross-transport and durable recovery remain open.

- Added bounded native multi-file drop upload to the visible Files directory list. Rust
  retains one window/context-bound 30-second ticket, reserves capacity for the whole batch,
  rejects invalid sources or duplicate names together, and appends accepted files in order
  through the existing transfer queue. Product drag events contain no native paths. Stale
  views and changed geometry refuse pending drops. Native scaled-platform acceptance remains
  unverified.

- Added explicit read-only preview for complete ordinary UTF-8 files up to 256 KiB in Files.
  Rust checks metadata and EOF over the current SSH transport; typed refusals guide larger or
  non-text files to Download. The English/Chinese dialog keeps literal text transient, supports
  cancellation and retry, restores keyboard focus and discards content across connection or
  tab changes. It starts no editor, local write, remote write or synchronization.
  Long dialog titles and descriptions wrap within scrollable content, keeping closing
  controls visible in narrow windows.

- Added download pause and explicit continuation on the same live SSH transport. Pausing settles
  the current bounded segment before retaining the original remote handle and local partial;
  the paused item retains capacity while later queued work can run. Resume verifies both
  confirmed prefixes and the destination, then continues from that offset under a fresh FIFO
  execution. Partial cleanup and publication check native file identity. Cross-transport
  continuation and recovery after session/process closure remain incomplete.

- Added a bounded per-terminal upload/download queue that keeps running while Files is hidden.
  Typed snapshots show contiguous byte progress, finalizing, conflicts, cancellation and known
  results. Unknown saves retain a reminder until explicitly acknowledged, without retrying or
  claiming success. Reconnection retains results but never replays old transfers. Native
  replacement review identifies the bound host, login and selected filename. Closing the
  logical tab releases pending work and settles a local save already in progress. Recovery
  after closing the tab remains separate work.

- Added terminal-owned SFTP create-directory, rename, and delete actions in connected Files.
  Rust accepts only one direct child with its original remote filename bytes, checks ordinary
  file or directory type and destination absence before dispatch, and requires native deletion
  confirmation. Deletion uses file removal or empty-directory removal; rename never requests
  replacement. A lost reply is reported as unknown for manual inspection, without auto-retry.
  The disposable OpenSSH fixture covers successful changes, collisions, declined deletion,
  nonempty directory refusal, symbolic-link refusal, and a responsive terminal.

- Added terminal-owned, single-file SFTP upload through the authenticated SSH connection.
  Rust selects and holds a regular local source, reviews existing remote targets in a native
  confirmation, writes a private exclusive staging file, and publishes only after transfer and
  target recheck. Existing files require OpenSSH atomic replacement support; refusals and
  changed targets leave them untouched. Cancellation cleans confirmed staging when possible,
  while a lost publication acknowledgement reports an unknown result for manual inspection.
  The OpenSSH fixture exercises save, declined and confirmed replacement, in-flight cancellation,
  staging cleanup, and a still-responsive terminal.

- Added transient pairing QR display and an explicit native PNG screenshot picker. Rust
  bounds local decoding, accepts exactly one canonical QRv2, checks the selected account's
  origin before claiming, and verifies the authenticated device-key digest before approval.
  Images and QR text never enter IPC or network requests. QR modules and passwords clear
  with the foreground view; failed rendering preserves manual link/password pairing.

- Added Personal account settings for creating a public pairing link, entering its separate
  password on an existing device, explicitly approving authenticated device claims and
  recovering saved admission. Dedicated native commands keep cryptography and progress in Rust;
  only the one-time password display crosses the transient boundary. Local checkpoint reloads,
  retained setup metadata and registered observer lifetimes keep failure, cancellation and
  navigation paths recoverable. English/Chinese copy and generated bindings/fonts are included.

- Fixed first-session pairing failures trapping a mistyped server address or device name.
  Before any valid session checkpoint exists, an explicit correction preserves the durable
  device keys and creation time. Atomic metadata and checkpoint guards reject competing edits;
  a saved session retains its original binding.

- Extended the opt-in disposable HTTPS integration scenario to pair an independent second
  device with explicit approval and real native authentication/K-4 verification, query both
  signed device lists, synchronize encrypted hosts and edits in both directions, and reopen
  both encrypted stores offline. Account setup leaves pre-existing local inventory unshared.

- Added Rust-owned second-device pairing using a public locator and separate transient
  eight-character password. CPace, confirmation, authenticated device review, seven immutable
  relay slots, conservative deadlines and minimum poll spacing run in the core. Durable
  one-attempt records prevent restarting an old session after switching to another one.
  Exact handoff plans and acceptance/approval bytes are saved before transmission; restarted
  devices recover through receipts and retained-device authentication without changing keys.
  Paired identities have their own authenticated provenance, no fabricated enrollment or
  recovery key, and must finish D-100 authentication and K-4 verification before completion.
  Account queries and explicit inventory sync support that provenance and all retained Personal
  epochs. First-response floors, equal-revision projection checks, strict response bounds/cache
  headers and membership-only key invariants fail closed. Desktop QR workflows remain incomplete.

- Allowed the retained first device to synchronize after membership-only account-key
  revision advances, including skipped revisions and a randomized wrap of the same ARK.
  Account roots, private keys, account ciphertexts, recovery material, Personal epoch-1
  wrapping and this device's exact signed certificate stay pinned. The encrypted snapshot
  rejects revision rollback and changed key projections at the same revision across restarts;
  independently signed device statements remain refreshable. Competing operations retain
  the newer snapshot. Key rotation remains separate work.

- Fixed successful native refresh being rejected when independently sampled JWT issuance
  and remaining whole seconds cross a clock boundary. Positive returned lifetimes schedule
  conservatively without extending the retained family deadline, including overflowing sums.

- Added an explicit opt-in Personal integration check against a disposable HTTPS server,
  covering public enrollment, retained-device authentication, encrypted inventory round trips,
  durable acknowledgements, encrypted-store reopen and offline original-copy restoration.
  It also exercises real native session rotation before sync and after reopening the store,
  retaining the refresh-family deadline ceiling. Explicit real account/device queries verify
  the retained account and current signed device, with offline snapshot revalidation after restart.

- Raised the Tokio minimum and lock to 1.53.3 for RUSTSEC-2026-0386, addressing
  Unix `AsyncFd` I/O safety without suppressing dependency policy checks.

- Added Rust-owned single-use native device refresh during explicit sync and key-verification
  actions. SQLCipher claims and generation CAS prevent cross-process reuse and stale response
  overwrites. Verified tokens cannot change device/account/key identity, expand scopes or extend
  the original refresh family. Lost or uncertain replies require a fresh challenge while retaining
  offline keys and inventory; exact unchanged rate limits preserve their retry deadline. Settings
  exposes the retained-identity recovery action and safe localized renewal/permission errors.
  Older sessions without a verified scope ceiling require fresh authentication.

- Added explicit Account and devices queries in Personal settings. Rust verifies the authenticated
  profile and complete signed certificate/revocation snapshot before atomically caching both in
  SQLCipher. Settings shows the optional email, signed device names/platforms, this device and the
  last manual query; saved results remain available offline after failures or expired authentication.
  Querying reuses native session refresh. Opening settings makes no network request, and no pairing
  or revocation action is implied by the read-only list.

- Added bounded full reconciliation after cursor expiry: complete authenticated snapshots are
  validated before one atomic SQLCipher merge, removal and cursor update. Missing local edits
  become immutable encrypted recovery copies instead of being uploaded automatically. Settings
  exposes exact offline recovery separately from original adoption copies; restored objects
  need fresh upload consent. Concurrent snapshots, invalid later pages, resource limits and
  unconfirmed acknowledgements retain safe durable state across restarts.

- Updated `ctutils` to 0.4.4 for RUSTSEC-2026-0385, restoring constant-time mask
  generation and integer comparison in the shared cryptographic dependency graph.

- Added the Inventory sync settings workflow after key verification: exact object selection,
  content-category and shared-secret review, missing-reference guidance, explicit upload consent,
  manual bounded sync, dirty/applied/ack status, and offline restoration of immutable original
  copies as new local objects. Five-minute one-use Rust preview tickets and transactional object
  version checks reject stale consent. Secrets and object content stay outside IPC; failures are
  localized and never cause an automatic network retry.

- Added a Rust-only first-device Personal inventory roundtrip with explicit object selection,
  atomic immutable local adoption copies, a durable encrypted outbox, authenticated envelope
  decryption and field merge, cursor/ack persistence, bounded CAS conflict retries, and safe
  pull-before-write recovery after an uncertain commit. Restoring adoption copies creates new
  local objects and remaps selected references without uploading them or copying device secrets.
  The API remains separate from account setup and is exposed through the explicit settings flow.
  Unsupported rotations and unverified trust provenance preserve local data and stop explicitly.
- Upgraded all shared Rust pins to `proto@b52ee266`, including complete K-1 object-reference
  discovery for explicit adoption, and aligned UUID at 1.28.0.

- Added Verify sync keys to Personal account settings through typed native commands. Reopening
  settings checks saved keys offline; only the explicit action connects to the server. Busy,
  authentication, invalid-response and unsupported-rotation states are localized, and failed
  rechecks preserve existing verified keys. The frontend receives only redacted status and
  errors; inventory transfer remains a separate outcome.
- Added a Rust-only Personal sync bootstrap using real TLS 1.3 / HTTP/2 session and key
  requests with a fresh DPoP proof for each request. Verified account/device/token bindings,
  certificates, revocations, account key wraps, recovery material, and the retained Personal
  vault key must all agree before one SQLCipher transaction saves the snapshot. Restarts
  reverify the saved artifacts offline. Account or vault rotation is reported separately
  without replacing old keys; inventory frontend wiring remains a later outcome.

- Added first-device Personal account setup in Settings, with Rust-owned invitation parsing,
  encrypted pending identity, native recovery-file export and explicit confirmation, bounded
  verified HTTPS, and fresh device authentication after uncertain enrollment. The interface
  uses localized typed errors and never receives recovery keys, private keys, or access tokens.
  Inventory sync is available only through a separate explicit Rust intent.
- Updated `rustls-webpki` to 0.103.16 to reject distrusted certificate intermediates
  covered by RUSTSEC-2026-0382.
- Added the Rust/IPC path for explicit same-origin replacement of a pending Personal invitation.
  A fresh signed device exchange must first either authenticate the retained identity or return
  the exact parsed D-109 denial. Replacement preserves every id, key, certificate, wrap, and
  recovery confirmation, changes only the invitation and its possession proof, and waits for
  a separate Join. Malformed, cached, revoked, unknown, transport, and token failures cannot
  enable replacement. Settings now offers a hidden, write-only replacement field only while
  enrollment is unconfirmed; it delegates the recovery check to Rust and requires a separate
  Join after an accepted replacement. Successful authentication finishes recovery without
  redeeming the supplied link. Errors are localized, and cancelling clears the input.

- Added Rust-owned automatic terminal reconnect after confirmed network loss, with
  bounded backoff, fresh trust and credential preparation, a Stop reconnecting action,
  retained displayed output, and a new transport and Recent entry for every attempt.
  Background prompts wait for tab selection. Ordered state and binary output plus
  attempt identifiers prevent stale frames or queued input reaching a new shell.
- Connected saved ProxyCommand routes to real SSH through a directly invoked local program,
  with portable quoting, bounded literal target substitutions, no implicit shell expansion,
  retained host-key review, a ten-second handshake deadline, and helper cleanup on failure,
  cancellation, close, or drop. Command text and arguments are redacted from diagnostics.
- Reject invalid SSH usernames before connection preparation, even when a ProxyCommand
  does not substitute the username. Windows helpers do not open console windows, and
  `.bat`/`.cmd` programs that would invoke an implicit shell fail before spawning.
- Connected saved ordered Jump routes to real SSH with independent host-key review and password, encrypted software-key, or exact-key Agent authentication at every hop. The core retains each reviewed connection, fences one-use prompts, retries local passphrases, bounds forwarded setup, and closes chains in reverse on cancellation or failure. Invalid chains and non-Direct routes on jump Logins fail before dialing.
- Reserved transports before connection preparation so closing a tab before the IPC acknowledgment cannot start a late SSH connection or leave an unclaimed registry entry.

- Added manual Reconnect in ended session tabs, preserving displayed terminal output while rechecking host trust and current saved credentials, requesting a fresh one-time passphrase, and using a new transport and history entry for every attempt. Pending tasks and stale results cannot overlap or revive an old connection.
- Cancelled terminal input queued for a replaced sink so delayed keystrokes and old write errors cannot reach a replacement connection.

- Connected saved Agent Credentials to the system Unix socket or Windows OpenSSH pipe, matching the exact saved public key after host-key verification, with bounded cancellable local I/O, four authentication workers, explicit failure paths, and no credential fallback.

- Connected saved SOCKS5 and HTTP CONNECT proxy authentication through independent Route usernames and password Credentials, with preflight validation, the same credentials during host-key probing and SSH sessions, and an editor notice that proxy credentials travel over plain TCP.
- Opened saved passphrase-protected OpenSSH software keys during SSH connection, with one-time entry after host-key review, retry for wrong passphrases, bounded bcrypt work, and no stored passphrase.
- Wired ended terminal sessions in Recent to the normal Connect entry point, resolving the current saved login without creating history during lookup; active and unsupported kinds remain unavailable.
- Fixed terminal profile and theme changes restarting the same source subscription and opening a duplicate SSH connection.
- Connected real SSH attempts to device-local Recent history, recording normal completion, errors, and cancelled connection tasks, and releasing transport registrations when a task is cancelled.
- Connected saved SOCKS5 and HTTP CONNECT routes to live SSH host-key probing and sessions through the shared bounded proxy transports. Invalid proxy endpoints fail before dialing; proxy rejection, timeout, and target trust failures stay fail-closed.
- Upgraded the shared SSH contract and connected OpenSSH ECDSA P-384/P-521 keys and bounded RSA `server-sig-algs` selection. SHA-256-only and SHA-512 servers authenticate with their advertised SHA-2 algorithm; SHA-1-only servers fail closed without a fallback.
- Connected saved unencrypted OpenSSH Ed25519, ECDSA P-256, and RSA software keys to direct SSH public-key authentication, with explicit encrypted, invalid, unsupported-key, and RSA-SHA2-512 rejection errors and unchanged host-key trust checks.
- Fixed silent SSH shells remaining on the connecting screen: the desktop receives an explicit shell-ready notification independently of terminal output, and ignores late notifications after the connection ends.
- Added the first live direct SSH path: password authentication through the shared `scoplen-ssh` engine, host-specific trust-record verification, bounded command/terminal frames, and fail-closed lifecycle errors for unsupported routes and credentials.
- Added the application shell: a Tauri 2 application for macOS and Windows with the Scoplen icon, a typed IPC surface generated from Rust, a binary frame channel for streams, and a launch smoke test.
- Added `@scoplen/ui`: the Scoplen design tokens in light and dark with increased-contrast and reduced-motion support, bundled Inter, Lora, JetBrains Mono, and a Chinese heading subset of Noto Serif SC, the mark and lockup, buttons, a keyboard-navigable toolbar, a skip link, and ICU localization.
- Added the about screen in English and Simplified Chinese, with the interface language chosen from the system's preferences.
- Added the encrypted local store: SQLCipher with versioned migrations, a device identity and clock, field-by-field merging of local writes, change notifications, and the per-vault object limit.
- Added protection of the local database key in the macOS Keychain and, on Windows, the TPM or DPAPI, with an optional local passphrase, a passphrase-only mode for systems without a keystore, and recovery by starting with empty data when the key is lost.
- Added typed repositories for every object type, with field-level changes, clearing of optional fields, redacted credential secrets, and a `storeChanged` event to the interface after every committed change.
- Added device-local records: this device's credential secrets and keystore handles, the device key pair, a bounded session history, scrollback, and window geometry, which the main window now uses to reopen where it was.
- Added platform-keystore-backed `DeviceBoundKey` creation and resolution: each credential gets an opaque device-local handle and a per-device OpenSSH public key, while private material is resolved only at connection time and zeroized after use. `SecurityKey` remains an explicit unsupported capability until FIDO2/WebAuthn support is implemented; native non-exportable hardware signing remains a later platform outcome.
- Added a macOS check that the application makes no network connection while sync is disabled.
- Fixed Windows test executables failing to start because they lacked the Common Controls manifest.
