# Scoplen client principles

This repository is a component of Scoplen, a Plystra project, and the full Plystra philosophy applies. The project-level adoption record is [`scoplen-docs/PROJECT_PRINCIPLES.md`](../scoplen-docs/PROJECT_PRINCIPLES.md); this record applies it to the desktop client.

## Review record

- Philosophy version reviewed: Plystra Craft 1.0.1
- Source commit reviewed: `plystra/craft@dd617b370203d5dce1d30b8b81284d16d96a432c`
- Review date and maintainer: 2026-10-07, Plystra LLC
- Maturity: Exploration
- Maintenance: Active
- Components: the desktop application for macOS and Windows, its Rust core and platform layer, the `@scoplen/ui` design system, and the `@scoplen/terminal` workspace package. K-8 versioned delivery to the native Console is tracked separately.
- Public data surface: Phase 1 has no vendor telemetry (D-32, D-52). Local data stays on the
  device. Optional sync sends the specified native protocol data to the server the user
  selects. D-176 governs the optional Plystra-operated deployment at that boundary.
- Review status: Reviewed with open gaps

## Applicable standards

The repository applies `plystra-craft`, `plystra-craft-code`, and `plystra-craft-design` from `.agents/skills/`. Source code is Apache-2.0. Shipped JavaScript and Rust dependencies are checked for licenses compatible with that (`pnpm license-check`, `cargo deny`). Interface copy follows `scoplen-docs/11-client-architecture.md` §4.1, and visible changes go through the Craft UI review checklist.

## Open gaps

- The application shell, encrypted local store, inventory, and real SSH terminal path exist,
  including password/software-key authentication, explicit saved Interactive OTP/PAM
  authentication with transient bounded answers, exact saved-key system-agent
  authentication, saved proxy routes with optional password authentication, and
  explicit Jump routes with independent trust and credentials at each hop, and saved
  ProxyCommand routes with bounded literal arguments and owned helper cleanup.
  Connected terminals have bounded automatic network reconnect with explicit stop,
  fresh trust and credentials, and attempt-fenced input/output; a reconnect starts
  a new remote shell and does not restore remote processes. Bounded rendered output is saved
  locally and can be opened read-only from Recent after closing a tab or restarting the app.
  A connected terminal can browse bounded SFTP directories, download regular files through
  a native destination picker, and upload one regular local file through a native source picker
  on the same authenticated SSH connection. Upload to an existing regular target requires
  explicit native overwrite confirmation and safe replacement support. The same Files panel
  creates folders, checks for an unused target before renaming regular files or directories, and
  deletes regular files or empty directories after native confirmation. A concurrent remote rename
  target may still be replaced on some servers; uncertain results require manual review.
  Rust owns a bounded per-session transfer queue across Files visibility and transport
  replacement, with explicit cancellation, conflict handling and unknown-result acknowledgement.
  Downloads can pause and explicitly continue on their original live transport after local
  and remote confirmed-prefix verification; paused checkpoints retain capacity and release
  execution. Native partial identity gates publication and cleanup. Uploads can pause after
  separate staging read capability admission, retaining original source and write/read handles;
  first Pause and every Resume verify both confirmed prefixes and the original target.
  An associated read refusal preserves ordinary upload. SFTP has no inode identity proof,
  and neither workflow provides source snapshots, cross-transport or durable continuation.
  Explicit folder upload/download scans the complete source before creating one unused root,
  retaining bounded parent-index tree metadata and one queue item across all children.
  It preserves ordinary contents, structure and empty folders/files, rejects links and native
  name collisions, and never merges or rolls back a completed tree. Confirmed directory and
  file results remain visible after a partial failure; an uncertain mkdir or publication stops
  without replay. Native folder selection and rendered platform acceptance remain separate.
  Ordinary UTF-8 files up
  to 256 KiB have a complete, cancellable read-only preview with literal transient display
  and fixed localized refusals; its metadata checks do not establish a snapshot or remote
  path confinement. Native file drops use path-free application events and a single-use
  30-second Rust ticket bound to the current window, Files view, queue and remote directory.
  Whole-batch capacity and source checks precede FIFO admission. Scaled Windows and Retina
  macOS native drop acceptance and the remaining C6 workflows are incomplete.
  Saved and temporary Local TCP, Remote TCP and Dynamic SOCKS tunnels run independently of
  terminal tabs with explicit Login selection,
  ordinary per-hop trust/authentication, fixed running identity and bounded peers. New
  definitions default to loopback; the editor explains other-device access for non-loopback
  binding. Dynamic uses shared SOCKS4/4a/5 CONNECT codecs, preserves remote hostname resolution,
  bounds negotiation with an absolute deadline and counts application bytes only. Its editor
  and fixed running view disclose unauthenticated proxy access. Stop, store replacement and
  application exit release owned forwarding resources. Remote binds only an explicit requested
  server endpoint to its fixed local service, rejects foreign delivered channels before dialing,
  bounds local resolution and connection, and reports unconfirmed cancellation conservatively.
  The editor and run view disclose that server policy controls the actual listening scope,
  including overrides of loopback requests. Start without saving retains only a runtime run;
  the separate Save action creates inventory without starting or converting an existing run.
  Temporary definitions are not synchronized or restored after restart. Workspaces retain
  complete terminal trees and explicitly selected saved tunnels with their chosen Logins.
  Complete preflight precedes fresh terminal projections and independent ordinary Saved
  Starts; exact refusals preserve other runs. Listing never connects and temporary runs
  are excluded. Target Login-selected Local, Remote and Dynamic tunnels share the terminal's
  authenticated connection and owned Jump chain with shell/SFTP. Explicit Stop preserves
  the terminal and remains effective across reconnects of that logical tab. Direct and Jump
  parent-loss automatic reconnect have real OpenSSH acceptance, including fresh target/Jump
  authentication, old listener/peer release, eligible recreation and explicit Stop retention.
  Remote and selected-Agent channels have one incoming dispatcher; duplicate requested
  endpoints are refused and unconfirmed Remote cancellation preserves the terminal with
  an explicit warning to close it for remote-listener release.
  Native rendered
  acceptance, Unix-socket forwarding and the complete C7 gate
  remain incomplete.
  The inventory, terminal, and connection gates still have open outcomes; sync and organization
  workflows remain incomplete. The canonical roadmap records their implementation evidence.
- The Windows TPM path of key storage cannot run on hosted CI runners, which have no TPM; only its DPAPI fallback is exercised there.
- Windows and macOS build/launch checks pass in completed CI run
  [39270829781](https://github.com/scoplen/client/actions/runs/39270829781) at `client@76ad83f`,
  alongside frontend, Rust, dependency, and OpenSSH key/proxy checks. This does not establish
  release signing, packaging, or the complete C15 platform gate.
- An accessibility audit against WCAG 2.2 AA on both platforms is scheduled for roadmap C15; the current evidence is automated axe checks, contrast checks of the tokens, and keyboard tests of the components.
