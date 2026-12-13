# Interface and the core

The interface (`web/app`, `web/ui`) and the core (`crates/`, `src-tauri`) are built separately. Each screen states what it needs from the core as a TypeScript contract; the core implements that contract with typed commands. This page lists the contracts, what each operation must do, and how a contract is connected once its commands exist.

The screens never read the store or decide business rules. Private keys, account material and
tokens remain in Rust. Dedicated transient inputs accept SSH passphrases, keyboard-interactive
answers, the account password, and independent profile local passphrases. Recovery export stays
in the native Save dialog and never returns a key or path to the renderer. Transient inputs never
enter ordinary state snapshots or clipboard automation. Anything the screens must not decide —
validation beyond "is this field empty", what a deletion removes, which areas the user has
reached — is the core's.

## Seeing the screens

`pnpm --dir web/app dev`, then open `/gallery.html`. The gallery renders every screen and state with sample data, in any theme, (`web/app/src/gallery/sample-inventory.ts`), in English or Chinese, as on macOS or Windows. It is a development tool: it is not built into the application, and its sample data is not a reference implementation of the core.

## Look and feel

Team certificate refusal reaches the renderer as a typed failure only after the Rust core
validates the exact problem classification, authenticated source and HTTP metadata. Revoked
and issuance-limit outcomes clear only the captured original pending request and show
localized guidance in both the terminal and SSH setup. A replacement requires an explicit
new connection. Uncertain outcomes keep the original request; message text and HTTP status
alone never establish either definite refusal.

An authenticated certificate `policy.denied` retains its original deployment, Account,
Organization, Device, Host and exact remote username as separate typed context. It grants
no access and does not submit an access request. Local scope failures, authentication errors,
CA provisioning refusals and unverified responses never produce this connection-policy context.

Windows uses the tab strip as its title bar, with themed minimize, maximize/restore and
close buttons on the right. Empty strip space drags the window and double-clicks toggle
maximize. Close follows the ordinary terminal-save and application shutdown path. Startup
and local unlock retain their own draggable strip and controls. macOS keeps its native
traffic lights in the overlay title bar. Narrow windows show Workspaces as a labeled icon.

All dropdown choices use `@scoplen/ui`'s themed Select popup, including inventory, tunnel,
snippet, team and history forms and the gallery controls. Arrow keys, Home/End,
typeahead, Enter and Escape work without an operating-system selection menu. Field selectors
keep their labels, required state, disabled choices and identity option groups. The Account
selector marks the current profile, excludes accounts that are not ready and returns focus after dismissal.
Choosing another profile opens the existing switch confirmation; choosing the current
profile has no effect. The profile's local passphrase remains a transient confirmation input.

The interface has a character: the Scoplen mark, a small tilted egg whose eyes are a text cursor and a wink (`web/ui/src/components/mark.tsx`). It reacts only when something happens, never on its own: it watches the field being typed in the Add host dialog and shuts its eyes for a password or key, sleeps while the local data is locked, shakes its head when something is refused, and every host has its own egg in one of a few poses chosen from its identifier (`host-egg.tsx`). A session tab's egg shows the connection: eyes wide while connecting, asleep once closed, the attention color when it failed. The selected item is marked by the mark's open eye on its left edge (`pick.tsx`). With reduced motion the faces still change but nothing animates.

Colors and shapes come from a theme the person chooses in Settings (`web/ui/src/themes.css`, `theme.tsx`): Paper (the default), Brutal, Sakura, Midnight, and Phosphor, each in light and dark where it has both, or following the system. A theme sets every color token and its radii, border width, shadows, the way buttons press, and the heading face; components read only the tokens. Every theme's text pairs are checked for WCAG AA contrast by `web/ui/test/tokens.test.ts`. The choice is an interface preference of the device and is kept in the webview's local storage until the core offers a settings store.

Right-click menus are the application's own (`web/ui/src/components/context-menu.tsx`): hosts, session tabs, and the terminal offer theirs, text fields get Cut, Copy, Paste, and Select all, and elsewhere a right click does nothing, so the web view's Reload and Inspect never appear. Interface text is not selectable, as in a native application; fields, terminal output, addresses, and host keys are. Session tabs close with their button, a middle click, or their menu. The interface language can be fixed in Settings → Appearance; "Same as system" uses the language the core negotiated, and the choice is kept like the theme.

The terminal has its own device colors, chosen in Settings → Terminal (`web/app/src/terminal-colors.tsx`, `terminal-settings.tsx`). "Match the theme" (the default) takes the interface theme's surface, text and accent. Fixed schemes use their projects' published palettes. Each of the four surface colors and sixteen ANSI colors can be edited. Device colors apply immediately to profiles that follow them and are kept like the theme. The session header has a shortcut to these settings. Sessions stay mounted and connected while another tab or Settings is shown.

Settings > Terminal also manages up to 32 named local profiles and a separate,
editable/resettable Default. These font-family, font-size, cursor, palette and scrollback
settings live in the current encrypted Local or Account Store and never synchronize.
New profiles copy the current Default. Names are exact, case-sensitive and immutable;
they must already be Unicode NFC as required by Login text and are never normalized.
Create another profile to use a different name. Default cannot be deleted. A custom
font list uses installed fonts with ordinary fallback; no font is discovered or downloaded.
Reducing scrollback can discard the oldest retained rows; zero keeps only the screen.

The profile editor previews the effective colors. Profiles follow device colors
unless saved with an independent palette. Select a fixed scheme or expand
Customize profile colors and change any channel. Only Save profile applies the draft.
Choose Follow device colors and save to remove the palette. Reset Default clears
its draft even when the saved values were already the shipped defaults. The local
`colors` field stores either null or four surface colors and 16 ANSI colors. Rust
validates every channel as `#RRGGBB` before saving and when reading the directory.

Personal and Organization Login editors select these names through the custom Select.
Only the target Login controls its pane; Jump Login choices have no effect. A missing
name remains visible in the editor and falls back to Default with an inline pane hint.
Deleting a profile leaves Login references intact. Reconnect reads the target's current
selection again. Saving updates affected live, hidden and read-only saved-output panes
through the public terminal profile setter, preserving terminal, transport, input and
restoration identity. A font change may cause normal grid resizing. Global color
preferences and their storage remain unchanged. Account replacement discards the old
directory and panes. Profile settings operations never connect or request remote data.
The profile's `visualBell` setting is off by default. When enabled, a live
parser bell shows a bell in the owning pane and tab for two seconds, with a
localized accessible name. Additional bells during that interval do not extend
it. Changing transport, closing or disabling the option clears the indication.
There is no sound, notification, focus change or input. Narrow windows use
a separate scrolling tab strip below the native title controls. Selecting a
terminal brings its tab into view. Ligatures and native acceptance remain open.

In **Hosts → Keys**, changing the credential kind clears unsaved key material,
provider settings and certificate scope. Changing storage clears write-only
inputs. The existing stored secret can be kept only for the same kind and storage.
Hardware security keys remain unavailable in this build. The editor reports
that condition separately from device keystore failures, without displaying
platform diagnostics. If a save loses its response, the editor clears write-only
material and prevents another submission. Close the editor and check Keys before
attempting another write.

In **Hosts → Recent**, the monitor button beside **View output** previews the last
screen at the saved grid size. The preview uses a fixed dark palette and scrolls
in either direction when space is limited. It reads the local snapshot only after
the user opens it. Escape closes it. **View output** still opens a separate
read-only pane with searchable scrollback and explicit Reconnect.

Pasting multiple lines opens an editable review for the current SSH destination.
Paste is unavailable for empty or oversized edits. An edit that exceeds the
input limit stays in the field with a message. The check includes UTF-8,
line-ending conversion and any bracketed-paste delimiters requested by the
remote program. The terminal checks the frame again before sending. Switching
panes or reconnecting cancels a pending review.

Files opens beside a connected terminal, or below it in a narrow window. Each
IPC request carries the logical session, exact transport, operation identifier,
and remote path bytes to Rust. The panel keeps display-safe names and raw path
arrays for navigation. It sends no SSH traffic itself. Rust lists the
server's initial SFTP directory, opens subdirectories, and permits download of
regular files through the native Save dialog. Upload file asks Rust to select
one regular local file through the native Open dialog and upload it into the
current directory; the frontend never receives its local path or contents.
Rust checks an existing target and obtains native overwrite confirmation. If
the server cannot safely replace it, the original remains unchanged. The upload
intent passes the current interface locale so Rust can localize the native
overwrite dialog. New folder sends only the entered name and current raw
directory path to Rust. Rename sends a new name with the listed item's raw
path; it never derives a new path from its display name. Rust rechecks target
absence before dispatch, but standard SFTP v3 rename can still replace a target
created concurrently on some servers. Delete is available only for listed regular
files and directories. Rust checks the current remote type and asks for native
confirmation before removing a regular file or empty directory. Other entry
types remain visible but cannot be changed here.

Upload and download intents enqueue Rust-owned work instead of waiting for the
transfer in a mounted panel. `use-session-transfers.ts` reads typed snapshots with
at most one request in flight. Session, queue identity and decimal revision fence
stale replies. Snapshots contain bounded names, exact item/execution/transport
identity, direction, fixed issue categories and decimal byte counts. Native paths
and selected handles remain in Rust. The queue allows 16 outstanding slots,
including native selection reservations and unacknowledged Unknown results, and
retains the latest 32 known terminal records.

Closing Files hides transfers; it never cancels or replays them. The existing
listing can add files while transfers run, but navigation, refresh and remote
changes are disabled during actual queue work. Unknown results and paused downloads
alone allow browsing so the destination can be inspected. Cancellation and acknowledgement
identify the exact queue, item and execution. Reaching the byte total shows
finalizing, and only confirmed publication shows Saved. Cancellation is refused
after publication starts. Native replacement review identifies the authenticated
Host and Login from Rust's bound connection. Source and destination metadata are
rechecked before execution and local publication. These metadata checks do not
provide atomic filesystem compare-and-swap or detect every content change that
preserves metadata.

Disconnect interrupts unstarted items. Reconnect keeps the logical queue and its
results while creating a new authenticated transport; old items never run there.
The terminal offers Review transfers even after disconnect. Unknown results
require explicit acknowledgement, which clears a reminder without retrying or
claiming success. Cleanup uncertainty remains explicit. A directory error offers
another list; an uncertain create, rename or delete keeps the existing terminal
attention notice. Closing the logical tab settles its current save and releases
pending work.

An active download offers Pause while payload transfer is active. Pausing shows that
the current bounded part is still settling; only Rust's Paused snapshot confirms
the checkpoint is retained. Paused downloads keep their confirmed byte count and
queue capacity, while later files may run. Resume sends the same item identity to
Rust, which allocates a new execution at the FIFO tail and verifies retained local
and remote prefix bytes before continuing from the confirmed offset. The queue
shows Checking downloaded bytes without counting validation reads as new payload.
No picker is reopened, and the renderer never receives the retained partial path,
handle or digest. Pause, Resume and Cancel are fenced by queue, item and execution;
a fresh snapshot can settle a pending action even if its IPC reply is lost. Late
replies cannot override a newer action.

Pause and Resume are available only for downloads on their original ready
connection. Publication, interrupted transfers and Unknown results have no Resume
action. Reconnecting or closing the session ends paused downloads and settles
their owned cleanup. A retained remote handle is not an immutable snapshot; the
source must remain stable for a consistent complete-file download. Upload resume,
cross-connection recovery, queue recovery after tab/process closure, drag and drop
and other remote edits remain separate work.


`web/app/src/frame.tsx`. A strip of tabs above the content. The first tab is always Hosts, led by the mark; each session adds a tab after it, led by its host's egg (roadmap C5). On macOS the strip is the title bar: the window is created with `titleBarStyle: "Overlay"` and a hidden title, the strip leaves 92 px for the window controls, which sit centered in it, and its empty space carries `data-tauri-drag-region`. Windows hides native decorations and places the window controls in the tab strip. Settings opens from the gear at the right of the strip.

## Tunnels

Hosts → Tunnels lists saved Local TCP, Remote TCP and Dynamic SOCKS definitions and current or recent runs. Saving only
writes inventory. Start selects an existing Login and uses the terminal's shared trust,
passphrase and Interactive dialogs without opening a terminal tab. The editor defaults to
loopback and explains access from other devices when another bind address is entered.

`useForwards` subscribes before listing native owners. Decimal revisions reject stale
snapshots without losing integer precision; refresh and unmount fence pending action replies.
The Shell keeps observing across view changes. A background challenge shows Needs attention
and an explicit Continue setup action. Leaving the view clears transient inputs and keeps the
native owner running; cancelling its preparation dialog sends Stop for that exact run.

Runs display the fixed Host, Login and endpoints captured by Rust, with current connection
count, uploaded/downloaded bytes and refusal count. Editing or deleting inventory never
relabels a running connection or removes its Stop action. Independent stopped and failed runs remain
visible; another independent attempt requires Start. The renderer receives no socket, key or credential
handle and sends no network traffic.

A Local or Personal Login's selected Local TCP, Remote TCP and Dynamic SOCKS tunnels attach automatically
when its terminal is ready. They use that terminal's authenticated target connection and Jump
chain, without another Login selection or authentication. A Personal Login can attach a definition
saved on this device within the same account profile. The definition remains device-local until
explicitly selected for Personal sync. A Jump Login's own selections do not
start. Unix-socket attachments remain unsupported; missing definitions,
listener refusals and capacity failures remain per-entry results without closing the terminal
or successful tunnels.

The terminal's bounded Login tunnels list shows each selected definition, current phase or fixed
localized refusal, and Stop. A missing definition keeps an identifiable unavailable row. Stop
also applies to failed entries and prevents that definition from restarting during this logical
terminal's reconnects. Closing the terminal discards that choice. A new transport releases old
resources before starting the currently eligible selections. Attached runs also appear in Tunnels,
identified by their owning terminal's current tab and pane, with the same Stop behavior. Independent
runs retain their separate owners and are never adopted by a terminal.

Attached Remote uses the requested remote endpoint and captured local target. Duplicate
endpoints on the same terminal transport are refused without a second request. Stop ends
local forwarding without closing the terminal. An unconfirmed registration or cancellation
retains its warning even after the row says Stopped for this terminal: the remote listener
may remain until that terminal closes. Tunnels shows the same guidance with its owning tab
and pane. No same-transport Restart is offered.

`sessionForwardList(sessionId, transportId)` and `sessionForwardStop(sessionId, transportId, forwardId)`
bind reads and Stop to the exact current transport. Ordered `forwards` session events replace the
entry list; old events and delayed List or Stop replies cannot alter a replacement connection.
The Shell's existing forward observer supplies newer run phases to both surfaces and counters in Tunnels.
English and Chinese component checks do not establish rendered or native acceptance.

Remote labels the requested server listener separately from the fixed local target in the
editor and running snapshot. A successful Start does not report the actual interfaces:
server policy can override even a loopback request. Non-loopback requests also explain
access to the local service from devices reaching the remote listener. Saving requires
both nonzero ports, an explicit bind literal and a local target. Switching to Dynamic
clears the irrelevant fixed target. Unknown listener/cancellation outcomes remain failures
with an explicit instruction to check the listener before another Start.

## Remote text preview

Files opens its own SFTP channel on the authenticated terminal transport. Directory
browsing caps channel startup at ten seconds and reports that phase separately
from failures while reading the directory. An explicit Retry opens a fresh SFTP
channel. The Shell and another session's Files remain available.

Each ordinary file has an explicit Preview action beside Download. A transient dialog names
the file and current connection and shows complete literal read-only UTF-8 text. Empty files
have their own state. Rust permits at most 262,144 bytes, probes EOF, rechecks the ordinary
opened handle and path size/type/available modification time, and rejects oversized, changed,
incomplete or invalid text. TAB, CR and LF are permitted; NUL, other C0 controls, DEL and C1
controls are refused. The dialog interprets no HTML, Markdown, terminal escapes or active links.

`sessionPreviewFile(sessionId, transportId, operationId, path)` returns only typed text/byte
length or a fixed localized issue. Reading has a 60-second absolute deadline and 15-second
bounded SFTP steps. The current file-operation admission prevents preview from overtaking
runnable queued work. Paused and Unknown items retain their resources and allow browsing.
Input and resize continue through the independent terminal path.

Closing the dialog or Files, changing tabs/directories or replacing the transport discards
the text and cancels pending reading. Unique display and request identifiers prevent late
results or cancellation acknowledgements from replacing or closing a newer preview. Keyboard
closing restores the corresponding action after directory loading settles. No text enters
the local store, Recent, terminal snapshots, synchronization or diagnostics; no editor,
local write or remote write is started. SFTP v3 path resolution is not confinement or atomic
no-follow opening. Matching metadata and EOF do not establish an immutable snapshot.

## Local-editor working copies

Each ordinary file has a separate Edit locally action. Its confirmation explains the 256 KiB
complete UTF-8 limit, ordinary local storage and explicit upload. Choose copy and open editor
opens the native destination picker; the fixed text editor starts only after safe download
publication. Preview remains a read-only operation. Only one editing record is active per
logical terminal, and the captured remote path remains visible after directory navigation.

`sessionEditFile(sessionId, transportId, remotePath, locale)` returns Started or Cancelled;
`sessionEditorSnapshot(sessionId)` observes the current record without network access.
`sessionEditorOpen(sessionId, editorId)` explicitly reopens its text editor.
`sessionEditorUpload(sessionId, transportId, editorId, locale)` queues a new explicit upload
to the original remote destination, with the usual native replacement confirmation.
`sessionEditorStop(sessionId, editorId)` stops editing without removing the selected local
file or closing the external application. All five commands retain the current profile
generation boundary.

The Local editing region shows the captured target, local basename and preparing/opening/
watching/changed/queued/uploading/uploaded/unavailable/unknown state. Saving only updates
Rust's observation; no renderer timer or editor save sends a remote write. Existing transfer
rows own progress, cancellation and unknown-result acknowledgement. Unknown results require
manual remote review before another upload. Hiding Files does not stop observation; transport
replacement cannot reuse the old record's upload authority. Errors use fixed localized
messages, and the renderer receives no native path or file contents.

## Directional folder comparison

Files > Compare folders includes the complete relative tree and empty subfolders. The dialog
shows the current Files breadcrumb before the person chooses upload or download and opens
the native folder picker. Only the captured remote path bytes identify the directory.
The preview focuses the direction above both reviewed root names. Tab enters the scrollable
list. A cancellation, rejection or uncertain Apply focuses its explanation. Both roots already exist, and
destination-only contents remain unchanged. The complete preview distinguishes files from
directories: files show Create, Changed or Same with byte sizes; directories show Create or
Already exists. Summary counts distinguish file updates from folder creation. An unchanged
tree, including an empty root, disables Apply; a missing empty subfolder is a change.
The whole synchronization needs only one free transfer slot, regardless of the number of
entries. Download names must be lossless UTF-8, and potentially equivalent destination names
refuse the complete plan without renaming, including on case-sensitive destinations.

`sessionPrepareDirectorySync(sessionId, transportId, operationId, remotePath, direction, locale)`
compares contents without writing and returns a Rust-owned plan or cancelled selection.
`sessionApplyDirectorySync(sessionId, transportId, planId, locale)` explicitly admits a
reviewed tree as one FIFO job. `sessionDiscardDirectorySync(sessionId, planId)` releases
unapplied authority, and the existing file-operation cancellation command stops comparison.
All commands retain profile generation and original transport ownership. No native path,
digest or file contents enter the projection.

Comparison and Apply require separate intent. Closing, inactive panes, navigation and
transport or Account replacement discard an unapplied plan; late replies cannot restore it.
A changed tree or reviewed row requires a fresh comparison. A queue-capacity rejection permits only another
explicit Apply. An uncertain invocation requires closing and reviewing the transfer queue;
it never triggers automatic comparison or replay. Successful admission or closing during
an unresolved Apply moves focus to Transfers. The results list keeps its keyboard stop
when a folder finishes and its Cancel button disappears. Already admitted transfers remain
session-owned when Files closes. Actual native folder-picker and platform rendering remain
separate acceptance from component checks.

The queue shows confirmed file creations, replacements and Same skips, created-folder totals,
aggregate transferred bytes and the current or first failed relative name. Folder-only work
uses counts without a byte percentage. Existing files still require fresh replacement
confirmation; declining stops the job. A failed, cancelled or uncertain job preserves and
reports completed changes even though the destination root already existed. It never deletes
target-only entries, rolls back completed files or offers folder-wide Pause/Resume. Inspect
the queue and destination before a new comparison after an uncertain result.

## Recursive folder copy

Files > Upload folder chooses a local source; Download folder on a remote directory chooses
a local destination parent. The review shows direction, source, destination parent and an
editable new-root name. The root must be new: copying never merges or replaces an existing
folder. Completed files and created folders remain after a failed or cancelled copy. Local
copies are outside the encrypted store. The native picker and retained paths belong to Rust.

`sessionPrepareDirectoryCopy(sessionId, transportId, remotePath, direction, locale)` reserves
one queue slot and returns a five-minute selection. Closing or replacing the captured
Account, session, transport or directory discards it through its original command owner,
including a late picker reply. `sessionDiscardDirectoryCopy(sessionId, selectionId)` releases
unused authority. `sessionEnqueueDirectoryCopy(sessionId, transportId, selectionId, rootName)`
consumes a valid selection into one stable FIFO job. Folder admission, transfer cancellation
and resume, and transport lifecycle commands can start a worker or checkpoint cleanup.
Keep these Tauri commands asynchronous so Tokio is available even when the queue was idle.
A rejected root name focuses the error and preserves the review for an explicit correction.
Tab returns to the name field. Admission moves focus to Transfers. An uncertain
queueing response permits queue review only and never automatic replay.

Queue rows distinguish scanning, copying and finalizing, show file/folder counts, current
relative name and aggregate byte progress, and report partial or uncertain results. Empty
trees complete through directory counts without a byte percentage. Folder jobs expose no
Pause/Resume; native capability controls when cancellation is available. Saved means the
complete tree is confirmed. Native picker and rendered platform acceptance remain separate
from command-line component verification.

## Updates

Opening Settings → Updates reads the local version, preference and pending
release. Check for updates requests the signed manifest. Download update
stages the verified package. Enabling automatic downloads authorizes both
steps in the background. Install and restart always requires a separate
user action for the displayed version. Active work leaves the package ready.

## Account

**Local → Enable Sync** starts the same request as **Continue with airily.io**.
The native client shows a short comparison code while the person signs in
and confirms the destination in the browser. Only the approved server URL,
grant expiry and suggested fields appear in the form. The hosted sign-in
button explicitly authorizes trust on this device. Active sessions, transfers
and tunnels postpone profile installation. The manual entry stays available.

On opening a newly installed account, offer a copy of eligible Local data.
Show counts, destination and exclusions. Dependency selection invalidates
prior secret consent. Host trust is opt-in for each fingerprint. A completed
copy means the encrypted local commit succeeded. Only the sync engine can
confirm remote delivery. Keep the copy action available under Account.
Show the last confirmed sync time and pending count first. Keep the vault
identifier and protocol positions inside the collapsed sync diagnostics.

Settings → Account reads saved public status without network access.
Local opens the same sign-in form for individuals and team members. The
official browser action offers one free Personal Shared instance per airily.io
user. A custom hosting URL receives a neutral action. Opening a setup file
selects registration after review of any pending operation.
From Local, Create account accepts a server URL, username, device name and transient
password, then asks Rust to prepare the real registration. Recovery export uses a native Save
dialog and must be explicitly confirmed before Submit. Unknown results expose exact Confirm;
only trusted unchanged results expose explicit Retry. Committed registration exposes Install
account profile, with an independent local passphrase when the system needs one. Stop and view
closure retain durable pending work, and startup never submits it automatically. Sign in calls
real password options/login and verifies account keys in Rust, then exposes explicit Admit this
device. It has no recovery-export step. Unknown admission permits only exact Confirm; a known
unchanged expired capability exposes safe cancellation followed by fresh password entry. Confirmed
admission exposes the same independent installer. Existing catalog identities direct the person
to their saved profile, with no replacement or Device reuse. Invitation enrollment, invitation
replacement and device pairing remain unavailable. An orphaned archived entry explains that its protocol has retired. Existing
local SSH data remains available. The frontend receives no recovery key, private key,
access token or refresh token, and performs no cryptography or network requests.

The header selects Local or a ready Account after explicit confirmation that sessions, transfers
and tunnels will close. Native commands capture the view's immutable generation from a request
header before dispatch. The native owner closes running work, denies admission during replacement
and waits up to 15 seconds for outstanding requests after tunnel shutdown. An unfinished native
dialog leaves the original profile selected with a clear error. A successful change remounts the
Shell and filters store, session, forward and background events by source generation. An obsolete
invoker rejects both dispatch and late replies. Local inventory and credentials are never copied
by account creation or selection. Existing account-bearing root stores retain their original
access and identity, with an explicit retained-profile label.

Add host shows where the new Host and default Login will be saved. In Local they stay on
this device. In a selected Personal Account profile they sync to that Account's other
Devices, with end-to-end encryption for the Host and any shared SSH credential supplied in
the form. The list updates automatically when another Device's changes arrive. If the server
is unavailable, Add host saves and queues the new entries locally, and sync resumes after
reconnection. Existing device-local records still enter Personal through a separate review.
Publishing or sharing a team Host remains an explicit action under that team's permissions.

A retained profile shows its saved server, Account id and device name. Saved neutral admission
anchors are verified locally against the original private roots. Historical session flags,
cached bootstrap responses and archived invitation or pairing payloads cannot establish
admission. Rust leaves archived payloads in SQLCipher without reading or decoding them.

When the original device keys, ARK and both private Account roots remain available but neutral
anchors are absent, Revalidate this device is the explicit network action. It uses ordinary
signed-device authentication and validates the complete K-4 bootstrap against those roots and
all retained certificate, revocation, revision and epoch evidence. Credentials remain transient
until one captured-profile-generation-fenced transaction installs anchors, session and bootstrap.
A failed or superseded attempt preserves the original profile bytes and cannot start sync or
upload inventory. Revalidation does not resume a retired entry protocol or confirm a pending
D-128 operation; exact receipt confirmation remains separate.

Authenticate this device obtains a fresh signed challenge for an admitted profile. Authenticated
status means Rust retains a verified usable device session, which can refresh on a server
operation or background reconnect when its access token approaches expiry. It does not mean
inventory has synchronized. Existing hosts and credentials remain local.

Account, sync and authentication actions share one busy state to block duplicate intents.
Finishing an action reloads status locally. Late results from an unmounted view or superseded
status request cannot replace current state. Errors use typed localized codes; arbitrary IPC
or server diagnostics are not rendered. Reload status retries a local read. Settings navigation
supports arrow keys, Home/End, visible focus, and wrapping at narrow widths.

Account and devices loads the last saved manual query locally, including after authentication
expires. Refresh account and devices is the only network action for this panel; it queries the
profile and complete signed device set together. All verification must succeed before either
result changes. The panel displays the real account id, an exact optional email (or its absence),
signed names and platform claims, the current device, and the device-local Last manual query time.
It labels these as saved results, not live presence, hardware guarantees or server admission.
Errors retain the previous snapshot and timestamp, and expose no raw response. Account and sync
intents share the parent's busy state; revocation publication remains separate work.

Change account password is available only in an installed Account. Current and new
passwords are uncontrolled DOM inputs, passed once to Rust and immediately cleared.
Rust checks Unicode-normalized equality before options, login or either KDF. Verify
current password prepares one encrypted operation; Change password explicitly submits it.
The panel explains that browser sessions will end and native Devices, Account roots,
Personal vault keys and recovery material remain intact. It shares the existing busy
state and cancels only view-owned I/O when unmounted.

Opening the panel reads durable state without network access. Unknown work offers only
Check this change, including after restart, capability expiry or
loss of the native access session. Proven unchanged work offers explicit original retry
and discard; expired or conflicting work requires discard and a fresh password check.
An exact committed result offers Done and reminds the person to use their latest password.
It never creates current session authority. Expired or committed raw capabilities are
redacted inside SQLCipher while original signed business bytes remain available for proof.

An expired refresh family or uncertain renewal shows Authenticate this device with an explanation
that local inventory, recovery copies and sync keys were retained. That action obtains a fresh
challenge using the saved identity. Finishing a sync action reloads account status locally, so renewal failure updates
the recovery action without another network request. Retry-After and narrowed-permission failures
have separate localized messages. Mounting settings and offline recovery never renew a session.

Verify sync keys reads locally on mount and connects only on explicit activation. A verified
snapshot reveals Inventory sync. Its initial status read and Refresh local status stay offline.
Local object checkboxes select exact ids, show category and shared-secret presence, and do not
follow references. Review selected opens a modal listing the selection, immutable-copy behavior,
and missing references. Upload remains disabled until references are resolved and the user
separately agrees to upload the selected content. The native preview ticket expires after five
minutes and is consumed once; an object edit between review and adoption requires review again.
Sync now sends no adoption ticket and never includes new local objects automatically.

The panel shows pending changes and separate applied/confirmed-ack positions. Every completed
or failed intent reloads durable local status without starting another network cycle. Typed
uncertainty, reconciliation, rotation, trust, clock, authentication, and selection failures are
localized; arbitrary native diagnostics are replaced with a safe local-data failure. A bounded
cycle with more work offers the same explicit Sync now action and the native owner schedules
continuation for already adopted objects. Background status explains live connection, 60-second
fallback, required authentication, permissions and unsupported rotation. Observing this state
does not start synchronization; the native owner runs independently of Settings. Original local copies have a
separate exact selection and confirmation. Restore works with expired authentication and no
network, creates new local objects, and explicitly says it does not undo remote data or copy
device-only secrets/handles. Cancelling either confirmation performs no mutation.

After complete reconciliation, missing objects with local edits appear in Local edits need
attention, separately from original adoption copies. The panel identifies the original object
and its immutable recovery copy, allows one historical copy per original in a selection, and
never selects them for upload. Recover selected edits has its own exact selection and offline
confirmation; it creates new local objects whose upload requires a fresh review and consent.
Failed or unconfirmed sync actions reload this durable attention state without another network
attempt. Concurrent server changes ask for an explicit retry with a fresh session.

## Teams

Settings > Account includes Teams after authentication. Opening it reads only local pending state.
Refresh teams and Load more teams explicitly discover current memberships; each row shows
the team name, the Account's roles and its id. Unknown roles are displayed literally. Create
team prepares and submits one Rust-owned operation from a single explicit action. Failures
preserve the name and show localized recovery guidance.

An unconfirmed creation offers Retry original creation and keeps the new-creation form hidden.
After expiry, Clear this preparation remains disabled until Refresh teams succeeds. Confirmed
creation offers Done. Keyboard controls, English and Simplified Chinese use the existing
design system.

Each listed team offers Edit. It explicitly reads the current Resource before focusing the
name field. Save team name uses that captured version once; successful verification replaces
only the matching row. Close and successful Save return focus to the original Edit button.
Conflict, uncertain result or unavailable membership keeps the entered name and requires
Refresh team settings before another Save. Permission and missing-scope failures have fixed
localized guidance. Role labels do not hide or authorize this action. Closing or replacing the
Account view suppresses late results, while creation recovery remains independent.

The generation-bound native API keeps access tokens, DPoP proofs, canonical create bytes and
the original idempotency key in Rust. `pending_team_creation` reads SQLCipher locally, while
`teams_page` queries one current membership page only on an explicit intent. Rust validates the
complete Account-bound response before returning team ids, names and role identifiers for
display. `prepare_team_creation` saves a valid exact name without dispatching; a subsequent
`submit_team_creation` sends only that retained operation.
`team_settings` returns a verified `TeamSettingsView` with the Account-bound team and exact
Resource ETag. `update_team_name` validates the shared name and strong precondition in Rust,
sends one PATCH with that ETag, and accepts only the complete matching 200 Resource. It never
performs a hidden GET or replay. Missing write scope does not disable discovery or Personal use.

Unknown creation keeps the original operation through restart. Explicit retry uses fresh DPoP
and the same key/body within the original 24-hour window. A verified first unchanged response
can return to prepared; a later denial does not erase earlier uncertainty. Confirmed state can
be explicitly dismissed. An expired operation requires refreshed discovery before the person
decides to clear it or create another team. `discard_team_creation` rejects a still-retryable
unknown operation. These intents do not change the selected Personal profile or its inventory,
and role labels never grant client-side asset permissions.

View assets opens the selected team's inventory dialog and explicitly requests its complete
current view. A successful read shows the source server alongside the team name. Updating, a complete
empty result, unavailable membership, a failed refresh and an unconfirmed server acknowledgement
have distinct messages. Only Rust's complete current projection renders rows; a stale or partial
view hides them. The dialog reads local state every two seconds while open; its independent
native owner refreshes previously viewed teams at least every 60 seconds and on relevant hints.
Refresh assets starts a new complete pull; Close returns focus to its original button.
`team_assets` performs only a local read; `refresh_team_assets` collects and verifies every page,
atomically publishes and withdraws that team's rows, then acknowledges its exact revision.
Personal inventory, keys and progress remain separate.

Manage assets and Access rules replace the asset dialog with ordinary named editors for the seven
inventory collections, local membership groups and policies. `team_authoring_page` loads a live
authorized directory; `team_authoring_resource` captures the current complete fields and strong
ETag before editing or deleting. References are loaded independently from the selected team, and
unavailable identifiers do not reveal hidden fields. Server-owned trust attribution stays outside
editable fields. Identity-provider groups can be inspected but cannot be changed here.

Optional authoring fields accept omission or JSON null. Rust omits absent values from responses.
Their Serde defaults are explicit so generated IPC input types preserve that behavior. Required
fields remain required; regenerate bindings after changing these DTOs.

`prepare_team_authoring` validates and encodes shared typed fields and saves one original create
per team in SQLCipher. `submit_team_authoring` sends exactly that UUIDv7 operation and canonical
body; `pending_team_authoring` is a local recovery read. Unknown results permit only explicit
Confirm original request. Prepared and confirmed requests can be dismissed, while expired
uncertainty requires a successful explicit collection refresh before Archive reviewed request.
`update_team_authoring` and `delete_team_authoring` use only the captured If-Match. Conflict,
malformed completion or an unknown invocation disables another edit until an explicit fresh read.

Create access rule selects a Membership or local Group and one independent view, connect, or
request-access grant. Request access accepts explicit Hosts only and no SSH username condition.
`preview_team_simple_rule` invokes the shared generator. The read-only source and dependency notice
are reviewed before the normal durable policy create; dependencies receive no implicit grant.
The Advanced editor accepts one supported Cedar policy. Fields preserve their exact permitted text.

SSH CA setup reads `team_ssh_operations` locally and fetches `team_user_ca` from the selected team.
The returned public CA and native per-Login setup rows show exact Host/Login ids, SSH username,
scoped principal and configuration files. The renderer does not construct principals or change
the remote machine. An administrator's Create team user CA first calls `prepare_team_user_ca`,
then `confirm_team_ssh_operation` for that original operation. Unknown setup or issuance offers
explicit confirmation; expired requests require refresh and review before discard. Confirming a
certificate neither renews it nor starts a session. Manual setup requires `sshd -t` before reload.

**Save a local KRL copy** calls `save_team_user_ca_krl` with the captured source,
CA id, fingerprint and language. The native picker owns the destination. Cancelling
starts no download. Rust rechecks the authenticated CA and issues the Device-bound
binary GET, validates the complete response and publishes only a new file under the
same Account opening. IPC returns the version as decimal text and the serial count.
The path, public CA response bytes and revoked serials stay out of the save result.
The local file is a snapshot. No automatic Host distribution or installation occurs.

The Host grants dialog shows the captured SSH user, Host, membership and Grant before withdrawal.
If the operation fails or its result is uncertain, the dialog discards the old list and
validator. Refresh grants loads the current resources for another explicit review.
Removing a Grant or denying an EvenRel decision alone adds no KRL entry. Suspending,
removing or leaving a team revokes that member's unexpired team certificates. Restoring
membership leaves old grants withdrawn and certificates revoked. Dissolution revokes
all the team's unexpired certificates and closes its KRL download. Remove trust in
the CA on each host. An unexpired certificate can still establish new direct SSH and
SFTP connections until the host applies the relevant KRL through `RevokedKeys` or
withdraws trust. Established connections can continue after either expiry or KRL
installation. Review managed sessions separately at the Gateway.

An interrupted membership edit requires a fresh read before reuse. Reviewing team
authority drops previously displayed members, invitations and the member editor.
Interrupted confirmations cannot resubmit a stale member validator.
If dissolution was dispatched, check the retained original operation before retrying.

Only currently visible Login rows offer Connect. Their typed Organization `SessionTarget` retains
canonical origin, Account, Organization and Device; Personal targets are a separate variant.
Direct, Jump and credential-free proxy paths reuse the native SSH transport. Organization Command
preparation shows the selected source, program and expanded arguments and waits for one explicit
approval before starting a local helper. Host-key review precedes certificate issuance and native
authentication. The resulting session uses the existing terminal and Files/SFTP owners. Split,
duplicate, reconnect, Recent and saved output keep the same source. The Personal Workspace save
action refuses team terminals, and standalone team Tunnels selection remains incomplete.
Membership invalidation withdraws only that team's preparation and cached certificates; already
established unmanaged SSH sessions are not described as forcibly revoked. Real client-core HTTPS
inventory and certificate-authenticated SSH/SFTP checks pass on SQLite and PostgreSQL. Native
desktop interaction for these workflows remains unverified on Windows and macOS.

### Temporary access requests

An authenticated certificate-policy denial exposes **Review access** for its exact original
team, Host and SSH username. `check_team_access_request` takes only the retained terminal id,
duration and reason; Rust obtains the target from the completed native refusal. Generic errors,
CA setup refusals and caller-authored target projections do not enable this entry point.
Failure teardown retains the authenticated refusal even when that response invalidates
the team's cached inventory. Authority withdrawal still interrupts active preparation.
The exact duration and reason remain unchanged. A successful check permits an explicit
`prepare_team_access_request`, followed by `submit_team_access_request`; checking creates
no application, Grant, certificate or connection.

**My requests** and **Approvals** use real current authorized pages and refresh every 60 seconds
while that view remains open. Selecting an item GETs its complete Resource before review.
Only a network, pre-request connection or deferred-refresh failure preserves the last page for
an explicit retry. Other read failures clear the page; every failed read clears the review and
connection choices, so retained rows never supply an old decision or connection intent.
Approve, Deny and Cancel retain that original Resource and strong ETag inside Rust. A decision
cannot partially approve, edit its input, or approve the requester's own application. Cancellation
uses the original requester identity without requiring a synchronized Host projection. Persisted
pending records past their independent deadline and unknown future statuses remain inert.

One mutation per Account, Device and team is retained in SQLCipher before sending. The original
UUIDv7 Idempotency-Key, path, exact body and If-Match survive reopening. Unknown results offer
only explicit **Confirm original request**; no list refresh, later ETag or reconnect replaces them.
Confirmed and prepared operations can be completed explicitly. Expired uncertainty requires a
successful current refresh and explicit archive before another operation.

Approval history offers a separate ordinary **Connect** using a currently visible Login matching
the original Host and exact SSH username. The native connection preparation checks that tuple
again, then follows ordinary current certificate authorization, Host-key review, SSH and SFTP.
Approval never connects automatically and does not serve as a current access permit. Personal
assets, other teams and another Account opening cannot supply an intent's missing context.

## Inventory (roadmap C3)

Contract: `web/app/src/inventory/api.ts` (`InventoryApi`). Screens: `inventory/home.tsx` (sidebar, list, details; the logins, keys, and routes editors open beside the sidebar, which stays), `inventory/host-details.tsx`, `inventory/add-host.tsx`.

| Operation | What the core does |
| --- | --- |
| `areas()` | Which sidebar sources exist (`01-product-definition.md` §7.6): `favorites` when any host is a favorite, `recent` when the session history names a host, `groups` when any group exists, `keys` when a credential has been promoted by reuse or inspection, and `routes` when a route exists. Implicit tier-0 credentials do not make Keys visible. |
| `groups()` | Every group with its parent and host count. |
| `hosts(source, query)` | Hosts in the source matching a name, address, login name, username or tag. An explicit `user@host:port` query matches the username and port. The result carries the eligible login identifiers and route metadata, with the default first when it is eligible. A username or login-label match narrows the eligible set. |
| `parseQuickConnect(text)` | Parses a literal host or `ssh [-p PORT] [USER@]HOST` into the Add Host fields. Unknown options, trailing arguments and control characters are refused. The result is a preview of the fields before any save or connection. |
| `recentSessions()` | The newest device-local session history entries, with the current Host label and login metadata. Entries whose Host or Login was deleted are omitted; no credential, scrollback, or live connection data is returned. Timestamps are decimal Unix-millisecond strings at the IPC boundary. |
| `openSession(profileId, kind)` | Records an open event after a real connection owner has accepted a transport; the login must still exist. It does not open a socket. The result is the same redacted session DTO shown by `recentSessions()`. |
| `closeSession(id, outcome)` | Records `closed` or `failed` from the connection owner. A missing or already-ended session is rejected, and a failed write leaves history unchanged. |
| `reconnectSession(id)` | Resolves an ended terminal history entry to its current Host and Login, which the screen passes to the normal Connect flow. Active sessions, unsupported session kinds, and deleted logins are rejected. Lookup creates no history row. |
| `forgetSession(id)` | Deletes one ended device-local history row and its saved scrollback. Active sessions cannot be forgotten; orphaned rows can still be cleaned up by identifier. |
| `savedOutput(id)` | Explicitly reads a retained terminal snapshot and its current Login metadata, without network access, history creation, or a credential lookup. `hasSavedOutput` in Recent is availability metadata only; retention and local read errors are handled when viewing. |
| `host(id)` | The host with every login, `null` when it no longer exists. Inspecting a host promotes its implicit login; inspecting a private-key login also promotes that key credential. Password and agent credentials remain implicit. A key credential carries its public key. |
| `addHost(host)` | Creates the host, one implicit login, and an implicit credential, with a direct route, as one change (§7.6 tier 0). `name` defaults to the address and `port` to 22. Password and pasted keys are stored as shared-binding credentials; a key file is read and stored the same way; `generateKey` creates a fresh software Ed25519 key in Rust and stores its private/public halves in the same transaction without a reuse scan; `agent` creates an agent credential. Only the generated public key and redacted metadata return to the frontend. The selected host offers Copy public key for manual installation in the remote user's `~/.ssh/authorized_keys`; clipboard failures allow a separate retry. No connection or remote modification occurs on creation. Reusing an imported private key on a second host reuses and promotes that credential in the same transaction; the reuse search is bounded at 4,096 private-key credentials and returns a clear error beyond that limit. Each `AddHostError` names the field it belongs to; nothing is saved on error. |
| `setFavorite(id, favorite)` | Sets the favorite field. |
| `deleteHost(id)` | Deletes the host, its logins, and unnamed credentials no other login uses, and returns a token. |
| `undoDelete(token)` | Restores everything that deletion removed, for as long as the store keeps the tombstones. |
| `chooseKeyFile()` | Opens the system file picker starting in `~/.ssh`, returns the path or `null`. |
| `chooseOpenSshConfig()` | Opens a native picker for an OpenSSH config file, starting in `~/.ssh`; returns the path or `null` when canceled. The empty Hosts view and Settings > Data use the same reviewed import. |
| `previewOpenSshConfig(path, choices?)` | Reads the config and supported included sources, returning source and inventory revisions, file count, create/update/unchanged entries, ordered Jump or literal Command routes, identity choices, trust counts, skipped hosts, and unsupported directives with source paths and lines. Rust supplies the redacted eligible credential list. An identity selection sends the complete choice list for a fresh preview; the interface cannot confirm a stale or unresolved preview. No store or source file is changed. |
| `importOpenSshConfig(preview)` | Revalidates the exact preview, source and inventory revisions, and selected credentials, then writes all included entries in one store transaction. It works with an existing inventory and uses a source ledger for repeat imports. It returns hosts, created/updated/unchanged counts, trust counts, and the complete skip report; an expected refusal writes nothing. The source files are never modified. |
| `previewOpenSshExport(choices?)` | Reviews the complete Local or Personal profile inventory, independent of the current host filter. Returns a revision, the complete external identity choices, concrete OpenSSH aliases with effective endpoints/authentication/routes, every skipped Host or Login with its reason, and the ordinary trusted-key count. It performs no export write and returns no secret material or generated file contents. |
| `exportOpenSshConfig(preview, locale)` | Opens a native parent-directory picker; cancellation returns `null` and preserves the review. Rust revalidates the exact preview before creating an exclusively owned `scoplen-openssh-<timestamp>` child with `config`, `known_hosts`, and any required agent public-key files. Existing destinations are refused. Returns the directory, Host-block count and file count, or a typed error; a retained partial directory is explicitly identified on write failure. |
| `generatedOpenSshStatus()` / `generatedOpenSshPreview(choices?)` | Review the exact Local or Personal Include and current compatibility. Refresh checks the current path and scope and updates the active state. |
| `generatedOpenSshGenerate(previewId)` / `generatedOpenSshClear(previewId)` | Consume the reviewed target once. Clear requires separate confirmation. If the helper is publishing or the wrapper changed, both actions require a fresh review. |
| `onChange(listener)` | Calls the listener after any inventory change; built on the `storeChanged` event (`ipc/store-events.ts`). |

The independent object editor uses the same `InventoryApi` boundary for the
objects that tier-0 creates implicitly:

| Operation | What the core does |
| --- | --- |
| `accessProfiles()` / `createAccessProfile()` / `updateAccessProfile()` / `deleteAccessProfile()` / `restoreOrphanedHost()` / `restoreOrphanedObject()` | Lists and edits AccessProfiles with host, Credential, Route, and saved Forward references validated before a write. `forwards` is a complete replacement list; duplicate identifiers are removed, and every referenced Forward must be live before the profile write begins. A profile whose Host, Credential, Route, or Forward was tombstoned on another device is shown as an orphan; the user can restore the missing object or delete the profile. Updating a default changes the Host default in the same store transaction; deleting the default or a profile referenced by a Forward, Workspace session, or jump Route is refused. |
| `forwards()` | Lists live saved Forward objects as redacted tunnel choices (`id`, `name`, direction, and optional default profile) for the AccessProfile editor. |
| `credentials()` / `createCredential()` / `updateCredential()` / `deleteCredential()` | Lists and edits Credentials with kind and binding validation. Shared password and private-key material is accepted only on writes and is stored through the encrypted secret path; device-bound password material is accepted through the write-only `deviceSecret` input and stays in this device's encrypted store. A device-bound key with `device` binding generates a P-256 identity in the platform keystore, stores only an opaque `device-keystore-v1:<credential-id>` handle in the device-local table, and records this device's OpenSSH public key in the credential's `devices` map. The handle is resolved only when a connection signer needs it and the private scalar is held in zeroizing process memory. Hardware-bound credentials carry no pasted secret and are resolved by their platform provider; `SecurityKey` currently fails closed with a capability error until FIDO2/WebAuthn support exists. Read DTOs expose only the redacted `hasSecret` flag and the device public key. A credential referenced by a profile or proxy route cannot be deleted. |
| `routes()` / `createRoute()` / `updateRoute()` / `deleteRoute()` | Lists and edits reusable local Routes, validating jump profile references, proxy endpoint shapes, and paired proxy usernames and password Credential references. The editor offers only password credentials and explains that the proxy receives authentication over plain TCP. Clearing authentication clears both Route fields. Routes with a missing jump profile or proxy credential are shown as orphaned and can be restored or deleted. Managed routes are display-only on the device, and routes referenced by a profile cannot be deleted. |

These operations return `ObjectEditError` on validation, reference, or
in-use failures. The error reference is diagnostic text and never contains
credential material. Independent object DTOs carry only redacted credential
labels and usage counts; secrets never cross the IPC boundary.

A saved Agent Credential connects only when its Public key field contains the
exact raw OpenSSH public key loaded in the system agent. The existing Login
credential selector assigns it to a host. Missing or malformed public keys are
reported before dialing; the Connect flow keeps its normal host-key
review and reports missing identities, agent signing failures, and timeouts in
the existing session error surface. It never prompts for a password fallback.
Pageant discovery remains unavailable. Local and Personal Login editors allow
Agent forwarding only with an explicitly selected Agent Credential containing its
exact public key. The default is off; the editor explains the target's signing
capability. An existing unsupported on-value can be cleared before saving. Team
Login editors show the capability as unavailable and can clear an existing flag.
Only the target Login opts in; Jump-hop flags do not authorize the target.

Each connection captures the saved selection. After ordinary authentication, Rust
owns the existing bounded incoming-channel receiver independently of the parent
connection. It accepts Agent channels only, exposes one public identity and refuses
management, extensions and signatures for any other key. The forwarding request's
reply is consumed before PTY, shell or command requests. Refusal or timeout fails
setup clearly. Forwarding ends on the exact attempt's cancellation; receiver closure
alone does not imply network loss. Terminal, Files and attached Local/Remote/Dynamic
tunnels retain their existing connection ownership and APIs.

Connection details in a terminal lists each verified hop, fingerprint, trust method, source
device, and recorded confirmation time. A Personal key confirmed manually or imported on
another active enrolled device needs no additional prompt. A known revoked source instead
opens Confirm this host key again before SSH authentication; an unknown source shows no
unverified name or timestamp. A same-key confirmation on another active device remains usable.
These decisions use locally verified signed device statements and work offline. Fresh attempts
clear the previous connection details, and stale transport events cannot restore them.

Saved ProxyCommand Routes use the existing Route editor and Login selector. At Connect,
Rust parses quotes and expands only `%h`, `%p`, `%r`, and `%%` as literal arguments;
it rejects malformed or oversized commands before process creation, SSH-agent access, or private-key decryption.
The local program carries the target SSH stream without an implicit shell. The existing
host-key and one-time passphrase prompts remain bound to that retained connection.
Timeout, helper failure, and cancellation use the existing session failure surface;
closing or reconnecting releases the previous helper before preparing a new attempt.

Every operation that can fail returns `Outcome`; a `Failure` carries a reference for support, free of secrets.

OpenSSH import is available in Settings > Data > Import and export for both empty and
existing inventories. Migration actions are absent from the host-list toolbar and empty state.
Every entry shows its effective endpoint, source location, planned action, route,
identity, and trusted-key count. The user can select a discovered identity file
or a credential admitted by the Rust connection preflight. Unresolved identities
block confirmation; unavailable choices and source or inventory changes require
a refreshed review. A successful import shows the created, updated, unchanged,
trusted-key, and skipped counts without opening a connection. Re-import preserves
the source-to-object association and selected identity rather than duplicating
hosts. The complete skipped/unsupported report remains visible before import;
the native supported subset and the remaining migration acceptance are tracked
in roadmap C10.

For aliases still listed in a repeated import, the update refreshes that source's
imported trust records and removes records absent, conflicting, or revoked in the
current source. Manually added trust is retained. Removing an entire alias from
the source does not delete its previously imported Host, identity, or trust.

Standard OpenSSH export is offered in the same Settings section, independent of the
current host filter. Its review states the full-profile scope and lists every included Login
and every skipped entry. A software-key Login needs an existing matching source
file selected through the native picker; Rust validates it and returns a fresh
preview. This path is referenced rather than copied. Password Logins prompt in
external OpenSSH, and agent Logins need their exact key already loaded; only
agent public keys are written. Neither passwords nor private keys are exported.
An empty preview still shows the complete report but cannot be saved. Native
picker cancellation retains the review; changed inventory or key sources require
refresh before saving. Success retains the report and shows the actual directory,
counts, config path and a command example using an exported alias. On Windows the
result displays ordinary drive or UNC paths with native separators. Run `ssh -F config`
inside the export folder to avoid ProxyJump splitting paths containing spaces.
Feedback receives focus so it remains visible above a
long report. An unreadable save response directs the user to inspect the chosen
parent directory before another explicit export. This standard export does not implement
the separate encrypted Scoplen export, generated-config management, or helper
subcommands tracked in roadmap C10.

Session lifecycle commands emit `sessionChanged` after a successful open, close, or
forget operation so the Recent view reloads without polling. The event carries only
the profile generation, session identifier and transition. The connection owner records accepted SSH
attempts and their closed or failed outcomes; terminal output and credentials stay
outside history DTOs. Recent's **Go to terminal** shows the destination tab and pane
for an open row owned by a connected terminal in this window. It focuses that pane
without a second connection or input. **View output** opens a saved snapshot offline
and read-only, including after restart. **Reconnect** starts the normal Connect flow
for the current saved Login. Leaving Recent discards pending lookup results.

`sessionSaveOutput(sessionId, transportId, sequence, snapshot)` checkpoints only rendered state
owned by the exact open store, logical session and current attempt. Rust rejects stale or
out-of-order writes, forgotten/pruned rows, invalid grids and snapshots above 1 MiB, preserving
the previous valid snapshot. Aggregate retention is 64 MiB. The terminal serializes only after
renderer writes drain. Checkpoints run every five seconds; orderly close stops the transport,
drains its final output, and awaits a final checkpoint before unmounting. An oversized
snapshot shows the 1 MiB limit and asks the user to copy needed lines. A failed
background save leaves the live terminal available. **Close without saving** appears
only after a failed close and clears on a successful save or a new connection.
Restoring suppresses
terminal replies, keyboard/paste and broadcast input. Window close and ordinary application
quit use this same flow before native geometry saving and background shutdown.
Each close request checks a pane once, even if saving causes its handler to
be registered again. A pane opened while another saves must also finish its
checkpoint. A failed request leaves the window open and a retry checks all
current panes again.
Explicit discard closes the logical session through unmount cancellation without repeating
a failed transport drain or checkpoint.
The window capability includes `allow-close` for requesting that flow and `allow-destroy`
for Tauri's `onCloseRequested` wrapper, which destroys the window after the checked
close request is allowed.

The session header also offers Reconnect after the current connection closes or
fails. It stays disabled until that attempt finishes cleanup. The same terminal
element keeps its displayed scrollback while a new transport identifier runs the
normal host-key review, current saved-credential lookup, and one-time passphrase
prompt. Each accepted attempt records its own history lifecycle. Old ready,
output, input-error, and trust results cannot update the replacement connection;
closing the tab cancels the whole logical session. Reconnect retains the open tab's
display; use Recent's View output to reopen a closed tab's saved snapshot.

Rust owns automatic retries after a previously ready terminal suffers a typed
network failure: 1/2/4/8/16-second delays, at most five attempts, and a budget reset
only after thirty continuous seconds ready or a manual Reconnect. First failures,
normal exits, authentication/configuration errors, and renderer failures do not
retry. The interface renders `retrying` events and sends intents; it has no retry
timer. Stop reconnecting cancels backoff or preparation, while closing a tab
destroys the session. Each reconnect starts a new remote shell, keeps displayed
output, and discards queued old input.

The renderer first calls `sessionReserveTransport(sessionId, pty)` and waits for
its acknowledgment before `sessionConnect`. If the tab closes before that
acknowledgment, it closes the reservation once acknowledged and never connects.
`sessionCloseTransport` removes unclaimed reservations and cancels the logical
session, including timers, prompts, and transports. `sessionRetryTransport` starts
a fresh manual budget after a `closed` or `failed` event. `sessionStopReconnecting`
and `sessionFailTransport` cancel an attempt; the interface waits for its terminal
state event before permitting a retry. If the manager invocation itself fails,
the interface reserves a fresh logical identifier while retaining the terminal.

`sessionConnect` receives one ordered `Channel<SessionEvent | ArrayBuffer>`.
State events and raw output share the channel so a new attempt's `starting` event
precedes its output. `ready` pairs the current `transportId` with its device-local
`historyId`. The shell matches this identifier to an open terminal row and rechecks
the live transport at activation. A new attempt, closing pane or profile change
invalidates the destination. No pane or transport handle enters session history.
Each binary frame begins with that attempt's sixteen-byte
UUID, which is stripped before the terminal receives the bytes. Input and resize
intents carry the same attempt identifier; stale frames and queued input cannot
reach a replacement transport. The terminal source stays subscribed across
normal closed/failed states and reconnects. Rust resolves the whole
saved route before dialing, rejecting repeated Login/Host identifiers, target
loops, missing references, unsupported credentials, and any jump Login whose
own route is not Direct. It emits per-hop progress, trust, and one-time
passphrase prompts, each identifying the Host, Login, username, endpoint, and
position. Trust review retains the same unauthenticated SSH connection; its
first negotiated key is pinned for all rekeys. Before agent access, private-key
decryption, or remote authentication, Rust requires exact saved trust or
explicit acceptance of that connection's key.

Add Host and each Login in Edit Host offer Interactive (OTP/PAM). Saving creates a
kind-8, binding-None descriptor and explicitly references it from that Login; editing
Host metadata and these Login choices commits atomically. The Credential editor can
also create or convert this descriptor, clearing all previous authentication material.
Other saved credential choices retain their meaning. Any usable local credential
does not implicitly select Interactive. Reconnect and Direct Jump hops resolve each
saved Login independently.

`sessionRespond(sessionId, transportId, promptId, intent)` accepts only the current,
correctly typed, one-use prompt. Trust intents contain no renderer-supplied
host or key. Passphrase intents are write-only, clear the input before sending,
and never enter React state; wrong local decryption requests a fresh prompt on
the same reviewed connection. Every encrypted hop has its own prompt. Stale,
duplicate, canceled, and cross-attempt replies fail. Canceling a prompt or
closing the tab cancels preparation, with reverse cleanup of the entire chain.
Delayed IPC acknowledgments cannot replace a newer hop's prompt. Background
sessions retain their pending prompts without opening a portal over the active
tab. Selecting that tab shows its prompt; hiding it clears any unsubmitted
passphrase or challenge fields. The tab's host mark indicates that attention is needed.

Interactive dialogs have a fixed localized title and trusted hop identity, with literal
server name, instructions and ordered prompts shown separately. Echo-true controls show
text and echo-false controls hide it. Both use uncontrolled DOM values, clear immediately
on submit, hide, replacement, cancellation or unmount, and send only ordered answers.
Empty answers are permitted; zero-prompt rounds require Continue and send an empty vector.
Rust enforces shared answer bounds and prompt count, a 120-second challenge deadline and
a 300-second absolute authentication budget per trusted hop, including key-passphrase
waiting. Wrong, overdue, duplicate and old-transport replies are refused. Answers never
enter React state, history, terminal output, saved objects or reconnect state. An accepted
password/key/agent factor continues into Interactive only through a typed partial-success
rejection advertising that method; ordinary rejection never selects a fallback.

## Terminal panes and saved workspaces

**Split right** and **Split below** open an independent ordinary SSH session for
the selected pane's Login. Each pane retains its own input, output, connection
prompts and Files view. Selecting a pane, **Previous pane** and **Next pane** move
actual terminal input focus; previous/next wraps in tree order within the current
tab. Only the selected pane can show a connection prompt or open Snippets; its
target selector can include other ready panes.
Splitting is unavailable for saved output and at the eight-pane or three-level
limit. Equal halves scroll inside a window too small for the pane minimums.

Closing a pane waits for its output checkpoint before collapsing its branch.
Closing the tab applies that flow to every pane. Failed checkpoints keep their
panes visible for retry or explicit **Close without saving**; a failed whole-tab
close focuses the first retained failure. Sibling terminals stay mounted and
connected during these changes and while another tab or Settings is shown.

**Workspaces** in the tab bar opens the saved-definition dialog from Hosts or a
terminal. Save captures every terminal tab's complete tree, remembered focused
pane, Files panel state and selected directory, and the active tab or Hosts selection.
Saved Local/Remote/Dynamic tunnels are selected explicitly with their Logins; tunnel-only
definitions are allowed. Save requires a name and at least one terminal or selected
tunnel, and refuses the complete save if any pane contains saved output or team intent.
The dialog separates available definitions from unavailable ones, explains fixed
failure categories, offers Refresh after a failure and confirms Delete.
**Review layout** projects the saved panes and tunnels without dispatching anything.

| Generated command | What the core does |
| --- | --- |
| `workspacesCreate(input)` | Validates complete trees, Files paths and selected tunnel/Login dependencies, then creates one new local version-four Workspace. Every terminal supplies explicit Closed or Open Files intent. It stores no output, commands, authentication answers or connection state. |
| `workspacesList()` | Lists current-profile definitions and their availability without reserving or connecting sessions. Unsupported definitions remain visible and deletable. |
| `workspacesOpen(id)` | Validates the complete saved definition and returns fresh runtime identities, current Login labels, initial Files directories and ordered saved-tunnel intents. Review layout displays that projection. Only a successful explicit Open appends the new trees through the normal connection owner, preserving existing tabs and runs. |
| `workspacesDelete(id)` | Tombstones the selected definition after ownership checks, including definitions this build cannot open. It does not close live sessions. |

Loading the dialog, startup and unlock never connect automatically. Open starts
fresh shells with current trust and authentication; it does not replay commands
or restore remote processes or transfer jobs. Opening a terminal tab gives input focus to
its saved pane. Open Files panels list the saved opaque directory bytes only after their
terminal is ready, on that same SSH connection. An unfocused restored panel reads its
initial transfer queue once so it can list the directory without background polling.
Listing errors keep their directory selected with Try again, explicit Home and Close files.
Reconnect retains the ordinary closed-panel behavior. Selected tunnels start through
the existing Tunnels owner with per-start results. Retained versions one through three
appear unavailable without conversion. The roadmap tracks platform acceptance
separately for terminal panes, Files and tunnels.

Choosing **Open another session** from a tab menu creates a new connection
and gives its terminal keyboard focus. Trust and authentication prompts
still take precedence. Existing panes and their output stay open.

## Command snippets

A connected terminal exposes **Snippets** in its header. The dialog lists saved snippets
and supports adding, editing and deleting their name, single-line command template,
Text/Integer/Choice variables, defaults, tags and folder. Rust owns validation and
literal one-pass substitution through the generated `snippets*` commands. The editor
does not automatically quote values for a shell. Existing Secret definitions have a
redacted, read-only view and cannot be prepared or changed here.

**Use snippet** opens the variable form and a target selector containing existing ready
ordinary terminals in this Account, across all tabs. Only the current pane is selected
initially. Each checkbox shows its Host/Login and tab/pane location, distinguishing
repeated connections. Saved output and non-ready panes are omitted. The selection
must contain one to 64 distinct connections; selecting a target starts no connection.

**Review command** displays the complete Rust preparation and ordered target list.
**Change command or targets** returns to the form and requires a new review.
**Send command** for one target, or **Send to selected terminals** for several, sends
exactly that preview followed by one CR to each captured transport in displayed order,
with only one input invocation pending at a time. The user must first leave every
selected terminal at the intended empty shell prompt. The client does not clear a line
or infer the foreground program.

Switching tabs or Accounts, replacing or closing the originating connection, or closing
the dialog invalidates its preview and stops starting further sends. Input already
dispatched cannot be withdrawn. Other captured targets that become unavailable are
skipped without sending to a replacement; confirmed surviving targets continue.
The transient result list shows **Sent to terminal** only for local queue acceptance,
**Not sent** for a connection known to be unavailable before invocation, and
**Result unknown** when an invoked send fails or loses its result. Inspect the terminal
before a new explicit preparation. The client collects no remote exit result and never
retries input automatically. **Return to terminal** gives keyboard focus to the
originating pane if it is still selected and its connection is current. This also
applies after sending to several terminals. Escape returns focus to the **Snippets**
button. Neither action sends input.

## Connecting a contract

1. Add the commands in `src-tauri` with `#[specta::specta]` and run `pnpm bindings`.
2. Write `web/app/src/inventory/core-api.ts`: an `InventoryApi` that calls the generated `commands`, mapping their results to the contract's types where they differ.
3. In `web/app/src/app.tsx`, once the local data is open, render `Frame` with `HostsHome` inside an `InventoryContext.Provider` holding that API. The about text moves into Settings.
4. The screen tests (`web/app/test/hosts.test.tsx`) run against the gallery's sample inventory and describe the expected behavior; add tests for the adapter itself.

A contract change is made in `api.ts`, its screens, and this page together.
