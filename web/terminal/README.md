# @scoplen/terminal

`@scoplen/terminal` is the session-agnostic terminal component used by the
Scoplen desktop workspace. K-8 specifies its versioned package for future native
Console terminal and recording playback integration. Callers own the binary source,
sink and transport. Tauri, IPC, client storage and network authentication stay
in the calling application.

The package uses xterm.js with WebGL2 or DOM rendering, bounded output
retention and scrollback, search, copy and paste,
profiles, Unicode 15 character widths, rendered-state serialization, accessible
fallback rendering, explicitly confirmed broadcast input, and a DOM-free IME
composition bridge. `TerminalWorkspace` provides tabs and split-pane layout state
without pretending to create a connection. Recorded OpenSSH sessions cover Vim,
Neovim, tmux, GNU Screen, htop, `less`, Midnight Commander, and terminal Emacs.
Each session checks the return to the original shell.

The package build combines xterm's CSS with the component's host and fallback
styles in `dist/xterm.css`. Each custom element loads that stylesheet inside its
shadow root and fits its grid again when the styles arrive. Build the package
before bundling a workspace app. Keep the stylesheet as a same-origin asset
when testing the Console's Content Security Policy. xterm 6 still creates
dynamic styles for scrollbars and its DOM renderer. The native Console policy
blocks those styles, so interactive Console integration remains open. The
static screen preview described under Serialization avoids those renderers.

## Direct custom element

```ts
import {
  defineTerminalElement,
  type ScoplenTerminalElement,
} from "@scoplen/terminal";

defineTerminalElement();
const terminal = document.querySelector("scoplen-terminal") as ScoplenTerminalElement;

terminal.profile = {
  fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace",
  fontSize: 14,
  scrollback: 2_000,
  cursorStyle: "bar",
};
terminal.source = {
  subscribe(onChunk, { signal }) {
    const stop = transport.onBytes(onChunk);
    signal.addEventListener("abort", stop, { once: true });
    return stop;
  },
};
terminal.sink = {
  async write(bytes) {
    await transport.send(bytes);
  },
};
```

`source` accepts a subscription object, `ReadableStream<Uint8Array>`, or
`AsyncIterable<Uint8Array>`. A subscription returns `unsubscribe()` or a
cleanup function and receives an `AbortSignal`. `sink` accepts a `write`
object, `WritableStream<Uint8Array>`, or a function. `send()` serializes sink
writes and returns a promise; `maxPendingWrites` rejects new input with a
`TerminalBackpressureError` when the sink cannot keep up.

Replacing `sink` cancels input queued for its previous assignment with
`TerminalDisconnectedError`, including when a sink is removed and later reused.
An old write's completion or failure cannot write to the replacement sink or
emit an error into its connection. Assigning the same sink again keeps its
queued input. Output remains available when the source or sink changes.

Replacing or disconnecting a source aborts its subscription. Late chunks,
completion events and failed reads from that subscription are discarded, even
if you assign the same source again. A source can emit during `subscribe()`.
If that first chunk causes a new subscription, the previous cleanup runs
without detaching the replacement.

Each live subscription decodes UTF-8 across chunks before writing text to
xterm.js. This keeps a split multibyte character intact. Malformed UTF-8
renders with replacement characters. A stream or async iterator ending in
a partial character queues its replacement character before `terminal-complete`.
Cancelling a subscription discards its incomplete character. Replay, fallback
search and copy keep those boundaries so two subscriptions cannot combine
their bytes into a character. `getOutput()` and `terminal-output` keep the
original bytes. The element retains the most recent `maxOutputBytes` bytes
(1 MiB by default). `profile.scrollback` controls the
xterm scrollback row limit. Input frames are limited to 64 KiB and pending sink
writes to 32. These limits make a stalled or untrusted transport observable
instead of allowing unbounded memory growth.

The element emits `terminal-output`, `terminal-input`,
`terminal-broadcast-input`, `terminal-broadcast-state`, `terminal-error`, and
`terminal-complete`. Event `detail` values are `Uint8Array`, `boolean`, or a
`TerminalError` according to the event. The element unsubscribes its source,
disposes xterm.js, and rejects queued writes when disconnected. It does not
close a caller-owned sink on disconnect; call `closeSink()` or
`dispose({ closeSink: true })` when that ownership is explicit.

### Search and clipboard

`findNext`, `findPrevious`, and `clearSearch` operate on xterm.js' retained
scrollback. `copySelection`, `copyAll`, and `paste` use the browser clipboard
by default or an injected `terminal.clipboard` implementation. Clipboard
permission or availability failures emit a `TerminalError` with code
`clipboard` and return `false`. A late copy error still returns `false`
but does not display an error in a replacement session.

User selection changes emit `terminal-selection` with the current plain-text
selection, including the empty string when it clears. The React wrapper offers
`onTerminalSelection`. A consumer can offer actions on the selection after an
explicit user gesture.

`terminal-scrollback` reports the number of rendered lines beneath the viewport.
The React wrapper exposes it as `onTerminalScrollback`. A host can surface this
count and call `scrollToBottom()` to return to the live end.

`terminal-bell` and the optional React `onTerminalBell` callback report a bell
recognized by xterm in live output. A BEL byte terminating an OSC string does
not ring. The event has no payload and fires at most once per second per
element. Replay, restoration, read-only mode and superseded sources are silent.
The package emits no sound or input. The host chooses how to display the bell.

With the renderer available, `paste()` uses xterm's active bracketed-paste mode
and normalizes line endings before sending one bounded input frame. The input
byte limit includes any bracketed-paste delimiters. Its promise waits for the
primary sink write and returns `false` if that write fails or its queue is full;
the existing input error is reported once.

`pasteByteLength(text)` measures the current UTF-8 input frame without reading
the clipboard or sending anything. A host can compare it to `maxInputBytes`
while editing and again on approval, since the remote program can toggle
bracketed paste. The actual write still enforces the byte limit. Empty text
from the clipboard or the review returns `false` and sends no delimiters.

A host can set `reviewPaste` for browser paste events and `paste()`. Return the
reviewed text to send, or `null` to cancel. Replacing the callback or the
clipboard provider invalidates pending reads and reviews, even if the original
object is later reinstated.

A clipboard read belongs to its renderer, source subscription, input sink and
broadcast targets. Replacing the source or either sink, changing
broadcast mode, disconnecting, disposing, entering read-only mode, or restoring
offline output invalidates a pending read. Late text and errors are discarded
without affecting a newer connection. Assigning the same sinks or broadcast mode
keeps the request valid. Disconnected, read-only and restoring elements refuse
paste before accessing the clipboard.

Once paste has dispatched its input frame, a broadcast change only discards the
pending secondary copy; the paste result still reflects the primary write.

### IME composition

`TerminalImeCompositionBridge` is a small, DOM-free state machine for hosts
that need to adapt browser or native composition events. `start()` and
`update()` never write candidate text to the terminal sink; `end(data)`
writes only the committed, non-empty final text. `cancel()` and `blur()`
discard a pending composition so a late `compositionend` cannot leak
candidate text after focus changes. The custom element uses this bridge for
events outside xterm.js' helper textarea. xterm handles commits inside the
textarea, including the browser's final text update.

Pending compositions are cancelled when the source subscription, input sink,
broadcast sink or broadcast mode changes. This includes the short delay
between a helper's composition end and xterm reading the final text. Going
read-only, restoring offline output or closing the terminal also cancels
pending text. Start a new composition to send text to the new targets.
The DOM-free bridge can be tested separately. Desktop input methods require
additional platform verification.

### Broadcast input

Broadcast is opt-in and requires a confirmation callback because one keystroke
can affect several sessions. The caller provides a secondary `broadcastSink`:

```ts
terminal.broadcastSink = (bytes) => broadcastTransport.send(bytes);
const enabled = await terminal.setBroadcastInput(true, () => confirm("Send input to every selected session?"));
```

When enabled, the component exposes a visible `Broadcast input on` status
indicator and emits a broadcast event. A failed secondary write is reported
without making the primary session input fail.

While the confirmation is open, changing the source or either sink, entering read-only mode,
restoring a snapshot, disconnecting, disposing, or making another broadcast
request invalidates that confirmation. Its promise returns `false`. A late
approval or failure cannot change a newer request. Keep the element connected
and writable when asking to enable broadcast.

Starting a new source subscription discards queued input for the old session
even when the same sink is reused. It cannot recall an active primary write.
Queued input retains its broadcast targets. Changing the broadcast sink or mode
discards its pending secondary copy without interrupting an already started
primary write. Replacing a target from a broadcast event also prevents that
frame from reaching the replacement. Reassigning the same sink or mode preserves
the copy; old secondary write failures do not report into a new target assignment.

## Tabs and split panes

`TerminalWorkspace` is a pure layout model. It owns tab titles, pane identity,
active-tab state, remembered pane focus, nested horizontal or vertical splits, and subscriptions. It
does not own sessions, credentials, or transports:

```ts
import { TerminalWorkspace } from "@scoplen/terminal";

const workspace = new TerminalWorkspace();
const firstPane = workspace.openTab({ id: "shell", title: "Shell" });
workspace.splitPane(firstPane, "vertical", "pane:logs");
const layout = workspace.snapshot();
```

The client or web console attaches a `scoplen-terminal` element and its
caller-owned source/sink to each pane. A tab owns its own layout; switching tabs
changes `snapshot().layout` without altering another tab's panes. Closing a tab
removes all of its panes; no connection is silently created or destroyed by
this model. `snapshot().layouts` and `focusedPaneIds` project every tab; `layout`
and `activePaneId` project the selected tab, or null after `setActiveTab(null)`.
`restoreTab(tab, tree, focusedPaneId)` appends a complete binary tree with unique
pane identities. `focusPane` and `moveFocus(-1 | 1)` select metadata in depth-first
order, wrapping inside the tab. Call the selected terminal element's `focusInput()`
to move actual keyboard input into its xterm textarea.

After the caller successfully checkpoints and closes a session, `closePane(id)`
removes its leaf and collapses the parent to its sibling. Focus stays on a surviving
pane, choosing the preceding leaf when the selected leaf closes. The last leaf closes
its tab and selects the preceding tab or no tab. Render pane components under a stable
parent and position them from layout metadata; recursively reparenting a custom element
disconnects its source. The new required snapshot fields are a pre-Stable source change;
callers constructing snapshots must supply complete layouts and focus.

## React

```tsx
import { Terminal } from "@scoplen/terminal/react";

<Terminal
  source={source}
  sink={sink}
  profile={{ scrollback: 2_000, cursorBlink: true }}
  broadcastSink={broadcastSink}
  onTerminalOutput={(bytes) => recordOutput(bytes)}
  onTerminalError={(error) => report(error)}
/>;
```

The binding only assigns element properties and subscribes to element events.
It does not know about Tauri or Scoplen client state, and removes its event
listeners when the component unmounts.

An object or callback ref receives the configured terminal after the binding
has assigned the source and sink. Keep callback identity stable across renders.
React handles ref cleanup on replacement or unmount. Development Strict Mode
can repeat setup and cleanup, so keep one-time actions in user event handlers.

## Unicode character widths

Every renderer uses Unicode 15.0.0 codepoint widths, including supplementary CJK
and Unicode 15 emoji. Wide and fullwidth characters occupy two columns;
ambiguous characters occupy one. Nonspacing/enclosing marks (`Mn`, `Me`) and
format characters (`Cf`) occupy zero, except soft hyphen (U+00AD), which keeps
one column. Hangul Jamo U+1160-U+11FF and C0/C1 controls keep xterm's existing
zero-width policy. Zero-width characters join a preceding occupied cell without
changing its width. This is ordinary codepoint mode: ZWJ sequences and variation
selectors do not introduce grapheme-dependent width changes.

The provider uses four generated interval tables and adds no runtime dependency.
Its `charProperties` packing follows the pinned xterm 6 provider API; xterm upgrades
must retain the combining, cursor-report, wrapping and restoration regressions.
Data comes from the official [UnicodeData.txt](https://www.unicode.org/Public/15.0.0/ucd/UnicodeData.txt)
and [EastAsianWidth.txt](https://www.unicode.org/Public/15.0.0/ucd/EastAsianWidth.txt).
Unicode's copyright and permission notice ships in `licenses/UNICODE.txt` under
Unicode-3.0; package source remains Apache-2.0.

To regenerate, download those two versioned files to a local directory and run:

```bash
node web/terminal/scripts/generate-unicode15.mjs /path/to/ucd-15.0.0
node web/terminal/scripts/generate-unicode15.mjs /path/to/ucd-15.0.0 --check
```

The Node-only generator rejects inputs unless their SHA-256 matches
`806e9aed65037197f1ec85e12be6e8cd870fc5608b4de0fffd990f689f376a73`
and `743e7bc435c04ab1a8459710b1c3cad56eedced5b806b4659b6e69b85d0adf2a`,
respectively. Normal build and test commands are offline and use the checked-in
tables. The full-codepoint regression uses an independent dense width reference
derived from those inputs with Python `csv` and `bytearray`; integration tests
consume the built public package through its binary source/sink and snapshot API.

## Renderers

The element uses xterm's WebGL2 renderer when the browser can allocate a
context. If WebGL2 is unavailable or xterm reports an unrecovered context
loss, the same terminal switches to DOM rendering. Its connection, screen,
scrollback and input remain active. Both renderers use the same Unicode 15
width provider and xterm accessibility tree.

If xterm itself cannot initialize, the element keeps the bounded text preview,
reports a `renderer` error, and remains keyboard and screen-reader addressable.

## Current boundaries

The following are deliberately not claimed by this slice:

- SIXEL and iTerm2 image protocols;
- IME behavior verified on every desktop platform;
- the complete `vttest` and `esctest` suites.

## Serialization

`await element.serialize()` returns version 1 rendered state and grid dimensions only after
pending writes are processed. Its encoded JSON representation is limited to 1 MiB. Invalid
dimensions, oversized output or an unavailable renderer reject without producing a snapshot.
When the bound is exceeded, serialization, restoration and preview reject with
`TerminalSnapshotSizeError`, a `TerminalError` with the existing `snapshot` code.
The error contains no terminal data.
`await element.restore(snapshot)` restores the saved grid and state before fitting the current
view. The raw suffix returned by `getOutput()` still respects `maxOutputBytes`, while the renderer
restores the complete bounded snapshot. It requires no source or sink; attaching one during restoration is rejected. Parser
replies and input are discarded until restoration completes. Set `readOnly` (also supported by
the React binding) to keep keyboard, paste and broadcast input disabled for offline viewing.
Transport ownership, encrypted persistence, retention and reconnect consent belong to callers.
This API does not create sessions or restore remote processes or workspace layout.

Use `renderTerminalSnapshot` to display the last visible screen offline.
The returned `pre` is detached. Put it in a scrollable region so the original
row and column counts survive a change of window size.

```ts
import { renderTerminalSnapshot } from "@scoplen/terminal";

const screen = await renderTerminalSnapshot(snapshot);
previewRegion.replaceChildren(screen);
```

The same version, dimensions (1–1,000 per axis) and 1 MiB serialized JSON
limit apply. The preview uses the active buffer, Unicode 15 cell widths,
Scoplen Night defaults, 256 indexed colors, RGB and text emphasis. It hides
concealed characters. Terminal text cannot create markup, launch links,
use the clipboard or write to a transport. The preview has no cursor,
scrollback or search. In the desktop app, use **View output** for those
earlier lines.

## High-volume plain text

The terminal groups bursts of printable ASCII output. A block of at least
4 KiB can join the current batch until xterm drains its queue or the batch
reaches 4 MiB. A small echo, control sequence, source change or snapshot
request flushes the batch. Whole rows are omitted from rendering only when
the remaining text will push them beyond both the visible grid and the
configured scrollback. Raw output events, byte retention and the terminal
accessibility tree remain active.

Short prompts containing a bell, complete ASCII icon and title updates
(OSC 0, 1 and 2), color changes, cursor and status queries or bracketed-paste
mode changes pass through to xterm while keeping the next plain burst eligible
for batching. Other controls, split sequences and non-ASCII text return the
renderer to normal parsing until an empty restoration or a
fresh terminal with no replay. Existing settings, input and output limits
apply on both paths.

Search treats the first retained row as the start of the available text,
including when a longer wrapped line began outside the scrollback limit.

`clearOutput()` clears byte history, search selection and scrollback. It keeps
the current prompt line. Output already queued for rendering cannot bring
back cleared history, and new output follows the prompt normally.

## Development

```bash
pnpm --dir web/terminal typecheck
pnpm --dir web/terminal test
pnpm --dir web/terminal build
```

Typecheck and test commands build the package first so public-package tests work
on a fresh checkout.

### Output batching and search

Run `pnpm --filter @scoplen/terminal test test/output-batch.test.ts` from
the client repository root. The regressions compare a burst to the same
bytes supplied in 256-byte frames. They check snapshots, raw events,
cursor position, search, terminal modes, repeated keyboard input and a
change of subscription.

To compare browser throughput, use a fresh terminal or restore an empty
snapshot at the fitted grid. Set scrollback to 2,000 and leave the default
1 MiB byte history. Supply 64 consecutive 64 KiB frames through a callback
source. Use printable ASCII in one run and 62 printable characters followed
by CRLF per line in another. Append a new line, an 11-character marker and
the cursor query `CSI 6 n`. Measure from the first source call to the sink's
cursor reply at column 12. Time serialization separately and check the
marker, original output event lengths and retained byte count. During the
run, send one probe per animation frame to the primary sink. Record the
slowest frame as well as the transfer rate. A control run can send
`CSI ? 7 h` before timing to explicitly select ordinary wraparound and
exercise the full parser.

Repeat with a short shell prompt containing BEL and with a complete
`OSC 0 ; title BEL` followed by the same prompt without a bell. Before
timing, wait for `serialize()` to drain that prompt. Only the first case
should report a bell. Check the throughput, cursor, probes and retained
bytes for each case.

Use a separate PTY session and browser key events to measure echo latency.
A synthetic source burst cannot establish network or native rendering
latency.

### Recorded sessions

The compatibility tests replay recordings from a 64-column, 8-row OpenSSH PTY
through the public terminal element. The `less` case checks paging with Space
and quitting with `q`. The Vim case replaces the first line, saves with `:wq`,
and reads the edited file from the shell. The tmux case switches panes, sends
input to the active pane, and checks that detaching and reattaching retain
its output. Each case checks that the original shell is still running.

```bash
pnpm --filter @scoplen/terminal test
```

Compare the fixtures with fresh recordings.

```bash
node web/terminal/scripts/record-less.mjs
node web/terminal/scripts/record-vim.mjs
```

Run the tmux test with `SCOPLEN_TEST_RECORD_TMUX=1` to also replay a fresh
OpenSSH recording through the same screen assertions. Tmux can emit different
control sequences when redraws overlap.

```powershell
$env:SCOPLEN_TEST_RECORD_TMUX = "1"
pnpm --filter @scoplen/terminal test test/tmux-compatibility.test.ts
Remove-Item Env:SCOPLEN_TEST_RECORD_TMUX
```

Recording requires Docker with Linux containers and access to the pinned base
image and Alpine package on the first build. The test session uses a temporary
key and connects over loopback inside an isolated container. The Vim fixture
uses a minimal configuration without cursor-position, version, or color probes
and records the terminal's focus report. To update a recording, pass `--write`,
review the fixture diff, and rerun the playback test.

The Neovim case edits the second line, saves the file, and reads the first two
lines back in the original shell. From the client repository root, run:

```bash
node web/terminal/scripts/record-neovim.mjs
pnpm --filter @scoplen/terminal test test/neovim-compatibility.test.ts
```

GNU Screen 5.0.3 opens two shell windows. The recording writes different text
in each, switches with Ctrl+A followed by `p` or `n`, closes each window and checks the
original shell. Run the recorder and playback from the client repository root.

```bash
node web/terminal/scripts/record-screen.mjs
pnpm --filter @scoplen/terminal test test/screen-compatibility.test.ts
```

The Emacs case opens a file with `emacs -nw`, edits and saves the second line,
and reads it back from the original shell. Run the playback from the client
repository root. Set `SCOPLEN_TEST_RECORD_EMACS=1` to check a fresh OpenSSH
recording against the same screens. Emacs can redraw differently between keys.

```bash
pnpm --filter @scoplen/terminal test test/emacs-compatibility.test.ts
```

The Midnight Commander case opens a file in each pane with F3. It checks both
files in the built-in viewer, returns to the panels and exits to the original
shell. Set `SCOPLEN_TEST_RECORD_MC=1` to replay a fresh OpenSSH session. Each
recording carries its own container hostname in the terminal's directory reports.

```bash
pnpm --filter @scoplen/terminal test test/mc-compatibility.test.ts
```

The htop case monitors a single test process. F4 filters it out and Escape
clears the filter. After quitting, the original shell checks that the process
is still running. Set `SCOPLEN_TEST_RECORD_HTOP=1` to replay a fresh OpenSSH
session against the same screens.

```bash
pnpm --filter @scoplen/terminal test test/htop-compatibility.test.ts
```

### VT100 and VT102 terminal compatibility

The live check opens an 80-column, 24-row OpenSSH PTY and selects **Test of
terminal reports → Device Status Report** in upstream `vttest`. The public
terminal element sends its replies back to the running program.

| Request | Expected reply |
| --- | --- |
| Terminal status (DSR 5) | `CSI 0 n` |
| Cursor at row 5, column 1 with page-relative addressing | `CSI 5 ; 1 R` |
| Cursor at row 5, column 1 in a scrolling region starting on page row 4, with origin mode enabled | `CSI 5 ; 1 R` |

Both the standard cursor query (`CSI 6 n`) and the DEC extended query
(`CSI ? 6 n`) use the active origin and the visible screen columns. After a
program fills the last column, the reported cursor stays there until another
character wraps. The DEC reply uses `CSI ? row ; column R`.

Automatic replies go to the requesting primary session only, even when
input broadcast is enabled. This includes Device Status Reports (DSR and
DECDSR), device attributes, window size, mode queries, status strings,
palette and focus reports. Explicitly pasted bytes still follow the input
broadcast setting. A new subscription cancels unfinished control sequences
and resets focus reporting. Replaying retained output, restoring snapshots
and read-only viewing produce no automatic replies. The status reports
describe the emulator without querying local hardware, the keyboard layout
or other sessions.

When an application uses DECSCUSR to change its cursor, the terminal
reports that shape and blink state in response to DECRQSS and DEC mode
12 queries. A resize or profile edit keeps the application's choice.
Setting cursor style zero, a soft reset or a full reset restores the
profile. Invalid cursor styles are ignored.

Applications can switch between 80 and 132 columns with VT100 DECCOLM.
Each switch clears the page, homes the cursor and emits `terminal-resize`.
A program resetting column mode on a pane fitted to another width keeps that width.
Scroll horizontally within a narrow pane to reach the right margin.

The **Test of cursor movements** check compares all 24 rows of each of the
six screens. It checks the border and centered frame at both widths, the
letters at the margins after autowrap and scrolling, cursor controls within
CSI sequences, and coordinates with leading zeros.

The tab-stop page of **Test of screen features** clears the default tab stops,
sets stops at three-column intervals and clears every other one. The check
compares the tab-separated row to the space-separated reference. Both have
markers at columns 7, 13 and every sixth column through 79.

In **Test of VT102 features (Insert/Delete Char/Line)**, line insertion and
deletion clear the scrolling region while preserving the top and bottom rows.
Insert mode pushes a final `B` to the right margin, deleting the inserted
characters leaves `AB`, and inserting blank cells spaces the alphabet like
the reference line. Deleting one more character on each successive row leaves
a stepped right edge. The check compares these single-width pages at 80 and
132 columns. The separate double-width character page still needs verification.

The four arrow keys, F1 through F4 (PF1 through PF4) and the physical keypad
follow the program's keyboard mode whether you Tab into the terminal or call
`focusInput()`. For unmodified keys the sequences follow
[VT100 User Guide, tables 3-6 to 3-8](https://vt100.net/docs/vt100-ug/chapter3.html).

| Keys | ANSI | VT52 |
| --- | --- | --- |
| Up, Down, Right, Left | `ESC [` in normal mode or `ESC O` in application mode, then `A B C D` respectively | `ESC` then `A B C D` |
| PF1 to PF4 | `ESC O` then `P Q R S` | `ESC` then `P Q R S` |
| Application keypad 0 to 9 | `ESC O` then `p` to `y` | `ESC ?` then `p` to `y` |
| Application keypad Enter, comma, minus, decimal | `ESC O` then `M l m n` | `ESC ?` then `M l m n` |

`ESC =` or `CSI ? 66 h` selects application keypad mode. NumLock overrides
it. With NumLock off, a physical keypad key such as 2 retains its application
code even when the browser reports Down. Main-keyboard Enter still sends
carriage return. The ANSI keypad operators `* + / =` send `ESC O` followed
by `j k o X`, respectively. `ESC >` or `CSI ? 66 l` restores numeric mode.

`CSI ? 2 l` selects VT52 keyboard codes. `ESC <`, `CSI ? 2 h` and terminal
reset return to ANSI codes. The display continues to use xterm's ANSI parser.
The live **Keyboard → Cursor Keys** check covers all four directions in three
modes. **Keyboard → Numeric Keypad** checks all 18 keys in both numeric and
application modes under ANSI and VT52.

Run from the client repository root with Docker using Linux containers.
The fixture builds the upstream 20251205 archive with its pinned SHA-256 and
starts the SSH session with a temporary key in a network-isolated container.
[Upstream release archive](https://invisible-island.net/archives/vttest/vttest-20251205.tgz)

```powershell
$env:SCOPLEN_TEST_VTTEST = "1"
pnpm --filter @scoplen/terminal test test/vttest-cursor.test.ts
Remove-Item Env:SCOPLEN_TEST_VTTEST
```

### Main and alternate screen cursors

Applications can request the current text grid with `CSI 18 t`. The reply is
`CSI 8 ; rows ; columns t`. It follows the size of the pane and VT100 column
mode changes.

The OpenSSH fixture runs the DEC and SCO variants of
`test_SaveRestoreCursor_AltVsMain` from the xterm maintainer's esctest2.
Each test saves a different cursor in the main and alternate screens, switches
back to each screen and checks the restored position. The package tests also
check that leaving a full-screen application restores the shell text.
The same SSH run checks the reported cursor column through a pending wrap.
It runs all ten DECDSR cases, covering the DEC extended cursor, printer,
user-defined keys, keyboard, locator status and type, macro space and checksum,
link status and multiple-session configuration. Eight DECRQM cases set, reset
and query insert, newline, cursor keys, column width, origin, wraparound,
cursor visibility and keypad modes. Three DECRQSS cases verify character
protection, scrolling margins and cursor style. The runner requires all
24 cases to pass with broadcast enabled and the secondary sink receiving
no replies.

The test container downloads the unmodified GPL-2.0 upstream tool at the
revision below and verifies its archive SHA-256. Run from the client repository
root with Docker using Linux containers. [Upstream source](https://github.com/ThomasDickey/esctest2/tree/82893b9fcf97cedc5c856d70dc2fbfde8a3bc6bb)

```powershell
$env:SCOPLEN_TEST_ESCTEST = "1"
pnpm --filter @scoplen/terminal test test/esctest-alternate.test.ts
Remove-Item Env:SCOPLEN_TEST_ESCTEST
```
