# @scoplen/terminal

`@scoplen/terminal` is the session-agnostic terminal component used by the
Scoplen desktop workspace. Callers own the binary source,
sink and transport. Tauri, IPC, client storage and network authentication stay
in the calling application.

The package uses xterm.js with WebGL2 or DOM rendering, bounded output
retention and scrollback, search, copy and paste,
profiles, Unicode 15 character widths, rendered-state serialization, accessible
fallback rendering, explicitly confirmed broadcast input, and a DOM-free IME
composition bridge. `TerminalWorkspace` provides tabs and split-pane layout state
independently of the connection.

The package build combines xterm's CSS with the component's host and fallback
styles in `dist/xterm.css`. Each custom element loads that stylesheet inside its
shadow root and fits its grid again when the styles arrive. Build the package
before bundling a workspace app. Keep the stylesheet as a same-origin asset
under a strict Content Security Policy. xterm 6 creates dynamic styles
for its scrollbars and DOM renderer. For a static view, use the screen
preview described under [Serialization](#serialization).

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
respectively. The package includes the generated tables for offline use.

## Renderers

The element uses xterm's WebGL2 renderer when the browser can allocate a
context. If WebGL2 is unavailable or xterm reports an unrecovered context
loss, the same terminal switches to DOM rendering. Its connection, screen,
scrollback and input remain active. Both renderers use the same Unicode 15
width provider and xterm accessibility tree.

If xterm itself cannot initialize, the element keeps the bounded text preview,
reports a `renderer` error, and remains keyboard and screen-reader addressable.

The terminal does not support SIXEL or iTerm2 inline images.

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
