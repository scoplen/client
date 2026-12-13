# Terminal package architecture

## Purpose

`@scoplen/terminal` is a reusable view and interaction boundary. It is
session-agnostic: the package accepts bytes from a caller-owned source and
returns input bytes to caller-owned sinks. It never opens sockets, reads client
state, stores credentials, or performs cryptography.

## Data flow

```text
caller source (Uint8Array)
        │
        ▼
ScoplenTerminalElement ── xterm.js core + SearchAddon ── WebGL2 or DOM
        │                         │
        │                         └─ bounded xterm scrollback/profile
        │
        ├─ terminal-output event (copied bytes)
        ├─ primary sink (serialized writes)
        └─ optional broadcast sink (secondary, failure-isolated writes)
```

The element also keeps a byte-level output cap for observability and fallback
rendering. xterm.js owns terminal parsing, ANSI state, cursor, selection, and
scrollback rows. The byte cap is independent of the xterm row cap so a caller
can bound transport memory even when a profile keeps a larger scrollback.

xterm 6 exposes the cursor row relative to the page. To answer VT100 DSR 6 in
origin mode, the element observes the scrolling margins through xterm's parser
API and reports the row relative to the active buffer's top margin. The reply
uses xterm's input path. Buffer changes, resize, scrollback changes and resets
follow xterm's margin lifetime.

## Lifecycle

1. `connectedCallback` creates xterm.js, registers and selects the Unicode 15
   codepoint provider before opening the renderer, loads the search addon, installs input
   and IME listeners, and subscribes to the source.
2. Source chunks are copied, emitted as `terminal-output`, retained under the
   byte cap, and written to xterm.js.
3. xterm `onData` and `onBinary` input is converted to `Uint8Array` and enters
   the same bounded, serialized sink path as `send()`.
4. `disconnectedCallback` aborts and unsubscribes the source, disposes xterm.js,
   and advances a generation counter. Queued writes observe that generation and
   fail with `TerminalDisconnectedError` before touching a sink.
5. Reconnecting creates a fresh renderer and replays the bounded byte history;
   the package does not claim durable session serialization.

The React binding assigns `source` only when the source identity changes. Profile,
theme, sink, and limit updates preserve an existing subscription, so rendering a
new profile object cannot restart a caller-owned transport.

The component and xterm share one external shadow stylesheet. Its load
handler repeats the fit because the host may already have been measured
before its height rules applied. xterm's own runtime style elements in
`Viewport` and `DomRenderer` still need a compatible approach before the
native Console can adopt the package under its existing policy.

The static snapshot preview has no renderer lifecycle. It validates the same
versioned size and byte bounds as restore, writes once to a detached xterm
parser with input and scrollback disabled, reads the active buffer and disposes
the parser. It never calls `open`. Adjacent cells with matching attributes share
a span. The renderer assigns cell text through `textContent` and sets individual
CSS properties from numeric cell data and a fixed palette. No snapshot text is
parsed as HTML, CSS, a URL or an input command. The desktop Recent view owns
the scroll container and drops stale results when the dialog or row closes.

The WebGL2 addon loads after xterm opens. Failed allocation or unrecovered
context loss disposes the addon, returning to xterm's DOM renderer without
replacing the terminal. In DOM mode a row observer adjusts the widths of spans
containing soft hyphens or zero-width joiners after content and selection
redraws. The observer uses xterm 6's row and span structure. Recheck it on
xterm upgrades along with WebGL context loss, grid fitting and screen readers.

If xterm.js cannot initialize, the element switches to a `pre` text fallback,
emits a `renderer` error, and keeps the same binary source/sink and accessibility
surface. This fallback is for host capability failures; it is not a terminal
emulator and does not claim full-screen program compatibility.

## Interaction boundaries

- **Profiles:** `TerminalProfile` is the small stable subset of xterm options
  that affects user-visible terminal appearance and scrollback.
- **Search:** `SearchAddon` searches xterm's retained rows. The byte preview is
  used only as a capability fallback.
- **Clipboard:** read/write operations are injected or use `navigator.clipboard`.
  Permission errors return `false` and emit a typed `clipboard` error.
  Pending paste reads retain their renderer lifecycle, source subscription,
  clipboard provider, review policy, input-sink assignment and broadcast
  generation. The element discards stale results and errors even after the
  original provider or review callback is assigned again. xterm's public
  paste operation supplies line-ending normalization and bracketed-paste framing
  through the existing bounded input queue. The paste promise retains that
  write's result instead of claiming success before the primary sink accepts it.
  The size query counts a CRLF pair as one byte and adds twelve bytes when
  bracketed paste is active. The fallback measures the unmodified UTF-8 text.
  Empty input skips the review and write. An emptied review cancels the write.
- **IME:** composition events outside xterm.js' helper textarea pass through a
  DOM-free `TerminalImeCompositionBridge`. Candidate updates are discarded;
  only non-empty `compositionend` data reaches the sink. Cancellation, blur,
- **Broadcast:** enabling requires an explicit confirmation callback. A
  and disconnection clear the pending composition. Changes to the source,
  input or broadcast targets, broadcast mode and read-only state cancel
  both input paths. xterm 6 reads the helper textarea in a deferred task
  after composition ends. Track this pending read separately from an active
  composition because the next character can already be in progress.
  Clear cancelled commits before xterm reads them, including its synchronous
  flush before a non-composition key. End any active pre-edit before renderer
  disposal to prevent late composition redraws. Recheck these event timings
  on xterm upgrades.
  secondary caller-owned sink receives copies of primary input and cannot make
  the primary write fail. The visible status indicator and events make the mode
  legible to keyboard and screen-reader users. Each input frame captures its
  broadcast sink and mode generation; a changed assignment discards the pending
  secondary copy without redirecting it or cancelling the primary write.
- **Tabs and splits:** `TerminalWorkspace` stores only layout metadata. It does
  not create, close, or reconnect sessions; callers bind terminal elements and
  transports to pane IDs. Complete per-tab trees and remembered focus are isolated
  snapshot data. Pane close collapses its parent and selects the preceding surviving
  leaf; restoring a tab validates binary shape and globally unique pane identities.
  Callers retain stable DOM parents and explicitly move actual input with `focusInput()`.

## Capability boundaries

Inline image protocols and cross-platform IME verification remain open.
The live `vttest` gate covers VT100 Device Status Reports, all six screens
of the cursor-movement menu with 80- and 132-column modes, and the custom
tab-stop page of the screen-features menu. At both widths, the VT102 menu
checks line insertion and deletion within margins, character insertion and
deletion, and insert mode. The terminal uses
xterm's DECCOLM implementation. A grid wider than the pane scrolls inside the
element. Cursor reports use the active origin and clamp xterm's pending-wrap
position to the last visible column. The esctest2 gate covers both report forms,
the right margin, and DEC and SCO saved cursors across the main and alternate
screens. xterm exposes the active application keypad mode. The element encodes
unmodified keypad Enter and operator keys in that mode and passes the result
through xterm's input path. The window report for the text area's rows and
columns uses xterm's current grid. Other window reports remain disabled. The
remaining upstream conformance cases are open C4 outcomes.

Unicode widths come from checked-in Unicode 15.0.0 UCD intervals with no additional
runtime dependency. The provider preserves
xterm's ordinary combining-cell policy and narrow ambiguous characters; it does
not enable grapheme-cluster width changes. The generator pins both official source
checksums, and offline full-codepoint and public-package rendering-state regressions
cover the tables and integration. Source provenance, licensing and regeneration
instructions are in the package README.

Serialization uses xterm's serialize addon after a write-barrier callback, preserving rendered
state. The element removes the two zero-distance cursor moves in the addon's
empty-row wrap sequence. ANSI treats zero as one, which would leave a dash
in the first column on restore. Snapshots include version, grid
dimensions and ANSI state, with a 1 MiB encoded UTF-8 bound. Restore validates before mutation,
requires an offline source/sink, suppresses input and parser replies across its asynchronous
write barrier, and fits only after restoring the saved grid. Disconnect cancels pending barriers.
The optional `readOnly` property keeps all input disabled after restore. Persistence and
authorization are outside this framework-independent package.
