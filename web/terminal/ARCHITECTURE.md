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
API and reports the row relative to the active buffer's top margin. Buffer
changes, resize, scrollback changes and resets
follow xterm's margin lifetime. The renderer uses the current DECSCUSR
override for cursor shape and blink, while xterm 6 answers queries from
the configured profile. The package observes DECSCUSR through the public
parser and reports an active override until cursor style zero or terminal
reset. Scrollback edits and resizes reset margins alone.

Automatic replies share the bounded primary input queue but bypass the
broadcast event and secondary sink. xterm 6 emits device attributes,
grid size, mode, status string and color replies synchronously on
`onData`. Parser hooks observe those requests before xterm handles them.
The next matching reply, or palette replies until the end of the write,
uses the current reply target. Focus reports use the active DEC focus
mode. The public paste path preserves intentionally pasted control bytes.
Each queued reply retains its
subscription's abort signal. On a source, sink or read-only transition, a
write callback separates the new reply target from previously queued xterm
output. Each new subscription cancels incomplete control sequences with
CAN and resets focus reporting without clearing rendered text. The React
binding applies the sink and input
policy before subscribing, since the first chunk can arrive synchronously.

The same boundary gates xterm's `onBell` event. Only an admitted live
source may emit `terminal-bell`, at most once per second per element.
The terminal parser distinguishes a bell from a BEL-terminated OSC
sequence even when the sequence spans chunks. UI and notification
preferences belong to the host.

## Lifecycle

1. `connectedCallback` creates xterm.js, registers and selects the Unicode 15
   codepoint provider before opening the renderer, loads the search addon, installs input
   and IME listeners, and subscribes to the source.
2. Source chunks are copied, emitted as `terminal-output`, retained under the
   byte cap, and written to xterm.js. Each subscription owns an abort signal.
   Callback delivery, stream reads and iterator results check that signal before
   delivering data or completion to a replacement session.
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

Live output uses a streaming UTF-8 decoder. The byte decoder in xterm 6 treats
a buffered continuation byte of `0x80` as an absent byte on some chunk splits.
Passing complete text to xterm avoids losing valid wide characters. A stream
or iterator reaching EOF flushes the decoder before its completion event.
Cancellation discards pending bytes. If either ends inside a character,
the retained output records the byte offset and reason until those bytes
roll out of the buffer. Reattaching and using fallback display, search or
copy decode each side separately. The raw retention limit and events still
count and expose the original bytes.

The output batcher groups large printable ASCII chunks up to 4 MiB while
waiting for xterm's public write callback. A leading run of single-cell
characters can lose complete grid-width rows without moving the final
cursor. A suffix with enough CRLF records can start at a CRLF because it
establishes its own column. Both calculations retain the complete scrollback,
visible page and two extra rows for initial and pending wraps. Fitting waits
for shortened writes to finish at the grid used in that calculation. A short
ASCII prompt may include complete OSC 0, 1 and 2 sequences ending in BEL
or ST. They change the icon or title while preserving the grid. Unknown
controls and fragmented sequences disable compaction so an active margin,
charset or alternate buffer cannot invalidate these assumptions.

Clearing the visible scrollback also queues a clear after earlier writes so
they cannot restore discarded lines. Both keep xterm's prompt row. The
search addon's line cache normally expires on a cursor move, line feed or
resize. Its view also invalidates cached lines on scroll and parsed writes
because an erase, overwrite or buffer change can leave the cursor in place.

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
- **Search:** `SearchAddon` searches xterm's retained rows. Its read view
  treats row zero as a logical line start and stops at the public buffer
  length. This keeps an incomplete wrapped line searchable without reading
  back around xterm's circular buffer. Neither the buffer nor serialization
  is modified. The byte preview is used only as a capability fallback.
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
  and disconnection clear the pending composition. Changes to the source,
  input or broadcast targets, broadcast mode and read-only state cancel
  both input paths. xterm 6 reads the helper textarea in a deferred task
  after composition ends. Track this pending read separately from an active
  composition because the next character can already be in progress.
  Clear cancelled commits before xterm reads them, including its synchronous
  flush before a non-composition key. End any active pre-edit before renderer
  disposal to prevent late composition redraws. Recheck these event timings
  on xterm upgrades.
- **Broadcast:** enabling requires an explicit confirmation callback. Its result
  applies only to the latest request on the same lifecycle, source subscription
  and sink assignments. A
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
the full DECDSR group, eight ANSI and DEC mode queries, three DECRQSS
settings, the right margin, and DEC and SCO saved cursors across the main
and alternate screens. xterm
exposes the active application keypad mode. The element uses
physical keypad codes so navigation aliases cannot override application keys.
It observes DECANM, ANSI entry and reset sequences through xterm's parser for
VT52 cursor, PF and keypad input only. Both the host and the focused textarea
use the same input path for these keys. The display remains ANSI. The window
report for the text area's rows and columns uses xterm's current grid. Other
window reports remain disabled. The remaining upstream conformance cases are
open C4 outcomes.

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
