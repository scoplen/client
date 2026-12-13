// SPDX-License-Identifier: Apache-2.0
import type { Terminal } from "@xterm/xterm";

// DEC device status is about the emulated terminal. Never inspect the user's
// hardware, keyboard layout, other sessions, or retained screen contents.
const deviceStatus = new Map([
  [15, "\x1b[?11n"], // printer not ready
  [25, "\x1b[?21n"], // user-defined keys locked
  [26, "\x1b[?27;0n"], // unknown keyboard language, VT220-level reply
  [55, "\x1b[?53n"], // no DEC locator
  [56, "\x1b[?57;0n"], // unknown locator type
  [62, "\x1b[0*{"], // no macro storage
  [75, "\x1b[?70n"], // no link errors
  [85, "\x1b[?83n"], // no DEC session support utility
]);

/** Keep automatic terminal reports on the session that requested them. */
export function installCursorReports(terminal: Terminal) {
  const top = { normal: 0, alternate: 0 };
  let reply: ((data: string) => void) | null = null;
  let generation = 0;
  let cursorStyle = 0;
  // xterm 6 emits built-in replies synchronously on the same onData event
  // as user input. Observe their requests before xterm handles them, leaving
  // the actual encoding (including multiple palette replies) to xterm.
  let expected = "";
  const observe = (prefix: string) => () => {
    expected = prefix;
    return false;
  };
  function resetMargins() {
    top.normal = 0;
    top.alternate = 0;
  }
  function reset() {
    resetMargins();
    cursorStyle = 0;
  }
  function report(params: (number | number[])[], prefix: "" | "?") {
    const [query, id = 0] = params;
    if (prefix && query === 63) {
      // DECCKSR labels an empty macro checksum with the optional request ID.
      if (params.length <= 2 && typeof id === "number") reply?.("\x1bP" + id + "!~0000\x1b\\");
      return true;
    }
    if (params.length !== 1 || typeof query !== "number") return true;
    if (query !== 6) {
      const response = prefix ? deviceStatus.get(query) : query === 5 ? "\x1b[0n" : undefined;
      if (!response) return false;
      reply?.(response);
      return true;
    }
    const buffer = terminal.buffer.active;
    const offset = terminal.modes.originMode ? top[buffer.type] : 0;
    // xterm keeps cursorX just past the last cell until the next character wraps.
    const row = Math.max(1, buffer.cursorY + 1 - offset);
    const column = Math.min(buffer.cursorX + 1, terminal.cols);
    reply?.("\x1b[" + prefix + row + ";" + column + "R");
    return true;
  }
  const listeners = [
    terminal.parser.registerCsiHandler({ final: "c" }, observe("\x1b[?")),
    terminal.parser.registerCsiHandler({ prefix: ">", final: "c" }, observe("\x1b[>")),
    terminal.parser.registerCsiHandler({ final: "t" }, observe("\x1b[8;")),
    terminal.parser.registerCsiHandler({ intermediates: "$", final: "p" }, observe("\x1b[")),
    // The xterm 6 renderer honors DECSCUSR overrides, but its status
    // replies always describe the profile. Zero restores that profile.
    terminal.parser.registerCsiHandler({ intermediates: " ", final: "q" }, (params) => {
      const [style] = params;
      if (params.length !== 1 || typeof style !== "number" || style > 6) return true;
      cursorStyle = style;
      return false;
    }),
    terminal.parser.registerCsiHandler({ prefix: "?", intermediates: "$", final: "p" }, (params) => {
      if (cursorStyle && params[0] === 12) {
        reply?.("\x1b[?12;" + (cursorStyle % 2 ? 1 : 2) + "$y");
        return true;
      }
      expected = "\x1b[?";
      return false;
    }),
    terminal.parser.registerDcsHandler({ intermediates: "$", final: "q" }, (data) => {
      if (cursorStyle && data === " q") {
        reply?.("\x1bP1$r" + cursorStyle + " q\x1b\\");
        return true;
      }
      expected = "\x1bP";
      return false;
    }),
    ...[4, 10, 11, 12].map((id) => terminal.parser.registerOscHandler(id, observe("\x1b]"))),
    terminal.onWriteParsed(() => {
      expected = "";
    }),
    terminal.parser.registerCsiHandler({ final: "r" }, (params) => {
      // Observe the margins accepted by xterm's DECSTBM handler. Subparameters do
      // not count as separate coordinates, and a reversed region is ignored.
      const [first, last] = params.filter((value): value is number => typeof value === "number");
      const start = first || 1;
      const end = Math.min(last || terminal.rows, terminal.rows);
      if (start < end) top[terminal.buffer.active.type] = start - 1;
      return false;
    }),
    terminal.parser.registerCsiHandler({ final: "n" }, (params) => report(params, "")),
    terminal.parser.registerCsiHandler({ prefix: "?", final: "n" }, (params) => report(params, "?")),
    terminal.parser.registerCsiHandler({ intermediates: "!", final: "p" }, () => {
      top[terminal.buffer.active.type] = 0;
      cursorStyle = 0;
      return false;
    }),
    terminal.parser.registerEscHandler({ final: "c" }, () => {
      reset();
      return false;
    }),
    terminal.buffer.onBufferChange(() => {
      top.alternate = 0;
    }),
    terminal.onResize(resetMargins),
  ];
  return {
    reset,
    resetMargins,
    get acceptsLiveOutput() {
      return reply !== null;
    },
    routeReply(data: string): boolean {
      if (terminal.modes.sendFocusMode && (data === "\x1b[I" || data === "\x1b[O")) {
        reply?.(data);
        return true;
      }
      if (!expected || !data.startsWith(expected)) return false;
      if (expected !== "\x1b]") expected = "";
      reply?.(data);
      return true;
    },
    setReplyTarget(target: ((data: string) => void) | null) {
      // xterm processes output asynchronously. Drain old output (including
      // replay on reattachment) before accepting queries for the new target.
      const next = ++generation;
      reply = null;
      if (target) {
        terminal.write("", () => {
          if (next === generation) reply = target;
        });
      }
    },
    dispose() {
      generation += 1;
      reply = null;
      for (const listener of listeners) listener.dispose();
    },
  };
}
