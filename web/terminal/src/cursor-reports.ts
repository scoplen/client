// SPDX-License-Identifier: Apache-2.0
import type { Terminal } from "@xterm/xterm";

/** Keep position reports inside the visible grid and relative to the active origin. */
export function installCursorReports(terminal: Terminal) {
  const top = { normal: 0, alternate: 0 };
  function reset() {
    top.normal = 0;
    top.alternate = 0;
  }
  function reportPosition(query: number | number[] | undefined, prefix: "" | "?") {
    if (query !== 6) return false;
    const buffer = terminal.buffer.active;
    const offset = terminal.modes.originMode ? top[buffer.type] : 0;
    // xterm keeps cursorX just past the last cell until the next character wraps.
    if (offset === 0 && buffer.cursorX < terminal.cols) return false;
    const row = Math.max(1, buffer.cursorY + 1 - offset);
    const column = Math.min(buffer.cursorX + 1, terminal.cols);
    terminal.input("\x1b[" + prefix + row + ";" + column + "R", false);
    return true;
  }
  const listeners = [
    terminal.parser.registerCsiHandler({ final: "r" }, (params) => {
      // Observe the margins accepted by xterm's DECSTBM handler. Subparameters do
      // not count as separate coordinates, and a reversed region is ignored.
      const [first, last] = params.filter((value): value is number => typeof value === "number");
      const start = first || 1;
      const end = Math.min(last || terminal.rows, terminal.rows);
      if (start < end) top[terminal.buffer.active.type] = start - 1;
      return false;
    }),
    terminal.parser.registerCsiHandler({ final: "n" }, ([query]) => reportPosition(query, "")),
    terminal.parser.registerCsiHandler({ prefix: "?", final: "n" }, ([query]) => reportPosition(query, "?")),
    terminal.parser.registerCsiHandler({ intermediates: "!", final: "p" }, () => {
      top[terminal.buffer.active.type] = 0;
      return false;
    }),
    terminal.parser.registerEscHandler({ final: "c" }, () => {
      reset();
      return false;
    }),
    terminal.buffer.onBufferChange(() => {
      top.alternate = 0;
    }),
    terminal.onResize(reset),
  ];
  return {
    reset,
    dispose() {
      for (const listener of listeners) listener.dispose();
    },
  };
}
