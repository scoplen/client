// SPDX-License-Identifier: Apache-2.0
import type { Terminal } from "@xterm/xterm";

/** xterm 6 reports the page row for DSR 6 even when DECOM addresses a scrolling region. */
export function installCursorReports(terminal: Terminal) {
  const top = { normal: 0, alternate: 0 };
  function reset() {
    top.normal = 0;
    top.alternate = 0;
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
    terminal.parser.registerCsiHandler({ final: "n" }, ([query]) => {
      const buffer = terminal.buffer.active;
      const offset = top[buffer.type];
      if (query !== 6 || !terminal.modes.originMode || offset === 0) return false;
      const row = Math.max(1, buffer.cursorY + 1 - offset);
      terminal.input("\x1b[" + row + ";" + (buffer.cursorX + 1) + "R", false);
      return true;
    }),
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
