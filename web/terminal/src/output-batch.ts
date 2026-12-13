// SPDX-License-Identifier: Apache-2.0
import type { Terminal } from "@xterm/xterm";

const MIN_BURST = 4096;
const MAX_BATCH = 4 * 1024 * 1024;
const printable = /^[\r\n -~]*$/;

// A short prompt can ring, set a title, style text or query the cursor.
// Only ignore complete sequences for this check. xterm receives the original.
const bell = "\x07";
const escape = "\x1b";
const gridNeutral = new RegExp(
  [
    bell,
    escape + "\\[(?:[0-9;:]*m|[56]n|\\?6n|\\?2004[hl])",
    escape + "\\][012];[ -~]*(?:" + bell + "|" + escape + "\\\\)",
  ].join("|"),
  "g",
);

function keepsPlainGrid(text: string): boolean {
  return text.length < MIN_BURST && printable.test(text.replace(gridNeutral, ""));
}

/** Coalesce plain output until xterm next drains its write queue. */
export class OutputBatch {
  private chunks: string[] = [];
  private length = 0;
  private scheduled = false;
  private pendingGrids = 0;

  constructor(
    private readonly terminal: Terminal,
    private plain: boolean,
  ) {}

  get usesCurrentGrid(): boolean {
    return this.pendingGrids > 0;
  }

  write(text: string): void {
    if (!this.plain || !printable.test(text)) {
      // An unknown or fragmented control can change the parser state,
      // margins, charset or wrapping. Keep ordinary xterm parsing thereafter.
      this.plain &&= keepsPlainGrid(text);
      this.flush();
      this.terminal.write(text);
      return;
    }
    if (text.length < MIN_BURST) {
      this.flush();
      this.terminal.write(text);
      return;
    }
    this.chunks.push(text);
    this.length += text.length;
    if (this.length >= MAX_BATCH) this.flush();
    else if (!this.scheduled) {
      this.scheduled = true;
      this.terminal.write("", () => {
        this.scheduled = false;
        this.flush();
      });
    }
  }

  flush(): void {
    if (!this.length) return;
    const text = this.chunks.join("");
    this.chunks = [];
    this.length = 0;
    const { cols, rows, options } = this.terminal;
    // Leave the complete scrollback, viewport and two rows for the initial
    // partial line and pending wrap. Omit only rows certain to scroll out.
    const keep = rows + (options.scrollback ?? 0) + 2;
    // A short prompt or status line may follow an unbroken burst in
    // the same transport frame. Only its leading run has a known width.
    const firstBreak = text.search(/[\r\n]/);
    const leading = firstBreak < 0 ? text.length : firstBreak;
    let start = Math.max(0, Math.floor(leading / cols) - keep) * cols;
    if (firstBreak >= 0) {
      // A CRLF establishes a known column even when previous lines wrapped.
      let offset = text.length;
      for (let i = 0; i < keep && offset > 0; i++) {
        offset = text.lastIndexOf("\r\n", offset - 1);
        if (i === keep - 1 && offset > start) start = offset;
      }
    }
    if (start) this.pendingGrids++;
    // Keep individual parser calls short so xterm can yield between them.
    const step = 32 * 1024;
    for (let i = start; i < text.length; i += step) this.terminal.write(text.slice(i, i + step));
    if (start) this.terminal.write("", () => this.pendingGrids--);
  }
}
