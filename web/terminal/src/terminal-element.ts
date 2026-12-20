// SPDX-License-Identifier: Apache-2.0
/* eslint-disable @typescript-eslint/no-invalid-void-type */
import { FitAddon } from "@xterm/addon-fit";
import type { ISearchOptions } from "@xterm/addon-search";
import { SerializeAddon } from "@xterm/addon-serialize";
import { Terminal as XtermTerminal, type ITerminalOptions } from "@xterm/xterm";
import {
  TerminalBackpressureError,
  TerminalBoundsError,
  TerminalDisconnectedError,
  TerminalError,
  type TerminalBytes,
  type TerminalBroadcastConfirmation,
  type TerminalClipboard,
  type TerminalElementEventMap,
  type TerminalObjectSink,
  type TerminalProfile,
  type TerminalSink,
  type TerminalSize,
  type TerminalSnapshot,
  type TerminalSource,
  type TerminalSubscription,
} from "./types";
import { TerminalImeCompositionBridge, watchHelperComposition } from "./ime";
import { Unicode15Provider } from "./unicode15";
import { installCursorReports } from "./cursor-reports";
import { installRenderer } from "./renderer";
import { RecentOutput } from "./recent-output";
import { OutputBatch } from "./output-batch";
import { containsWholeWord, ScrollbackSearch, searchArguments } from "./scrollback-search";
import { DEFAULT_MAX_OUTPUT_BYTES, validateSnapshot } from "./snapshot";

export const TERMINAL_TAG_NAME = "scoplen-terminal";
export { DEFAULT_MAX_OUTPUT_BYTES };
export const DEFAULT_MAX_INPUT_BYTES = 64 * 1024;
export const DEFAULT_MAX_PENDING_WRITES = 32;

type PasteReview = (text: string) => string | null | Promise<string | null>;

const APPLICATION_KEYPAD = new Map([
  ["NumpadEnter", "M"],
  ["NumpadMultiply", "j"],
  ["NumpadAdd", "k"],
  ["NumpadComma", "l"],
  ["NumpadSubtract", "m"],
  ["NumpadDecimal", "n"],
  ["NumpadDivide", "o"],
  ["Numpad0", "p"],
  ["Numpad1", "q"],
  ["Numpad2", "r"],
  ["Numpad3", "s"],
  ["Numpad4", "t"],
  ["Numpad5", "u"],
  ["Numpad6", "v"],
  ["Numpad7", "w"],
  ["Numpad8", "x"],
  ["Numpad9", "y"],
  ["NumpadEqual", "X"],
]);

const CURSOR_KEYS = new Map([
  ["ArrowUp", "A"],
  ["ArrowDown", "B"],
  ["ArrowRight", "C"],
  ["ArrowLeft", "D"],
]);

const PF_KEYS = new Map([
  ["F1", "P"],
  ["F2", "Q"],
  ["F3", "R"],
  ["F4", "S"],
]);

const DEFAULT_PROFILE: TerminalProfile = {
  cursorBlink: false,
  cursorStyle: "block",
  fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace",
  fontSize: 14,
  scrollback: 1000,
  theme: {
    background: "#111827",
    foreground: "#f3f4f6",
    cursor: "#f3f4f6",
    selectionBackground: "#334155",
  },
};

// eslint-disable-next-line @typescript-eslint/no-extraneous-class
const HTMLElementBase = (typeof HTMLElement === "undefined" ? class {} : HTMLElement) as typeof HTMLElement;

function isBytes(value: unknown): value is TerminalBytes {
  return value instanceof Uint8Array || Object.prototype.toString.call(value) === "[object Uint8Array]";
}

function cloneBytes(value: TerminalBytes): TerminalBytes {
  return new Uint8Array(value);
}

function normalizeUnsubscribe(value: TerminalSubscription | (() => void) | void): () => void {
  if (typeof value === "function") {
    return value;
  }
  if (value && typeof value.unsubscribe === "function") {
    return () => value.unsubscribe();
  }
  return () => undefined;
}

function positiveLimit(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new RangeError(`${name} must be a positive safe integer`);
  }
  return value;
}

function nonNegativeLimit(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative safe integer`);
  }
  return value;
}

function isReadableStream(source: TerminalSource): source is ReadableStream<TerminalBytes> {
  return typeof ReadableStream !== "undefined" && source instanceof ReadableStream;
}

function isAsyncIterable(source: TerminalSource): source is AsyncIterable<TerminalBytes> {
  return typeof (source as AsyncIterable<TerminalBytes>)[Symbol.asyncIterator] === "function";
}

function isWritableStream(sink: TerminalSink): sink is WritableStream<TerminalBytes> {
  return typeof WritableStream !== "undefined" && sink instanceof WritableStream;
}

function isObjectSink(sink: TerminalSink): sink is TerminalObjectSink {
  return typeof sink === "object" && sink !== null && "write" in sink && typeof sink.write === "function";
}

function cloneProfile(profile: TerminalProfile): TerminalProfile {
  const next = { ...profile };
  if (next.scrollback !== undefined) {
    next.scrollback = nonNegativeLimit(next.scrollback, "profile.scrollback");
  }
  if (next.fontSize !== undefined && (!Number.isFinite(next.fontSize) || next.fontSize <= 0)) {
    throw new RangeError("profile.fontSize must be positive");
  }
  if (next.theme) {
    next.theme = { ...next.theme, extendedAnsi: next.theme.extendedAnsi?.slice() };
  }
  return next;
}

function profileWithDefaults(profile: TerminalProfile): TerminalProfile {
  return cloneProfile({ ...DEFAULT_PROFILE, ...profile, theme: { ...DEFAULT_PROFILE.theme, ...profile.theme } });
}

function toBinary(value: string): TerminalBytes {
  return new TextEncoder().encode(value);
}

function toLatin1(value: string): TerminalBytes {
  const bytes = new Uint8Array(value.length);
  for (let index = 0; index < value.length; index += 1) {
    bytes[index] = value.charCodeAt(index) & 0xff;
  }
  return bytes;
}

function cameFromXtermHelper(event: Event): boolean {
  const path = typeof event.composedPath === "function" ? event.composedPath() : [event.target];
  return path.some(
    (entry) =>
      typeof HTMLElement !== "undefined" &&
      entry instanceof HTMLElement &&
      entry.classList.contains("xterm-helper-textarea"),
  );
}

/** A bounded terminal surface; transport remains a caller-owned binary source/sink. */
export class ScoplenTerminalElement extends HTMLElementBase {
  /** Move keyboard input to xterm's textarea, or the text fallback when unavailable. */
  focusInput(): void {
    if (this.terminal) this.terminal.focus();
    else this.focus({ preventScroll: true });
  }

  private _source: TerminalSource | null = null;
  private _sink: TerminalSink | null = null;
  private _broadcastSink: TerminalSink | null = null;
  private _clipboard: TerminalClipboard | null = null;
  private _reviewPaste: PasteReview | null = null;
  private _profile: TerminalProfile = profileWithDefaults({});
  private _maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES;
  private _maxInputBytes = DEFAULT_MAX_INPUT_BYTES;
  private _maxPendingWrites = DEFAULT_MAX_PENDING_WRITES;
  private readonly outputBytes = new RecentOutput();
  private readonly outputDecoder = new TextDecoder();
  private outputLimitReported = false;
  private linesBelow = 0;
  private lastBellAt = -Infinity;
  private terminalHost: HTMLElement | null = null;
  private fallbackOutput: HTMLElement | null = null;
  private broadcastIndicator: HTMLElement | null = null;
  private terminal: XtermTerminal | null = null;
  private outputBatch: OutputBatch | null = null;
  private searchAddon: ScrollbackSearch | null = null;
  private fitAddon: FitAddon | null = null;
  private serializeAddon: SerializeAddon | null = null;
  private cursorReports: ReturnType<typeof installCursorReports> | null = null;
  private vt52Keyboard = false;
  private readonly flushWaiters = new Set<(error: Error) => void>();
  private restoring = false;
  private _readOnly = false;
  private resizeObserver: ResizeObserver | null = null;
  private fitFrame = 0;
  private terminalDisposables: Array<{ dispose(): void }> = [];
  private sourceAbort: AbortController | null = null;
  private sourceUnsubscribe: (() => void) | null = null;
  private sinkWriter: WritableStreamDefaultWriter<TerminalBytes> | null = null;
  private broadcastSinkWriter: WritableStreamDefaultWriter<TerminalBytes> | null = null;
  private writeTail: Promise<void> = Promise.resolve();
  private pasteWrite: { promise: Promise<void> } | null = null;
  private pendingWrites = 0;
  private lifecycleGeneration = 0;
  private sourceGeneration = 0;
  private clipboardGeneration = 0;
  private reviewGeneration = 0;
  private sinkGeneration = 0;
  private broadcastGeneration = 0;
  private broadcastRequest = 0;
  private connected = false;
  private listenersAttached = false;
  private _broadcastInput = false;
  private helperComposition: ReturnType<typeof watchHelperComposition> | undefined;
  private readonly ime = new TerminalImeCompositionBridge((text) => {
    void this.send(toBinary(text)).catch(() => undefined);
  });

  constructor() {
    super();
    if (typeof this.attachShadow !== "function") {
      return;
    }
    const shadow = this.attachShadow({ mode: "open" });
    const xtermStyles = document.createElement("link");
    xtermStyles.rel = "stylesheet";
    xtermStyles.href = new URL("./xterm.css", import.meta.url).href;
    // The first layout can run before the shadow stylesheet finishes loading.
    xtermStyles.addEventListener("load", () => this.scheduleFit(), { once: true });
    this.terminalHost = document.createElement("div");
    this.terminalHost.className = "terminal-host";
    this.terminalHost.setAttribute("part", "terminal");
    this.fallbackOutput = document.createElement("pre");
    this.fallbackOutput.className = "fallback-output";
    this.fallbackOutput.setAttribute("part", "output");
    this.fallbackOutput.setAttribute("role", "log");
    this.fallbackOutput.setAttribute("aria-live", "polite");
    this.broadcastIndicator = document.createElement("span");
    this.broadcastIndicator.className = "broadcast-indicator";
    this.broadcastIndicator.setAttribute("part", "broadcast-indicator");
    this.broadcastIndicator.setAttribute("role", "status");
    this.broadcastIndicator.setAttribute("aria-live", "polite");
    this.broadcastIndicator.textContent = "Broadcast input on";
    this.broadcastIndicator.hidden = true;
    shadow.append(xtermStyles, this.terminalHost, this.fallbackOutput, this.broadcastIndicator);
  }

  get source(): TerminalSource | null {
    return this._source;
  }

  /** Suppress keyboard input, paste, broadcast and parser replies for offline viewing. */
  get readOnly(): boolean {
    return this._readOnly;
  }
  set readOnly(value: boolean) {
    if (this._readOnly === value) return;
    this.cancelComposition();
    this._readOnly = value;
    this.sinkGeneration += 1;
    if (this.terminal) this.terminal.options.disableStdin = value;
    this.updateReportTarget();
  }

  private flushTerminal(): Promise<XtermTerminal> {
    const terminal = this.terminal;
    if (!terminal || !this.connected)
      return Promise.reject(new TerminalError("renderer", "terminal renderer is unavailable"));
    this.outputBatch?.flush();
    return new Promise((resolve, reject) => {
      const cancelled = (error: Error) => reject(error);
      this.flushWaiters.add(cancelled);
      terminal.write("", () => {
        this.flushWaiters.delete(cancelled);
        if (this.terminal !== terminal || !this.connected) reject(new TerminalDisconnectedError());
        else resolve(terminal);
      });
    });
  }

  /** Serialize only output already processed by the renderer. */
  async serialize(): Promise<TerminalSnapshot> {
    const terminal = await this.flushTerminal();
    if (!this.serializeAddon || this.restoring)
      throw new TerminalError("snapshot", "terminal restoration is still pending");
    // SerializeAddon 0.14 forces a wrap with dashes, then erases them. On an
    // empty row its zero-distance cursor moves actually move one cell in ANSI.
    const eraseRow = "\x1b[" + terminal.cols + "X";
    const snapshot: TerminalSnapshot = {
      version: 1,
      columns: terminal.cols,
      rows: terminal.rows,
      data: this.serializeAddon
        .serialize()
        .replaceAll(
          "\x1b[1D\x1b[1X\x1b[A\x1b[0C" + eraseRow + "\x1b[0D\x1b[B",
          "\x1b[1D\x1b[1X\x1b[A" + eraseRow + "\x1b[B",
        ),
    };
    validateSnapshot(snapshot);
    return snapshot;
  }

  /** Restore offline state; no transport or parser-generated reply may participate. */
  async restore(snapshot: TerminalSnapshot): Promise<void> {
    validateSnapshot(snapshot);
    if (this._source || this._sink || this.restoring)
      throw new TerminalError("snapshot", "restore requires an offline terminal");
    const terminal = this.terminal;
    if (!terminal) throw new TerminalError("renderer", "terminal renderer is unavailable");
    this.restoring = true;
    this.cancelComposition();
    this.sinkGeneration += 1;
    try {
      await this.flushTerminal();
      terminal.reset();
      this.outputBatch = new OutputBatch(terminal, !snapshot.data);
      this.vt52Keyboard = false;
      this.cursorReports?.reset();
      terminal.resize(snapshot.columns, snapshot.rows);
      this.outputBytes.clear();
      this.outputLimitReported = false;
      this.outputBytes.append(toBinary(snapshot.data), this._maxOutputBytes);
      terminal.write(snapshot.data);
      await this.flushTerminal();
    } finally {
      this.restoring = false;
      this.scheduleFit();
    }
  }

  set source(source: TerminalSource | null) {
    if (this.restoring && source) throw new TerminalError("snapshot", "wait for restoration before attaching a source");
    if (!source && !this._source) return;
    this.sourceGeneration += 1;
    this._source = source;
    if (this.connected) {
      this.attachSource();
    }
  }

  get sink(): TerminalSink | null {
    return this._sink;
  }

  set sink(sink: TerminalSink | null) {
    if (this.restoring && sink) throw new TerminalError("snapshot", "wait for restoration before attaching a sink");
    if (this._sink === sink) return;
    this.cancelComposition();
    this.releaseSinkWriter();
    this._sink = sink;
    this.sinkGeneration += 1;
    this.updateReportTarget();
  }

  get broadcastSink(): TerminalSink | null {
    return this._broadcastSink;
  }

  set broadcastSink(sink: TerminalSink | null) {
    if (this._broadcastSink === sink) return;
    this.cancelComposition();
    this.releaseBroadcastSinkWriter();
    this._broadcastSink = sink;
    this.broadcastGeneration += 1;
  }

  get clipboard(): TerminalClipboard | null {
    return this._clipboard;
  }

  set clipboard(value: TerminalClipboard | null) {
    if (this._clipboard === value) return;
    this.clipboardGeneration += 1;
    this._clipboard = value;
  }

  /** An optional host policy shared by clipboard and native paste events. */
  get reviewPaste() {
    return this._reviewPaste;
  }

  set reviewPaste(value: PasteReview | null) {
    if (this._reviewPaste === value) return;
    this.reviewGeneration += 1;
    this._reviewPaste = value;
  }

  get profile(): TerminalProfile {
    return cloneProfile(this._profile);
  }

  set profile(value: TerminalProfile) {
    this._profile = profileWithDefaults({
      ...this._profile,
      ...value,
      theme: { ...this._profile.theme, ...value.theme },
    });
    this.applyProfile();
  }

  get broadcastInput(): boolean {
    return this._broadcastInput;
  }

  get maxOutputBytes(): number {
    return this._maxOutputBytes;
  }

  set maxOutputBytes(value: number) {
    const limit = positiveLimit(value, "maxOutputBytes");
    if (limit === this._maxOutputBytes) return;
    this._maxOutputBytes = limit;
    this.outputLimitReported = false;
    if (this.outputBytes.length > limit) {
      this.outputBytes.trim(limit);
      this.renderFallbackOutput();
    }
  }

  get maxInputBytes(): number {
    return this._maxInputBytes;
  }

  set maxInputBytes(value: number) {
    this._maxInputBytes = positiveLimit(value, "maxInputBytes");
  }

  get maxPendingWrites(): number {
    return this._maxPendingWrites;
  }

  set maxPendingWrites(value: number) {
    this._maxPendingWrites = positiveLimit(value, "maxPendingWrites");
  }

  connectedCallback(): void {
    if (this.connected) {
      return;
    }
    this.connected = true;
    this.lifecycleGeneration += 1;
    this.setAttribute("role", "application");
    if (!this.hasAttribute("aria-label")) this.setAttribute("aria-label", "Terminal");
    this.tabIndex = 0;
    if (!this.listenersAttached) {
      this.addEventListener("keydown", this.onKeyDown);
      this.addEventListener("paste", this.onPaste, true);
      this.addEventListener("compositionstart", this.onCompositionStart);
      this.addEventListener("compositionupdate", this.onCompositionUpdate);
      this.addEventListener("compositionend", this.onCompositionEnd);
      this.addEventListener("compositioncancel", this.onCompositionCancel);
      this.addEventListener("blur", this.onBlur, true);
      this.listenersAttached = true;
    }
    this.ensureTerminal();
    this.attachSource();
  }

  disconnectedCallback(): void {
    if (!this.connected) {
      return;
    }
    this.connected = false;
    this.lifecycleGeneration += 1;
    this.detachSource();
    this.teardownTerminal();
    this.writeTail = this.writeTail.catch(() => undefined);
  }

  /** Stop the source, clear rendered bytes, and optionally close an owned sink. */
  async dispose(options: { closeSink?: boolean } = {}): Promise<void> {
    this.lifecycleGeneration += 1;
    this.detachSource();
    this.teardownTerminal();
    this.clearOutput();
    if (options.closeSink) {
      await this.closeSink();
    }
  }

  async closeSink(): Promise<void> {
    const sink = this._sink;
    if (sink === null) {
      return;
    }
    if (isWritableStream(sink)) {
      const writer = this.getSinkWriter(sink);
      await writer.close();
      return;
    }
    if (isObjectSink(sink) && sink.close) {
      await sink.close();
    }
  }

  /** Send one binary input frame to the configured sink. */
  send(chunk: TerminalBytes): Promise<void> {
    return this.enqueueInput(chunk);
  }

  private updateReportTarget(): void {
    this.outputBatch?.flush();
    const signal = this.sourceAbort?.signal;
    this.cursorReports?.setReplyTarget(
      signal && !this._readOnly
        ? (reply) => {
            void this.enqueueInput(toBinary(reply), signal).catch(() => undefined);
          }
        : null,
    );
  }

  private enqueueInput(chunk: TerminalBytes, reportSource?: AbortSignal): Promise<void> {
    if (this._readOnly || this.restoring) return Promise.resolve();
    if (!isBytes(chunk)) {
      return Promise.reject(new TypeError("terminal input must be a Uint8Array"));
    }
    if (chunk.byteLength > this._maxInputBytes) {
      const error = new TerminalBoundsError("input", this._maxInputBytes, chunk.byteLength);
      this.reportError(error);
      return Promise.reject(error);
    }
    if (this.pendingWrites >= this._maxPendingWrites) {
      const error = new TerminalBackpressureError(this._maxPendingWrites);
      this.reportError(error);
      return Promise.reject(error);
    }

    const bytes = cloneBytes(chunk);
    const generation = this.lifecycleGeneration;
    const source = this.sourceGeneration;
    const sinkGeneration = this.sinkGeneration;
    const sink = this._sink;
    const broadcastGeneration = this.broadcastGeneration;
    const broadcastInput = !reportSource && this._broadcastInput;
    const broadcastSink = this._broadcastSink;
    const isCurrent = () =>
      !reportSource?.aborted &&
      this.connected &&
      generation === this.lifecycleGeneration &&
      sinkGeneration === this.sinkGeneration;
    const isBroadcastCurrent = () =>
      source === this.sourceGeneration && broadcastGeneration === this.broadcastGeneration;
    this.pendingWrites += 1;
    const task = this.writeTail.then(async () => {
      // A replacement subscription can reuse the same input sink. Do not
      // redirect queued bytes or a secondary copy after a primary write.
      if (!isCurrent() || source !== this.sourceGeneration) {
        throw new TerminalDisconnectedError();
      }
      if (sink === null) {
        this.dispatchInput(bytes);
      } else {
        try {
          await this.writeSink(sink, bytes, false);
        } catch (error) {
          if (!isCurrent() || source !== this.sourceGeneration) throw new TerminalDisconnectedError();
          this.reportError(error);
          throw error;
        }
      }
      if (!isCurrent()) throw new TerminalDisconnectedError();
      if (broadcastInput && isBroadcastCurrent()) {
        this.dispatchEvent(new CustomEvent<TerminalBytes>("terminal-broadcast-input", { detail: cloneBytes(bytes) }));
        if (!isCurrent()) throw new TerminalDisconnectedError();
        if (broadcastSink && isBroadcastCurrent()) {
          try {
            await this.writeSink(broadcastSink, bytes, true);
          } catch (error) {
            if (!isCurrent()) throw new TerminalDisconnectedError();
            if (isBroadcastCurrent()) this.reportError(error);
          }
        }
      }
      if (!isCurrent()) throw new TerminalDisconnectedError();
    });
    this.writeTail = task.catch(() => undefined);
    return task.finally(() => {
      this.pendingWrites -= 1;
    });
  }

  /** Enable or disable broadcast input after an explicit user confirmation. */
  async setBroadcastInput(enabled: boolean, confirm?: TerminalBroadcastConfirmation): Promise<boolean> {
    const request = ++this.broadcastRequest;
    if (enabled && !this._broadcastInput) {
      if (!confirm || !this.connected || this._readOnly || this.restoring) {
        return false;
      }
      const generation = this.lifecycleGeneration;
      const source = this.sourceGeneration;
      const primary = this.sinkGeneration;
      const secondary = this.broadcastGeneration;
      const isCurrent = () =>
        request === this.broadcastRequest &&
        generation === this.lifecycleGeneration &&
        source === this.sourceGeneration &&
        primary === this.sinkGeneration &&
        secondary === this.broadcastGeneration;
      try {
        if (!(await confirm()) || !isCurrent()) {
          return false;
        }
      } catch (error) {
        if (isCurrent()) this.reportError(error);
        return false;
      }
    }
    if (this._broadcastInput !== enabled) {
      this.cancelComposition();
      this._broadcastInput = enabled;
      this.broadcastGeneration += 1;
    }
    if (this.broadcastIndicator) {
      this.broadcastIndicator.hidden = !enabled;
    }
    this.dispatchEvent(new CustomEvent<boolean>("terminal-broadcast-state", { detail: enabled }));
    return true;
  }

  findNext(term: string, options?: ISearchOptions): boolean {
    if (term.length === 0) {
      return false;
    }
    if (this.searchAddon && this.terminal) {
      return this.searchAddon.findNext(...searchArguments(term, options));
    }
    return this.findInText(term, options);
  }

  findPrevious(term: string, options?: ISearchOptions): boolean {
    if (term.length === 0) {
      return false;
    }
    if (this.searchAddon && this.terminal) {
      return this.searchAddon.findPrevious(...searchArguments(term, options));
    }
    return this.findInText(term, options);
  }

  private findInText(term: string, options?: ISearchOptions): boolean {
    const output = this.outputBytes.text();
    const text = options?.caseSensitive === false ? output.toLowerCase() : output;
    const query = options?.caseSensitive === false ? term.toLowerCase() : term;
    return options?.wholeWord ? containsWholeWord(text, query) : text.includes(query);
  }

  clearSearch(): void {
    this.searchAddon?.clearDecorations();
    this.terminal?.clearSelection();
  }

  async copySelection(): Promise<boolean> {
    const text = this.terminal?.getSelection() ?? "";
    if (!text) {
      return false;
    }
    return this.writeClipboard(text);
  }

  async copyAll(): Promise<boolean> {
    if (this.terminal) {
      this.terminal.selectAll();
      const text = this.terminal.getSelection();
      this.terminal.clearSelection();
      return this.writeClipboard(text);
    }
    return this.writeClipboard(this.outputBytes.text());
  }

  /** UTF-8 frame size for a paste in the current mode, without sending input. */
  pasteByteLength(text: string): number {
    if (!text) return 0;
    if (!this.terminal) return toBinary(text).byteLength;
    // CRLF becomes one byte. The two bracketed-paste delimiters are six bytes each.
    const bytes = toBinary(text.replaceAll("\r\n", "\r")).byteLength;
    return this.terminal.modes.bracketedPasteMode ? bytes + 12 : bytes;
  }

  async paste(textFromEvent?: string): Promise<boolean> {
    const generation = this.lifecycleGeneration;
    const source = this.sourceGeneration;
    const provider = this.clipboardGeneration;
    const policy = this.reviewGeneration;
    const sinkGeneration = this.sinkGeneration;
    const broadcastGeneration = this.broadcastGeneration;
    const terminal = this.terminal;
    const review = this.reviewPaste;
    const isInputCurrent = () =>
      this.connected &&
      generation === this.lifecycleGeneration &&
      sinkGeneration === this.sinkGeneration &&
      terminal === this.terminal &&
      !this._readOnly &&
      !this.restoring;
    const isCurrent = () =>
      isInputCurrent() &&
      source === this.sourceGeneration &&
      broadcastGeneration === this.broadcastGeneration &&
      provider === this.clipboardGeneration &&
      policy === this.reviewGeneration;
    if (!isCurrent()) return false;
    const clipboard = this._clipboard ?? (typeof navigator !== "undefined" ? navigator.clipboard : undefined);
    let dispatched = false;
    try {
      let text = textFromEvent;
      if (text === undefined) {
        if (!clipboard?.readText) {
          this.reportError(new TerminalError("clipboard", "clipboard read is unavailable"));
          return false;
        }
        text = await clipboard.readText();
      }
      if (!isCurrent() || !text) return false;
      if (review) {
        const reviewed = await review(text);
        if (!reviewed || !isCurrent()) return false;
        text = reviewed;
      }
      if (terminal) {
        // xterm emits paste input synchronously; retain its bounded sink result for this call.
        const write = { promise: Promise.resolve() };
        this.pasteWrite = write;
        try {
          terminal.paste(text);
        } finally {
          this.pasteWrite = null;
        }
        dispatched = true;
        await write.promise;
      } else {
        dispatched = true;
        await this.send(toBinary(text));
      }
      return isInputCurrent();
    } catch (error) {
      if (isCurrent() && !dispatched) this.reportError(new TerminalError("clipboard", String(error)));
      return false;
    }
  }

  getOutput(): TerminalBytes {
    return this.outputBytes.read();
  }

  clearOutput(): void {
    this.outputBatch?.flush();
    this.outputBytes.clear();
    this.outputDecoder.decode();
    this.outputLimitReported = false;
    const terminal = this.terminal;
    if (terminal) {
      // clear() is synchronous but xterm may still be parsing earlier output.
      // Place a second clear before anything received after this call.
      terminal.write("", () => {
        if (this.terminal !== terminal) return;
        terminal.clear();
        this.reportScrollback();
      });
      this.clearSearch();
      terminal.clear();
    }
    this.reportScrollback();
    this.renderFallbackOutput();
  }

  scrollToBottom(): void {
    this.terminal?.scrollToBottom();
    this.reportScrollback();
  }

  private reportScrollback(): void {
    const buffer = this.terminal?.buffer.active;
    const linesBelow = buffer?.type === "normal" ? buffer.baseY - buffer.viewportY : 0;
    if (linesBelow === this.linesBelow) return;
    this.linesBelow = linesBelow;
    this.dispatchEvent(new CustomEvent<number>("terminal-scrollback", { detail: linesBelow }));
  }

  private ensureTerminal(): void {
    if (this.terminal || !this.terminalHost || !this.connected) {
      return;
    }
    try {
      const terminal = new XtermTerminal(this.xtermOptions());
      const unicode = new Unicode15Provider();
      terminal.unicode.register(unicode);
      terminal.unicode.activeVersion = "15";
      terminal.open(this.terminalHost);
      this.terminal = terminal;
      this.outputBatch = new OutputBatch(terminal, this.outputBytes.length === 0);
      if (terminal.textarea)
        this.helperComposition = watchHelperComposition(terminal.textarea, () => this._readOnly || this.restoring);
      terminal.attachCustomKeyEventHandler((event) => {
        // xterm handles 229 itself, including punctuation entered without a composition.
        if (event.isComposing && event.keyCode !== 229) return false;
        if (event.type === "keydown" && event.keyCode !== 229) this.helperComposition?.beforeKey();
        return !this.handleSpecialKey(event);
      });
      this.cursorReports = installCursorReports(terminal);
      this.searchAddon = new ScrollbackSearch();
      terminal.loadAddon(this.searchAddon);
      this.fitAddon = new FitAddon();
      terminal.loadAddon(this.fitAddon);
      this.serializeAddon = new SerializeAddon();
      terminal.loadAddon(this.serializeAddon);
      terminal.options.disableStdin = this._readOnly;
      // xterm 6 tracks DECKPAM but does not expose DECANM. Observe only the
      // keyboard mode and leave grouped parameters and resets to its parser.
      const ansiKeyboard = () => {
        this.vt52Keyboard = false;
        return false;
      };
      this.terminalDisposables = [
        installRenderer(terminal, unicode),
        terminal.parser.registerCsiHandler({ prefix: "?", final: "l" }, (params) => {
          if (params.includes(2)) this.vt52Keyboard = true;
          return false;
        }),
        terminal.parser.registerCsiHandler({ prefix: "?", final: "h" }, (params) => {
          if (params.includes(2)) this.vt52Keyboard = false;
          if (params.includes(3))
            terminal.options.windowOptions = { ...terminal.options.windowOptions, setWinLines: true };
          return false;
        }),
        terminal.parser.registerEscHandler({ final: "<" }, ansiKeyboard),
        terminal.parser.registerEscHandler({ final: "c" }, ansiKeyboard),
        terminal.parser.registerCsiHandler({ intermediates: "!", final: "p" }, ansiKeyboard),
        terminal.onResize(({ cols, rows }) => {
          // An explicit wide-mode request can start at any width, but startup
          // resets from programs such as GNU Screen must preserve a fitted pane.
          terminal.options.windowOptions = {
            ...terminal.options.windowOptions,
            setWinLines: cols === 80 || cols === 132,
          };
          this.dispatchEvent(new CustomEvent<TerminalSize>("terminal-resize", { detail: { columns: cols, rows } }));
          this.reportScrollback();
        }),
        terminal.onScroll(() => this.reportScrollback()),
        terminal.onWriteParsed(() => this.reportScrollback()),
        terminal.onBell(() => {
          // The reply boundary drains replay and stale writes before a new source becomes live.
          if (!this.cursorReports?.acceptsLiveOutput || this.restoring || this._readOnly) return;
          const now = performance.now();
          if (now - this.lastBellAt < 1000) return;
          this.lastBellAt = now;
          this.dispatchEvent(new Event("terminal-bell"));
        }),
        terminal.onSelectionChange(() => {
          this.dispatchEvent(new CustomEvent<string>("terminal-selection", { detail: terminal.getSelection() }));
        }),
        terminal.onData((data) => {
          if (!data || this.restoring || this._readOnly) return;
          if (!this.pasteWrite && this.cursorReports?.routeReply(data)) return;
          const write = this.send(toBinary(data));
          if (this.pasteWrite) this.pasteWrite.promise = write;
          void write.catch(() => undefined);
        }),
        terminal.onBinary((data) => {
          if (this.restoring || this._readOnly) return;
          void this.send(toLatin1(data)).catch(() => undefined);
        }),
      ];
      this.setFallbackVisibility(false);
      if (this.outputBytes.length > 0) {
        terminal.write(this.outputBytes.text());
      }
      // The grid follows the element: as many rows and columns as fit.
      if (typeof ResizeObserver === "function") {
        this.resizeObserver = new ResizeObserver(() => this.scheduleFit());
        this.resizeObserver.observe(this);
      }
      this.scheduleFit();
    } catch (error) {
      this.terminal = null;
      this.outputBatch = null;
      this.searchAddon = null;
      this.setFallbackVisibility(true);
      this.reportError(new TerminalError("renderer", `xterm.js could not initialize: ${String(error)}`));
    }
  }

  /** The terminal's grid size, once it has one. */
  get size(): TerminalSize | null {
    return this.terminal ? { columns: this.terminal.cols, rows: this.terminal.rows } : null;
  }

  /** Fits the grid to the element on the next frame; a hidden element keeps its size. */
  private scheduleFit(): void {
    if (typeof requestAnimationFrame !== "function") return;
    cancelAnimationFrame(this.fitFrame);
    this.fitFrame = requestAnimationFrame(() => {
      if (!this.terminal || !this.fitAddon || this.offsetWidth === 0 || this.offsetHeight === 0) return;
      if (this.outputBatch?.usesCurrentGrid) {
        this.scheduleFit();
        return;
      }
      try {
        this.fitAddon.fit();
      } catch {
        // A renderer that has not measured its cells yet is fitted on the next resize.
      }
    });
  }

  private teardownTerminal(): void {
    this.helperComposition?.dispose();
    this.helperComposition = undefined;
    for (const cancel of this.flushWaiters) cancel(new TerminalDisconnectedError());
    this.flushWaiters.clear();
    this.serializeAddon?.dispose();
    this.serializeAddon = null;
    this.cursorReports?.dispose();
    this.cursorReports = null;
    if (typeof cancelAnimationFrame === "function") cancelAnimationFrame(this.fitFrame);
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.fitAddon?.dispose();
    this.fitAddon = null;
    for (const disposable of this.terminalDisposables) {
      disposable.dispose();
    }
    this.terminalDisposables = [];
    this.searchAddon?.dispose();
    this.searchAddon = null;
    this.terminal?.dispose();
    this.terminal = null;
    this.outputBatch = null;
    this.vt52Keyboard = false;
    this.linesBelow = 0;
    this.setFallbackVisibility(true);
  }

  private xtermOptions(): ITerminalOptions {
    return {
      ...this._profile,
      allowProposedApi: true,
      screenReaderMode: true,
      // xterm 6 uses this option for the VT100 80/132-column switch (DECCOLM).
      windowOptions: { getWinSizeChars: true, setWinLines: true },
      scrollOnUserInput: true,
      logLevel: "off",
    };
  }

  private applyProfile(): void {
    // The rows rarely fill the element exactly; whatever is left below the last
    // row shows the element's own background, so it takes the theme's.
    this.style.setProperty("--scoplen-terminal-background", this._profile.theme?.background ?? "#111827");
    if (this.terminal) {
      // xterm's options object also exposes constructor-only dimensions such as
      // `cols` and `rows`; copying it back would make a profile update throw.
      const previousScrollback = this.terminal.options.scrollback;
      this.outputBatch?.flush();
      this.terminal.options = { ...this._profile };
      if (this.terminal.options.scrollback !== previousScrollback) this.cursorReports?.resetMargins();
      // A new font or size changes how many cells fit.
      this.scheduleFit();
    }
  }

  private setFallbackVisibility(fallback: boolean): void {
    if (this.terminalHost) {
      this.terminalHost.hidden = fallback;
    }
    if (this.fallbackOutput) {
      this.fallbackOutput.hidden = !fallback;
    }
    if (fallback) {
      this.renderFallbackOutput();
    }
  }

  private renderFallbackOutput(): void {
    if (this.fallbackOutput) {
      this.fallbackOutput.textContent = this.outputBytes.text();
    }
  }

  private attachSource(): void {
    this.detachSource();
    const source = this._source;
    if (!source || !this.connected || this.sourceAbort) {
      return;
    }
    const abort = new AbortController();
    this.sourceAbort = abort;
    // CAN ends unfinished sequences. Only the next source can request
    // asynchronous focus reports for its session.
    this.terminal?.write("\x18\x1b[?1004l");
    this.updateReportTarget();
    try {
      if (isReadableStream(source)) {
        const reader = source.getReader();
        this.sourceUnsubscribe = () => {
          void reader.cancel().catch(() => undefined);
          reader.releaseLock();
        };
        void this.consumeReader(reader, abort.signal);
      } else if (isAsyncIterable(source)) {
        const iterator = source[Symbol.asyncIterator]();
        this.sourceUnsubscribe = () => {
          if (iterator.return) {
            void iterator.return().catch(() => undefined);
          }
        };
        void this.consumeIterator(iterator, abort.signal);
      } else {
        const unsubscribe = normalizeUnsubscribe(
          source.subscribe((chunk) => this.receiveOutput(chunk, abort.signal), { signal: abort.signal }),
        );
        // A synchronous first chunk can replace this subscription before it returns.
        if (abort.signal.aborted) unsubscribe();
        else this.sourceUnsubscribe = unsubscribe;
      }
    } catch (error) {
      if (!abort.signal.aborted) {
        this.detachSource();
        this.reportError(error);
      }
    }
  }

  private detachSource(): void {
    this.cancelComposition();
    if (this.outputDecoder.decode()) {
      this.outputBytes.markPartialEnd("cancelled");
      if (!this.terminal) this.renderFallbackOutput();
    }
    const abort = this.sourceAbort;
    this.sourceAbort = null;
    this.updateReportTarget();
    const unsubscribe = this.sourceUnsubscribe;
    this.sourceUnsubscribe = null;
    abort?.abort();
    if (unsubscribe) {
      try {
        unsubscribe();
      } catch (error) {
        this.reportError(error);
      }
    }
  }

  private completeOutput(): void {
    const tail = this.outputDecoder.decode();
    this.outputBatch?.flush();
    if (tail) {
      this.outputBytes.markPartialEnd("complete");
      this.outputBatch?.write(tail);
    }
    this.dispatchEvent(new Event("terminal-complete"));
  }

  private async consumeReader(reader: ReadableStreamDefaultReader<TerminalBytes>, signal: AbortSignal): Promise<void> {
    try {
      while (!signal.aborted) {
        const result = await reader.read();
        if (signal.aborted) return;
        if (result.done) {
          this.completeOutput();
          break;
        }
        this.receiveOutput(result.value, signal);
      }
    } catch (error) {
      if (!signal.aborted) {
        this.reportError(error);
      }
    } finally {
      reader.releaseLock();
    }
  }

  private async consumeIterator(iterator: AsyncIterator<TerminalBytes>, signal: AbortSignal): Promise<void> {
    try {
      while (!signal.aborted) {
        const result = await iterator.next();
        if (signal.aborted) return;
        if (result.done) {
          this.completeOutput();
          break;
        }
        this.receiveOutput(result.value, signal);
      }
    } catch (error) {
      if (!signal.aborted) {
        this.reportError(error);
      }
    }
  }

  private receiveOutput(chunk: TerminalBytes, signal: AbortSignal): void {
    if (!this.connected || signal.aborted) {
      return;
    }
    if (!isBytes(chunk)) {
      this.reportError(new TypeError("terminal output must be a Uint8Array"));
      return;
    }
    const output = cloneBytes(chunk);
    this.dispatchEvent(new CustomEvent<TerminalBytes>("terminal-output", { detail: cloneBytes(output) }));
    if (signal.aborted) return;
    const actualOutputBytes = this.outputBytes.length + output.byteLength;
    this.outputBytes.append(output, this._maxOutputBytes);
    // xterm 6 loses an interim 0x80 continuation at some UTF-8 chunk boundaries.
    const text = this.outputDecoder.decode(output, { stream: true });
    if (this.outputBatch) {
      if (text) this.outputBatch.write(text);
    } else {
      this.renderFallbackOutput();
    }
    if (actualOutputBytes > this._maxOutputBytes && !this.outputLimitReported) {
      this.outputLimitReported = true;
      this.reportError(new TerminalBoundsError("output", this._maxOutputBytes, actualOutputBytes));
    }
  }

  private async writeSink(sink: TerminalSink, bytes: TerminalBytes, broadcast: boolean): Promise<void> {
    if (typeof sink === "function") {
      await sink(cloneBytes(bytes));
    } else if (isWritableStream(sink)) {
      await (broadcast ? this.getBroadcastSinkWriter(sink) : this.getSinkWriter(sink)).write(cloneBytes(bytes));
    } else {
      await sink.write(cloneBytes(bytes));
    }
  }

  private async writeClipboard(text: string): Promise<boolean> {
    const lifecycle = this.lifecycleGeneration;
    const source = this.sourceGeneration;
    const sink = this.sinkGeneration;
    const provider = this.clipboardGeneration;
    const clipboard = this._clipboard ?? (typeof navigator !== "undefined" ? navigator.clipboard : undefined);
    if (!clipboard?.writeText) {
      this.reportError(new TerminalError("clipboard", "clipboard write is unavailable"));
      return false;
    }
    try {
      await clipboard.writeText(text);
      return true;
    } catch (error) {
      if (
        lifecycle === this.lifecycleGeneration &&
        source === this.sourceGeneration &&
        sink === this.sinkGeneration &&
        provider === this.clipboardGeneration
      )
        this.reportError(new TerminalError("clipboard", String(error)));
      return false;
    }
  }

  private getSinkWriter(stream: WritableStream<TerminalBytes>): WritableStreamDefaultWriter<TerminalBytes> {
    return (this.sinkWriter ??= stream.getWriter());
  }

  private getBroadcastSinkWriter(stream: WritableStream<TerminalBytes>): WritableStreamDefaultWriter<TerminalBytes> {
    return (this.broadcastSinkWriter ??= stream.getWriter());
  }

  private releaseSinkWriter(): void {
    this.sinkWriter?.releaseLock();
    this.sinkWriter = null;
  }

  private releaseBroadcastSinkWriter(): void {
    this.broadcastSinkWriter?.releaseLock();
    this.broadcastSinkWriter = null;
  }

  private dispatchInput(bytes: TerminalBytes): void {
    this.dispatchEvent(new CustomEvent<TerminalBytes>("terminal-input", { detail: cloneBytes(bytes) }));
  }

  private reportError(error: unknown): void {
    const normalized = error instanceof TerminalError ? error : new TerminalError("stream", String(error));
    this.dispatchEvent(new CustomEvent<TerminalError>("terminal-error", { detail: normalized }));
  }

  private handleSpecialKey(event: KeyboardEvent): boolean {
    const terminal = this.terminal;
    if (
      !terminal ||
      event.type === "keyup" ||
      event.isComposing ||
      event.keyCode === 229 ||
      event.shiftKey ||
      event.ctrlKey ||
      event.altKey ||
      event.metaKey
    )
      return false;
    const keypad =
      terminal.modes.applicationKeypadMode &&
      event.location === KeyboardEvent.DOM_KEY_LOCATION_NUMPAD &&
      !event.getModifierState("NumLock")
        ? APPLICATION_KEYPAD.get(event.code)
        : undefined;
    const suffix = keypad ?? PF_KEYS.get(event.key) ?? (this.vt52Keyboard ? CURSOR_KEYS.get(event.key) : undefined);
    if (!suffix) return false;
    event.preventDefault();
    const prefix = this.vt52Keyboard ? (keypad ? "\x1b?" : "\x1b") : "\x1bO";
    if (event.type === "keydown") terminal.input(prefix + suffix, true);
    return true;
  }

  private readonly onPaste = (event: ClipboardEvent): void => {
    if (!this.reviewPaste) return;
    event.preventDefault();
    event.stopPropagation();
    const text = event.clipboardData?.getData("text/plain");
    if (text) void this.paste(text);
  };

  private readonly onKeyDown = (event: KeyboardEvent): void => {
    if (cameFromXtermHelper(event) || (this.terminal && event.target !== this)) {
      return;
    }
    if (
      this.ime.isComposing ||
      event.isComposing ||
      event.keyCode === 229 ||
      event.metaKey ||
      this.handleSpecialKey(event)
    ) {
      return;
    }
    const bytes = keyBytes(event, this.terminal?.modes.applicationCursorKeysMode ?? false);
    if (!bytes) {
      return;
    }
    event.preventDefault();
    void this.send(bytes).catch(() => undefined);
  };

  private cancelComposition(): void {
    this.ime.cancel();
    this.helperComposition?.cancel();
  }

  private readonly onCompositionStart = (event: CompositionEvent): void => {
    if (this.connected && !this._readOnly && !this.restoring && !cameFromXtermHelper(event)) {
      this.ime.start(event.data);
    }
  };

  private readonly onCompositionUpdate = (event: CompositionEvent): void => {
    if (!cameFromXtermHelper(event)) {
      this.ime.update(event.data);
    }
  };

  private readonly onCompositionEnd = (event: CompositionEvent): void => {
    if (!cameFromXtermHelper(event)) {
      this.ime.end(event.data);
    }
  };

  private readonly onCompositionCancel = (event: Event): void => {
    if (!cameFromXtermHelper(event)) {
      this.ime.cancel();
    }
  };

  private readonly onBlur = (event: FocusEvent): void => {
    if (!cameFromXtermHelper(event)) {
      this.ime.blur();
    }
  };
}

function keyBytes(event: KeyboardEvent, applicationCursorKeys: boolean): TerminalBytes | null {
  const cursor = CURSOR_KEYS.get(event.key);
  if (cursor) {
    const application = applicationCursorKeys && !event.shiftKey && !event.altKey && !event.ctrlKey;
    return toBinary((application ? "\x1bO" : "\x1b[") + cursor);
  }
  const named: Record<string, string> = {
    Enter: "\r",
    Backspace: "\x7f",
    Tab: "\t",
    Escape: "\x1b",
    Home: "\x1b[H",
    End: "\x1b[F",
    Delete: "\x1b[3~",
    PageUp: "\x1b[5~",
    PageDown: "\x1b[6~",
  };
  let value = named[event.key] ?? (event.key.length === 1 && !event.ctrlKey && !event.altKey ? event.key : null);
  if (event.ctrlKey && event.key.length === 1) {
    const code = event.key.toUpperCase().charCodeAt(0);
    if (code >= 64 && code <= 95) {
      value = String.fromCharCode(code & 31);
    }
  }
  if (event.altKey && event.key.length === 1) {
    value = `\x1b${event.key}`;
  }
  return value === null ? null : toBinary(value);
}

export function defineTerminalElement(tagName = TERMINAL_TAG_NAME): typeof ScoplenTerminalElement | undefined {
  if (typeof customElements === "undefined") {
    return undefined;
  }
  const existing = customElements.get(tagName);
  if (existing) {
    return existing as typeof ScoplenTerminalElement;
  }
  customElements.define(tagName, ScoplenTerminalElement);
  return ScoplenTerminalElement;
}

if (typeof customElements !== "undefined" && !customElements.get(TERMINAL_TAG_NAME)) {
  customElements.define(TERMINAL_TAG_NAME, ScoplenTerminalElement);
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-empty-object-type
  interface HTMLElementEventMap extends TerminalElementEventMap {}
}
