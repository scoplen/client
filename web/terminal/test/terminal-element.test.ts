// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import {
  ScoplenTerminalElement,
  TerminalBackpressureError,
  TerminalBoundsError,
  TerminalDisconnectedError,
  type TerminalBytes,
} from "@scoplen/terminal";

function mount(options: { source?: ScoplenTerminalElement["source"]; sink?: ScoplenTerminalElement["sink"] } = {}) {
  const element = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  element.source = options.source ?? null;
  element.sink = options.sink ?? null;
  document.body.append(element);
  return element;
}

afterEach(() => {
  document.body.replaceChildren();
});

const flush = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

describe("ScoplenTerminalElement", () => {
  it("loads xterm styles inside its shadow root", () => {
    const element = mount();
    const stylesheet = element.shadowRoot?.querySelector('link[rel="stylesheet"]');
    expect(stylesheet).toBeInstanceOf(HTMLLinkElement);
    expect(stylesheet?.getAttribute("href")).toMatch(/xterm\.css$/);
  });

  it("ships host and fallback styles in the same package stylesheet without an inline style", () => {
    const element = document.createElement("scoplen-terminal");
    expect(element.shadowRoot?.querySelector("style")).toBeNull();
    const css = readFileSync("dist/xterm.css", "utf8");
    expect(css).toContain(".xterm-helper-textarea");
    expect(css).toMatch(/\.xterm \.xterm-viewport\s*\{[^}]*overflow:\s*hidden/);
    expect(css).toContain(":host(:focus-visible)");
    for (const selector of [".terminal-host", ".fallback-output", ".broadcast-indicator[hidden]"])
      expect(css).toContain(selector);
  });

  it("preserves a host-provided accessible label", () => {
    const element = document.createElement("scoplen-terminal");
    element.setAttribute("aria-label", "SSH terminal output");
    document.body.append(element);
    expect(element.getAttribute("aria-label")).toBe("SSH terminal output");
  });

  it("keeps output binary, renders text, and reports only an actual bound overflow", () => {
    let emit: ((chunk: TerminalBytes) => void) | undefined;
    const source = {
      subscribe(onChunk: (chunk: TerminalBytes) => void) {
        emit = onChunk;
        return () => undefined;
      },
    };
    const element = mount({ source });
    element.maxOutputBytes = 3;
    const errors: unknown[] = [];
    element.addEventListener("terminal-error", (event) => errors.push((event as CustomEvent).detail));
    emit?.(new Uint8Array([0x68, 0xc3, 0xa9]));
    emit?.(new Uint8Array([0x21]));
    expect([...element.getOutput()]).toEqual([0xc3, 0xa9, 0x21]);
    expect(element.shadowRoot?.querySelector("pre")?.textContent).toBe("é!");
    expect(errors).toHaveLength(1);
    expect(errors[0]).toBeInstanceOf(TerminalBoundsError);
  });

  it("keeps cancelled UTF-8 tails out of the fallback preview, search and copy", async () => {
    const bytes = new TextEncoder().encode("A\u4e2dX");
    const element = mount({ source: { subscribe: (emit) => emit(bytes.slice(0, 3)) } });
    element.source = null;
    expect(element.shadowRoot?.querySelector("pre")?.textContent).toBe("A");
    element.source = { subscribe: (emit) => emit(bytes.slice(3)) };
    expect(element.shadowRoot?.querySelector("pre")?.textContent).toBe("A\ufffdX");
    expect(element.findNext("\u4e2d")).toBe(false);
    expect(element.findPrevious("\ufffdX")).toBe(true);
    const writeText = vi.fn();
    element.clipboard = { writeText };
    expect(await element.copyAll()).toBe(true);
    expect(writeText).toHaveBeenCalledWith("A\ufffdX");
    expect([...element.getOutput()]).toEqual([...bytes]);
  });

  it("unsubscribes a source on disconnect and can attach again", () => {
    let subscriptions = 0;
    let cancellations = 0;
    let emit: ((chunk: TerminalBytes) => void) | undefined;
    const source = {
      subscribe(onChunk: (chunk: TerminalBytes) => void) {
        subscriptions += 1;
        emit = onChunk;
        return () => {
          cancellations += 1;
        };
      },
    };
    const element = mount({ source });
    expect(subscriptions).toBe(1);
    element.remove();
    expect(cancellations).toBe(1);
    emit?.(new Uint8Array([0x78]));
    expect(element.getOutput()).toHaveLength(0);
    document.body.append(element);
    expect(subscriptions).toBe(2);
    element.source = null;
    expect(cancellations).toBe(2);
  });

  it("ignores a late subscription callback after switching back to the same source", () => {
    const callbacks: ((bytes: TerminalBytes) => void)[] = [];
    const source = {
      subscribe(emit: (bytes: TerminalBytes) => void) {
        callbacks.push(emit);
      },
    };
    const element = mount({ source });
    const output = vi.fn();
    element.addEventListener("terminal-output", output);
    element.source = null;
    element.source = source;
    callbacks[0]!(new Uint8Array([1]));
    callbacks[1]!(new Uint8Array([2]));
    expect(output).toHaveBeenCalledOnce();
    expect([...element.getOutput()]).toEqual([2]);
  });

  it.each(["chunk", "end"])("discards a reader or iterator's pending %s after replacement", async (result) => {
    for (const source of [
      new ReadableStream<TerminalBytes>({
        start(controller) {
          if (result === "chunk") controller.enqueue(new Uint8Array([1]));
          controller.close();
        },
      }),
      (async function* () {
        if (result === "chunk") yield new Uint8Array([1]);
      })(),
    ]) {
      const element = mount({ source });
      const completed = vi.fn();
      element.addEventListener("terminal-complete", completed);
      element.source = { subscribe: (emit) => emit(new Uint8Array([2])) };
      await flush();
      expect(completed).not.toHaveBeenCalled();
      expect([...element.getOutput()]).toEqual([2]);
      element.remove();
    }
  });

  it("keeps the new subscription when the first chunk synchronously replaces its source", () => {
    const element = mount();
    const oldStop = vi.fn();
    const newStop = vi.fn();
    element.addEventListener(
      "terminal-output",
      () => {
        element.source = { subscribe: () => newStop };
      },
      { once: true },
    );
    element.source = {
      subscribe(emit) {
        emit(new Uint8Array([1]));
        return oldStop;
      },
    };
    expect(oldStop).toHaveBeenCalledOnce();
    expect(newStop).not.toHaveBeenCalled();
    expect(element.getOutput()).toHaveLength(0);
    element.remove();
    expect(newStop).toHaveBeenCalledOnce();
  });

  it("subscribes only once when aborting the old source installs a new one", () => {
    const replacement = { subscribe: vi.fn() };
    const element = mount();
    element.source = {
      subscribe(_, { signal }) {
        signal.addEventListener("abort", () => {
          element.source = replacement;
        });
      },
    };
    element.source = null;
    expect(element.source).toBe(replacement);
    expect(replacement.subscribe).toHaveBeenCalledOnce();
  });

  it("accepts an unchanged confirmation and refuses new requests while read-only", async () => {
    const primary = vi.fn<(bytes: TerminalBytes) => void>();
    const secondary = vi.fn<(bytes: TerminalBytes) => void>();
    const element = mount({ sink: primary });
    element.broadcastSink = secondary;
    const confirm = vi.fn(async () => true);
    element.readOnly = true;
    expect(await element.setBroadcastInput(true, confirm)).toBe(false);
    expect(confirm).not.toHaveBeenCalled();
    element.readOnly = false;
    const pending = element.setBroadcastInput(true, confirm);
    element.sink = primary;
    element.broadcastSink = secondary;
    expect(await pending).toBe(true);
    await element.send(new Uint8Array([8]));
    expect(primary).toHaveBeenCalledOnce();
    expect(secondary).toHaveBeenCalledOnce();
  });

  it.each(["primary", "secondary", "source", "read-only", "reconnect", "disable", "new request", "dispose"])(
    "does not enable broadcast from an old confirmation after %s",
    async (change) => {
      const primary = vi.fn<(bytes: TerminalBytes) => void>();
      const secondary = vi.fn<(bytes: TerminalBytes) => void>();
      const element = mount({ sink: primary });
      element.broadcastSink = secondary;
      let approve!: (answer: boolean) => void;
      const pending = element.setBroadcastInput(
        true,
        () =>
          new Promise<boolean>((resolve) => {
            approve = resolve;
          }),
      );
      if (change === "primary") {
        element.sink = null;
        element.sink = primary;
      } else if (change === "secondary") {
        element.broadcastSink = null;
        element.broadcastSink = secondary;
      } else if (change === "source") {
        element.source = { subscribe: vi.fn() };
        element.source = null;
      } else if (change === "read-only") {
        element.readOnly = true;
        element.readOnly = false;
      } else if (change === "reconnect") {
        element.remove();
        document.body.append(element);
      } else if (change === "disable") await element.setBroadcastInput(false);
      else if (change === "new request") await element.setBroadcastInput(true, () => false);
      else await element.dispose();
      approve(true);
      expect(await pending).toBe(false);
      expect(element.broadcastInput).toBe(false);
      expect(element.shadowRoot?.querySelector<HTMLElement>("[part='broadcast-indicator']")?.hidden).toBe(true);
      await element.send(new Uint8Array([7]));
      expect(primary).toHaveBeenCalledOnce();
      expect(secondary).not.toHaveBeenCalled();
    },
  );

  it.each(["source", "policy", "clipboard"])("discards a clipboard response after a %s round trip", async (change) => {
    const sink = vi.fn();
    const source = { subscribe: vi.fn() };
    const element = mount({ sink, source });
    const clipboard = { readText: async () => "old" };
    const review = vi.fn((text: string) => text);
    element.clipboard = clipboard;
    element.reviewPaste = review;
    const pending = element.paste();
    if (change === "source") {
      element.source = null;
      element.source = source;
    } else if (change === "policy") {
      element.reviewPaste = null;
      element.reviewPaste = review;
    } else {
      element.clipboard = null;
      element.clipboard = clipboard;
    }
    expect(await pending).toBe(false);
    expect(review).not.toHaveBeenCalled();
    expect(sink).not.toHaveBeenCalled();
    const current = element.paste();
    element.reviewPaste = review;
    element.clipboard = clipboard;
    expect(await current).toBe(true);
    expect(sink).toHaveBeenCalledOnce();
  });

  it("discards a pending review after switching away and back to the same review policy", async () => {
    const sink = vi.fn();
    const element = mount({ sink });
    const review = async (text: string) => text;
    element.reviewPaste = review;
    const pending = element.paste("old");
    element.reviewPaste = null;
    element.reviewPaste = review;
    expect(await pending).toBe(false);
    expect(sink).not.toHaveBeenCalled();
  });

  it.each(["source", "sink", "clipboard", "disconnect"])(
    "ignores late copy errors after a %s change",
    async (change) => {
      const element = mount();
      const errors = vi.fn();
      element.addEventListener("terminal-error", errors);
      const clipboard = { writeText: async () => Promise.reject(new Error("access denied")) };
      element.clipboard = clipboard;
      const old = element.copyAll();
      if (change === "source") element.source = { subscribe: vi.fn() };
      if (change === "sink") element.sink = vi.fn<(bytes: TerminalBytes) => void>();
      if (change === "clipboard") {
        element.clipboard = null;
        element.clipboard = clipboard;
      }
      if (change === "disconnect") element.remove();
      expect(await old).toBe(false);
      expect(errors).not.toHaveBeenCalled();
      if (change !== "disconnect") {
        expect(await element.copyAll()).toBe(false);
        expect(errors).toHaveBeenCalledOnce();
      }
    },
  );

  it("drops queued input and secondary copies when a replacement subscription reuses the sink", async () => {
    let finish!: () => void;
    const gate = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const primary = vi.fn(() => gate);
    const secondary = vi.fn();
    const source = { subscribe: vi.fn() };
    const element = mount({ sink: primary, source });
    element.broadcastSink = secondary;
    await element.setBroadcastInput(true, () => true);
    const first = element.send(new Uint8Array([1]));
    const stale = element.paste("old");
    await flush();
    expect(primary).toHaveBeenCalledOnce();
    element.source = source;
    finish();
    await first;
    expect(await stale).toBe(false);
    expect(primary).toHaveBeenCalledOnce();
    expect(secondary).not.toHaveBeenCalled();
    await element.send(new Uint8Array([3]));
    expect(primary).toHaveBeenCalledTimes(2);
    expect(secondary).toHaveBeenCalledExactlyOnceWith(new Uint8Array([3]));
  });

  it("ignores an obsolete confirmation failure without disabling a newer approval", async () => {
    const element = mount();
    const errors = vi.fn();
    element.addEventListener("terminal-error", errors);
    let reject!: (error: Error) => void;
    const pending = element.setBroadcastInput(
      true,
      () =>
        new Promise<boolean>((_, fail) => {
          reject = fail;
        }),
    );
    expect(await element.setBroadcastInput(true, () => true)).toBe(true);
    reject(new Error("previous confirmation closed"));
    expect(await pending).toBe(false);
    expect(element.broadcastInput).toBe(true);
    expect(errors).not.toHaveBeenCalled();
  });

  it("serializes sink writes and rejects input when the pending bound is full", async () => {
    const writes: number[][] = [];
    const resolvers: Array<() => void> = [];
    const sink = {
      write(chunk: TerminalBytes) {
        writes.push([...chunk]);
        return new Promise<void>((resolve) => resolvers.push(resolve));
      },
    };
    const element = mount({ sink });
    element.maxPendingWrites = 2;
    const first = element.send(new Uint8Array([1]));
    const second = element.send(new Uint8Array([2]));
    await expect(element.send(new Uint8Array([3]))).rejects.toBeInstanceOf(TerminalBackpressureError);
    await Promise.resolve();
    expect(writes).toEqual([[1]]);
    resolvers.shift()?.();
    await flush();
    expect(writes).toEqual([[1], [2]]);
    resolvers.shift()?.();
    await expect(first).resolves.toBeUndefined();
    await expect(second).resolves.toBeUndefined();
  });

  it.each(["direct", "via-null", "reused-after-null"])(
    "cancels queued input when a sink is replaced %s without affecting the replacement",
    async (replacement) => {
      for (const failed of [false, true]) {
        const oldWrites: number[][] = [];
        const newWrites: number[][] = [];
        const broadcasts: number[][] = [];
        const errors: unknown[] = [];
        let release!: () => void;
        let reject!: (reason: unknown) => void;
        const pending = new Promise<void>((resolve, fail) => {
          release = resolve;
          reject = fail;
        });
        const oldSink = (bytes: TerminalBytes) => {
          oldWrites.push([...bytes]);
          if (oldWrites.length === 1) return pending;
        };
        const element = mount({ sink: oldSink });
        element.broadcastSink = (bytes) => {
          broadcasts.push([...bytes]);
        };
        await element.setBroadcastInput(true, () => true);
        element.addEventListener("terminal-error", (event) => errors.push((event as CustomEvent).detail));
        const first = element.send(new Uint8Array([1]));
        const queued = element.send(new Uint8Array([2]));
        const cancelled = Promise.allSettled([first, queued]);
        await flush();
        expect(oldWrites).toEqual([[1]]);
        if (replacement !== "direct") element.sink = null;
        element.sink =
          replacement === "reused-after-null"
            ? oldSink
            : (bytes) => {
                newWrites.push([...bytes]);
              };
        const control = element.send(new Uint8Array([3]));
        if (failed) reject(new Error("old transport failed"));
        else release();
        for (const result of await cancelled) {
          expect(result.status).toBe("rejected");
          if (result.status === "rejected") expect(result.reason).toBeInstanceOf(TerminalDisconnectedError);
        }
        await expect(control).resolves.toBeUndefined();
        expect(oldWrites).toEqual(replacement === "reused-after-null" ? [[1], [3]] : [[1]]);
        expect(newWrites).toEqual(replacement === "reused-after-null" ? [] : [[3]]);
        expect(broadcasts).toEqual([[3]]);
        expect(errors).toEqual([]);
        element.remove();
      }
    },
  );

  it("keeps queued input when the same sink is assigned again", async () => {
    const writes: number[][] = [];
    const sink = (bytes: TerminalBytes) => {
      writes.push([...bytes]);
    };
    const element = mount({ sink });
    const pending = element.send(new Uint8Array([1]));
    element.sink = sink;
    await pending;
    expect(writes).toEqual([[1]]);
  });

  it.each([false, true])("fences pending input only when read-only actually changes to %s", async (readOnly) => {
    const writes: number[][] = [];
    let release!: () => void;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    const element = mount({
      sink: (bytes) => {
        writes.push([...bytes]);
        if (writes.length === 1) return pending;
      },
    });
    const results = Promise.allSettled([element.send(new Uint8Array([1])), element.send(new Uint8Array([2]))]);
    await flush();
    expect(writes).toEqual([[1]]);
    element.profile = { ...element.profile, fontSize: 16 };
    element.readOnly = false;
    if (readOnly) element.readOnly = true;
    release();
    const completed = await results;
    expect(writes).toEqual(readOnly ? [[1]] : [[1], [2]]);
    expect(completed.map((result) => result.status)).toEqual(
      readOnly ? ["rejected", "rejected"] : ["fulfilled", "fulfilled"],
    );
    if (readOnly) {
      for (const result of completed) {
        if (result.status === "rejected") expect(result.reason).toBeInstanceOf(TerminalDisconnectedError);
      }
    }
  });

  it("maps keyboard input to bytes at the sink boundary", async () => {
    const writes: number[][] = [];
    const element = mount({
      sink: (chunk) => {
        writes.push([...chunk]);
      },
    });
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "A", bubbles: true }));
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowUp", bubbles: true }));
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "c", ctrlKey: true, bubbles: true }));
    await flush();
    expect(writes).toEqual([[65], [13], [27, 91, 65], [3]]);
  });

  it("commits only compositionend text and never sends composition updates", async () => {
    const writes: string[] = [];
    const element = mount({
      sink: (chunk) => {
        writes.push(new TextDecoder().decode(chunk));
      },
    });
    element.dispatchEvent(new CompositionEvent("compositionstart", { data: "" }));
    element.dispatchEvent(new CompositionEvent("compositionupdate", { data: "n" }));
    element.dispatchEvent(new CompositionEvent("compositionupdate", { data: "ni" }));
    expect(writes).toEqual([]);
    element.dispatchEvent(new CompositionEvent("compositionend", { data: "你" }));
    await flush();
    expect(writes).toEqual(["你"]);
  });

  it("does not forward fallback candidate keys, including Enter with IME key code 229", async () => {
    const write = vi.fn();
    const element = mount({ sink: write });
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", keyCode: 229 }));
    element.dispatchEvent(new CompositionEvent("compositionstart"));
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown" }));
    element.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter" }));
    element.dispatchEvent(new CompositionEvent("compositionend", { data: "漢字" }));
    await flush();
    expect(write).toHaveBeenCalledTimes(1);
    expect(new TextDecoder().decode(write.mock.calls[0]![0])).toBe("漢字");
  });

  function enableXterm() {
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
    }));
  }

  it("keeps adjacent xterm compositions from crossing a sink change before the first timer", async () => {
    enableXterm();
    try {
      const first = vi.fn();
      const next = vi.fn();
      const element = mount({ sink: first });
      const helper = element.shadowRoot!.querySelector<HTMLTextAreaElement>(".xterm-helper-textarea")!;
      helper.dispatchEvent(new CompositionEvent("compositionstart"));
      helper.value = "한";
      helper.dispatchEvent(new CompositionEvent("compositionend", { data: "한" }));
      helper.dispatchEvent(new CompositionEvent("compositionstart"));
      helper.value = "한글";
      element.sink = next;
      await flush();
      helper.dispatchEvent(new CompositionEvent("compositionend", { data: "글" }));
      await flush();
      expect(first).not.toHaveBeenCalled();
      expect(next).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  describe.each(["host", "xterm"])("pending IME input on %s", (target) => {
    beforeEach(enableXterm);

    afterEach(() => {
      vi.unstubAllGlobals();
    });

    it.each(["source", "primary", "broadcast", "enable", "read-only", "blur", "cancel", "delayed", "dispose"])(
      "discards a stale commit after %s",
      async (change) => {
        const first = vi.fn();
        const secondary = vi.fn();
        const replacement = vi.fn();
        const element = mount({ sink: first });
        element.broadcastSink = secondary;
        if (change !== "enable") await element.setBroadcastInput(true, () => true);
        const helper = element.shadowRoot!.querySelector<HTMLTextAreaElement>(".xterm-helper-textarea")!;
        const input = target === "xterm" ? helper : element;
        const compose = (phase: string, text: string) => {
          if (target === "xterm" && phase === "compositionend") helper.value = text;
          input.dispatchEvent(new CompositionEvent(phase, { data: text, bubbles: true, composed: true }));
        };
        compose("compositionstart", "");
        compose("compositionupdate", "nihon");
        if (change === "source") element.source = { subscribe: () => undefined };
        if (change === "primary") {
          element.sink = replacement;
          element.sink = first;
        }
        if (change === "broadcast") element.broadcastSink = replacement;
        if (change === "enable") await element.setBroadcastInput(true, () => true);
        if (change === "read-only") {
          element.readOnly = true;
          element.readOnly = false;
        }
        if (change === "blur") input.dispatchEvent(new FocusEvent("blur"));
        if (change === "cancel") compose("compositioncancel", "");
        if (change === "dispose") await element.dispose();
        compose("compositionend", "日本");
        if (change === "delayed") element.sink = replacement;
        await flush();
        expect(first).not.toHaveBeenCalled();
        expect(secondary).not.toHaveBeenCalled();
        expect(replacement).not.toHaveBeenCalled();
        if (change === "dispose") return;
        element.sink = first;
        helper.value = "";
        compose("compositionstart", "");
        compose("compositionupdate", "한");
        element.sink = first;
        element.broadcastSink = change === "broadcast" ? replacement : secondary;
        compose("compositionend", "한글");
        await vi.waitFor(() => expect(first).toHaveBeenCalledTimes(1));
        expect(new TextDecoder().decode(first.mock.calls[0]![0])).toBe("한글");
        expect(change === "broadcast" ? replacement : secondary).toHaveBeenCalledTimes(1);
      },
    );
  });

  it("cancels composition on explicit cancellation and focus loss", async () => {
    const writes: string[] = [];
    const element = mount({
      sink: (chunk) => {
        writes.push(new TextDecoder().decode(chunk));
      },
    });
    element.dispatchEvent(new CompositionEvent("compositionstart", { data: "" }));
    element.dispatchEvent(new CompositionEvent("compositionupdate", { data: "候选" }));
    element.dispatchEvent(new CompositionEvent("compositioncancel", { data: "" }));
    element.dispatchEvent(new CompositionEvent("compositionend", { data: "候选" }));
    element.dispatchEvent(new CompositionEvent("compositionstart", { data: "" }));
    element.dispatchEvent(new CompositionEvent("compositionupdate", { data: "失焦" }));
    element.dispatchEvent(new FocusEvent("blur"));
    element.dispatchEvent(new CompositionEvent("compositionend", { data: "失焦" }));
    await flush();
    expect(writes).toEqual([]);
  });

  it("exposes a custom element constructor for direct consumers", () => {
    expect(document.createElement("scoplen-terminal")).toBeInstanceOf(ScoplenTerminalElement);
  });
});
