// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { ScoplenTerminalElement, type TerminalBytes } from "@scoplen/terminal";
import { Unicode15Provider } from "../src/unicode15";

beforeEach(() => {
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addListener() {},
    removeListener() {},
    addEventListener() {},
    removeEventListener() {},
  }));
});

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
});

async function terminal(columns = 10) {
  const element = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  const errors: unknown[] = [];
  element.addEventListener("terminal-error", (event) => errors.push((event as CustomEvent).detail));
  document.body.append(element);
  await element.restore({ version: 1, columns, rows: 4, data: "" });
  const replies: string[] = [];
  element.sink = (bytes) => {
    replies.push(new TextDecoder().decode(bytes));
  };
  expect(errors).toEqual([]);
  return { element, replies, errors };
}

describe("Unicode 15 widths", () => {
  it("matches an independent dense reference over every Unicode codepoint offline", () => {
    const provider = new Unicode15Provider();
    const widths = Uint8Array.from({ length: 0x110000 }, (_, point) => provider.wcwidth(point));
    // Reference: SHA-256 of one width byte per codepoint, generated independently
    // with Python csv/bytearray directly from the checksum-pinned UCD inputs.
    // This oracle does not use the production range tables or binary search.
    expect(createHash("sha256").update(widths).digest("hex")).toBe(
      "300f7f806f4a4c2e145566cf5e4b2f34aad756b5ad30ab36bfd192b9cddb3d90",
    );
    expect(provider.version).toBe("15");
    expect(provider.wcwidth(0)).toBe(0);
    expect(provider.wcwidth(0x1f)).toBe(0);
    expect(provider.wcwidth(0x7f)).toBe(0);
    expect(provider.wcwidth(0x9f)).toBe(0);
    expect(provider.wcwidth(0xa0)).toBe(1);
    expect(provider.wcwidth(0xad)).toBe(1);
  });

  it.each([
    ["Unicode 15 emoji", "\u{1fae8}X", 4],
    ["CJK", "中X", 4],
    ["supplementary CJK", "\u{30000}X", 4],
    ["fullwidth", "ＡX", 4],
    ["ambiguous stays narrow", "·X", 3],
    ["soft hyphen stays narrow", "\u00adX", 3],
    ["combining acute", "e\u0301X", 3],
    ["Unicode 15 combining mark", "e\u{1e4ec}X", 3],
    ["wide combining cell", "\u{1fae8}\u0301X", 4],
    ["format character", "a\u200dX", 3],
    ["Hangul Jamo", "\u1100\u1161\u11a8X", 4],
    ["variation selector preserves codepoint widths", "☀\ufe0fX", 3],
    ["ZWJ preserves codepoint widths", "👩\u200d💻X", 6],
  ])("reports the correct cursor after %s through the public source and sink", async (_, text, column) => {
    const { element, replies, errors } = await terminal();
    element.source = { subscribe: (emit) => emit(new TextEncoder().encode(`${text}\x1b[6n`)) };
    const snapshot = await element.serialize();
    await vi.waitFor(() => expect(replies).toEqual([`\x1b[1;${column.toString()}R`]));
    expect(snapshot.data).toContain(text);
    expect(errors).toEqual([]);
  });

  it("preserves xterm's leading combining-cell behavior without a base", async () => {
    const { element, replies, errors } = await terminal();
    element.source = { subscribe: (emit) => emit(new TextEncoder().encode("\u0301X\x1b[6n")) };
    expect((await element.serialize()).data).toContain("X");
    // xterm allocates a cell when a leading mark has no occupied base to join.
    await vi.waitFor(() => expect(replies).toEqual(["\x1b[1;3R"]));
    expect(errors).toEqual([]);
  });

  it("keeps UTF-8 and combining cells intact across byte chunks", async () => {
    const { element, replies, errors } = await terminal();
    const bytes = new TextEncoder().encode("\u{1fae8}\u0301X\x1b[6n");
    element.source = {
      subscribe(emit) {
        for (const byte of bytes) emit(Uint8Array.of(byte));
      },
    };
    expect((await element.serialize()).data).toContain("\u{1fae8}\u0301X");
    await vi.waitFor(() => expect(replies).toEqual(["\x1b[1;4R"]));
    expect(errors).toEqual([]);
  });

  it.each(["\u3000", "\u{20000}", "\u{30000}", "\u{1f600}"])(
    "preserves %s across UTF-8 splits at 0x80",
    async (text) => {
      const width = new TextEncoder().encode(text).length;
      const bytes = new TextEncoder().encode(text + "X\x1b[6n");
      for (let split = 1; split < width; split++) {
        const { element, replies, errors } = await terminal();
        element.source = {
          subscribe(emit) {
            emit(bytes.slice(0, split));
            for (const byte of bytes.slice(split)) emit(Uint8Array.of(byte));
          },
        };
        const snapshot = await element.serialize();
        expect(snapshot.data).toContain(text + "X");
        expect([...element.getOutput()]).toEqual([...bytes]);
        await vi.waitFor(() => expect(replies).toEqual(["\x1b[1;4R"]));
        expect(errors).toEqual([]);
        element.remove();
      }
    },
  );

  it.each(["stream", "iterator"])("renders a truncated %s tail before completion and on replay", async (kind) => {
    const { element, errors, replies } = await terminal();
    const bytes = new TextEncoder().encode("A\u4e2d").slice(0, -1);
    const completed = new Promise<void>((resolve) => element.addEventListener("terminal-complete", () => resolve()));
    const chunks: number[][] = [];
    element.addEventListener("terminal-output", (event) =>
      chunks.push([...(event as CustomEvent<TerminalBytes>).detail]),
    );
    element.source =
      kind === "stream"
        ? new ReadableStream<TerminalBytes>({
            start(controller) {
              controller.enqueue(bytes);
              controller.close();
            },
          })
        : (async function* () {
            yield bytes;
          })();
    await completed;
    expect((await element.serialize()).data).toBe("A\ufffd");
    element.source = null;
    element.remove();
    document.body.append(element);
    expect((await element.serialize()).data).toBe("A\ufffd");
    expect([...element.getOutput()]).toEqual([...bytes]);
    expect(chunks).toEqual([[...bytes]]);
    expect(replies).toEqual([]);
    expect(errors).toEqual([]);
  });

  it("does not finish a detached source's partial character with bytes from a new stream", async () => {
    const { element, replies } = await terminal();
    const bytes = new TextEncoder().encode("\u4e2dX\x1b[6n");
    element.source = { subscribe: (emit) => emit(bytes.slice(0, 2)) };
    await element.serialize();
    element.source = { subscribe: (emit) => emit(bytes.slice(2)) };
    const snapshot = await element.serialize();
    expect(snapshot.data).not.toContain("\u4e2d");
    expect(snapshot.data).toContain("\ufffdX");
    await vi.waitFor(() => expect(replies).toEqual(["\x1b[1;3R"]));
    element.source = null;
    element.remove();
    document.body.append(element);
    expect((await element.serialize()).data).toBe(snapshot.data);
    expect([...element.getOutput()]).toEqual([...bytes]);
  });

  it("keeps completed UTF-8 boundaries through byte retention, rollover and a smaller limit", async () => {
    const { element } = await terminal();
    element.maxOutputBytes = 8;
    const bytes = new TextEncoder().encode("prefix\u4e2dX");
    const completed = new Promise<void>((resolve) => element.addEventListener("terminal-complete", () => resolve()));
    element.source = (async function* () {
      yield bytes.slice(0, 8);
    })();
    await completed;
    element.source = { subscribe: (emit) => emit(bytes.slice(8)) };
    element.source = null;
    expect((await element.serialize()).data).toContain("\ufffd\ufffdX");
    element.maxOutputBytes = 4;
    element.remove();
    document.body.append(element);
    expect((await element.serialize()).data).toBe("\ufffd\ufffdX");
    expect([...element.getOutput()]).toEqual([...bytes.slice(-4)]);
    element.source = { subscribe: (emit) => emit(bytes.slice(-4)) };
    element.source = null;
    element.remove();
    document.body.append(element);
    expect((await element.serialize()).data).toBe("\u4e2dX");
  });

  it("keeps the xterm grid and Unicode widths when WebGL2 context creation fails", async () => {
    vi.stubGlobal("WebGL2RenderingContext", vi.fn());
    const contexts = vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    try {
      const { element, replies, errors } = await terminal();
      const text = "\u00ad\x1b[32mX\x1b[0m\r\n\u{1f469}\u200d\x1b[35m\u{1f4bb}\x1b[32mX\x1b[6n";
      element.source = { subscribe: (emit) => emit(new TextEncoder().encode(text)) };
      await element.serialize();
      expect(contexts.mock.calls.some(([kind]) => kind === "webgl2")).toBe(true);
      await vi.waitFor(() => expect(replies).toEqual(["\x1b[2;6R"]));
      const rows = element.shadowRoot?.querySelector(".xterm-rows");
      await vi.waitFor(() => expect(rows?.textContent).toContain("\u00adX"));
      element.clipboard = { writeText: async () => undefined };
      expect(await element.copyAll()).toBe(true);
      const widths = Array.from(rows!.querySelectorAll("span"))
        .filter((span) => /[\u00ad\u200d]/u.test(span.textContent))
        .map((span) => span.style.width);
      expect(widths).toEqual(["10%", "20%"]);
      expect(errors).toEqual([]);
    } finally {
      contexts.mockRestore();
    }
  });

  it("wraps a wide cell with one column left and restores its exact rendered state", async () => {
    const { element, replies } = await terminal();
    element.source = { subscribe: (emit) => emit(new TextEncoder().encode("123456789\u{1fae8}X\x1b[6n")) };
    const snapshot = await element.serialize();
    await vi.waitFor(() => expect(replies).toEqual(["\x1b[2;4R"]));
    expect(snapshot.data).toContain("123456789");
    expect(snapshot.data).toContain("\u{1fae8}X");
    element.remove();

    const restored = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
    document.body.append(restored);
    await restored.restore(snapshot);
    expect(await restored.serialize()).toEqual(snapshot);
    const restoredReplies: string[] = [];
    restored.sink = (bytes) => {
      restoredReplies.push(new TextDecoder().decode(bytes));
    };
    restored.source = { subscribe: (emit) => emit(new TextEncoder().encode("\x1b[6n")) };
    await restored.serialize();
    await vi.waitFor(() => expect(restoredReplies).toEqual(["\x1b[2;4R"]));
  });

  it("keeps an empty wrapped row blank when the next cell is wide", async () => {
    const { element, replies } = await terminal();
    element.source = { subscribe: (emit) => emit(new TextEncoder().encode("\x1b[1;10H\u{30000}X\x1b[6n")) };
    const snapshot = await element.serialize();
    await vi.waitFor(() => expect(replies).toEqual(["\x1b[2;4R"]));
    element.source = null;
    element.sink = null;
    await element.restore(snapshot);
    expect(await element.serialize()).toEqual(snapshot);
    let text = "";
    element.clipboard = {
      writeText: async (value) => {
        text = value;
      },
    };
    expect(await element.copyAll()).toBe(true);
    expect(text.trim()).toBe("\u{30000}X");
  });

  it("re-registers Unicode 15 when the element reconnects and replays output", async () => {
    const { element, replies, errors } = await terminal();
    let emit: (bytes: TerminalBytes) => void = () => undefined;
    element.source = {
      subscribe: (onChunk) => {
        emit = onChunk;
      },
    };
    emit(new TextEncoder().encode("\u{1fae8}\u0301X"));
    await element.serialize();
    element.remove();
    document.body.append(element);
    emit(new TextEncoder().encode("\x1b[6n"));
    expect((await element.serialize()).data).toContain("\u{1fae8}\u0301X");
    await vi.waitFor(() => expect(replies).toEqual(["\x1b[1;4R"]));
    expect(errors).toEqual([]);
  });
});
