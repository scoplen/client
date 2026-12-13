// SPDX-License-Identifier: Apache-2.0
import { ScoplenTerminalElement, type TerminalBytes } from "@scoplen/terminal";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const plain = Array.from({ length: 4000 }, (_, i) => i.toString(36).padStart(5, "0")).join("");
const lines = Array.from({ length: 900 }, (_, i) => "record " + i + " " + "+".repeat(i % 41)).join("\r\n");

beforeEach(() => {
  vi.stubGlobal("matchMedia", () => ({ matches: false, addListener() {}, removeListener() {} }));
});

afterEach(() => {
  document.body.replaceChildren();
  vi.unstubAllGlobals();
});

async function mount(scrollback = 6) {
  const element = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  element.profile = { scrollback };
  document.body.append(element);
  await element.restore({ version: 1, columns: 17, rows: 4, data: "" });
  const replies: string[] = [];
  const output: string[] = [];
  element.sink = (bytes) => {
    replies.push(decoder.decode(bytes));
  };
  element.addEventListener("terminal-output", (event) => output.push(decoder.decode((event as CustomEvent).detail)));
  let receive!: (bytes: TerminalBytes) => void;
  element.source = {
    subscribe(emit) {
      receive = emit;
    },
  };
  return { element, replies, output, write: (text: string) => receive(encoder.encode(text)) };
}

it("reports parser bells without mistaking a split OSC terminator for a bell or sending input", async () => {
  const { element, write, replies } = await mount();
  const bell = vi.fn();
  element.addEventListener("terminal-bell", bell);
  write("\x1b]0;title");
  write("\x07");
  await element.serialize();
  expect(bell).not.toHaveBeenCalled();
  const clock = vi.spyOn(performance, "now").mockReturnValue(500);
  try {
    write("ready\x07\x07");
    await element.serialize();
    expect(bell).toHaveBeenCalledTimes(1);
    clock.mockReturnValue(1499);
    write("\x07");
    await element.serialize();
    expect(bell).toHaveBeenCalledTimes(1);
    clock.mockReturnValue(1500);
    write("\x07");
    await element.serialize();
    expect(bell).toHaveBeenCalledTimes(2);
    expect(replies).toEqual([]);
  } finally {
    clock.mockRestore();
  }
});

it("suppresses stale, read-only, restored and replayed bells without disabling the next source", async () => {
  const { element, write } = await mount();
  const bell = vi.fn();
  element.addEventListener("terminal-bell", bell);
  await element.serialize();
  write("stale\x07");
  element.source = { subscribe: () => undefined };
  await element.serialize();
  element.readOnly = true;
  element.source = { subscribe: (emit) => emit(encoder.encode("read-only\x07")) };
  await element.serialize();
  element.source = null;
  element.sink = null;
  element.readOnly = false;
  await element.restore({ version: 1, columns: 17, rows: 4, data: "saved\x07" });
  element.remove();
  document.body.append(element);
  let receive!: (bytes: TerminalBytes) => void;
  element.source = {
    subscribe: (emit) => {
      receive = emit;
    },
  };
  await element.serialize();
  expect(bell).not.toHaveBeenCalled();
  receive(encoder.encode("fresh\x07"));
  await element.serialize();
  expect(bell).toHaveBeenCalledTimes(1);
});

async function render(prefix: string, content: string, step: number, scrollback: number) {
  const { element, replies, output, write } = await mount(scrollback);
  write(prefix);
  for (let offset = 0; offset < content.length; offset += step) write(content.slice(offset, offset + step));
  write("\x1b[6n");
  const snapshot = await element.serialize();
  await element.send(encoder.encode("x"));
  expect(replies.at(-1)).toBe("x");
  expect(decoder.decode(element.getOutput())).toBe(prefix + content + "\x1b[6n");
  expect(output.join("")).toBe(prefix + content + "\x1b[6n");
  element.remove();
  return { snapshot, replies };
}

it.each([
  ["pending wrap", "x".repeat(17), plain, 0],
  ["partial first row", "shell> ", plain, 8],
  ["a prompt in the last frame", "shell> ", plain + "\r\nnext> ", 8],
  ["colored prompt", "\x1b[?2004h\x1b[32m$ ", lines, 12],
  ["bell at a colored prompt", "\x1b[32mready\x07$ ", plain, 8],
  ["BEL-terminated title", "\x1b]0;title\x07$ ", lines, 8],
  ["ST-terminated icon and title", "\x1b]1;host\x1b\\\x1b]2;working directory\x1b\\\x1b[32m$ ", plain, 8],
  ["title followed by a margin", "\x1b]2;host\x07\x1b[2;4r\x1b[2;1H", lines, 6],
  ["split title terminator", "\x1b]2;host\x1b", "\\\x1b[?7l" + plain, 6],
  ["mixed line endings", "\x1b[6n", lines + "\ractive\nlast line", 15],
  ["carriage returns", "shell> ", "progress\r".repeat(1700), 6],
  ["wrapping disabled", "\x1b[?7l", plain, 6],
  ["scrolling region", "fixed heading\x1b[2;4r\x1b[2;1H", lines, 6],
  ["fragmented control", "\x1b[", "?7l" + plain, 6],
] as const)("preserves every retained row and cursor report for %s", async (_, prefix, content, scrollback) => {
  const reference = await render(prefix, content, 256, scrollback);
  expect(await render(prefix, content, 8192, scrollback)).toEqual(reference);
});

it("drains a pending burst on serialization even without a subsequent control sequence", async () => {
  const { element, write } = await mount();
  write(plain);
  const snapshot = await element.serialize();
  expect(snapshot.data).toContain(plain.slice(-10));
  expect(snapshot.data).not.toContain(plain.slice(0, 8));
});

it("finds retained log records after batching and omits records outside scrollback", async () => {
  const { element, write } = await mount();
  write(lines);
  await element.serialize();
  expect(element.findNext("record 899")).toBe(true);
  expect(element.findNext("record 100")).toBe(false);
});

it.each([256, 8192])("searches a soft-wrapped suffix whose first row scrolled out at %i byte chunks", async (step) => {
  const { element, write } = await mount();
  for (let i = 0; i < plain.length; i += step) write(plain.slice(i, i + step));
  const before = await element.serialize();
  const text = plain.slice(-8);
  expect(element.findNext(text)).toBe(true);
  element.clearSearch();
  expect(element.findPrevious(text)).toBe(true);
  const writeText = vi.fn();
  element.clipboard = { writeText };
  expect(await element.copySelection()).toBe(true);
  expect(writeText).toHaveBeenCalledWith(text);
  element.clearSearch();
  expect(element.findNext(plain.slice(0, 8))).toBe(false);
  expect(await element.serialize()).toEqual(before);
  write("\x1b[?1049h\x1b[Heditor");
  await element.serialize();
  expect(element.findNext("editor")).toBe(true);
  write("\x1b[?1049l");
  await element.serialize();
  expect(element.findNext(text)).toBe(true);
});

it("orders a pending burst before source replacement and refuses stale status replies", async () => {
  const { element, write, replies } = await mount();
  write(plain);
  element.source = { subscribe: (emit) => emit(encoder.encode("\r\nnext\x1b[6n")) };
  const snapshot = await element.serialize();
  await element.send(encoder.encode("x"));
  expect(snapshot.data).toContain(plain.slice(-8));
  expect(snapshot.data).toContain("next");
  expect(replies).toEqual(["\x1b[4;5R", "x"]);
});

it.each([256, 8192])("clears queued scrollback before the next source at %i byte chunks", async (step) => {
  const { element, write } = await mount();
  const before = lines + "\r\nready> ";
  for (let i = 0; i < before.length; i += step) write(before.slice(i, i + step));
  element.clearOutput();
  expect(element.getOutput()).toHaveLength(0);
  element.source = { subscribe: (emit) => emit(encoder.encode("next\r\nNEW")) };
  const snapshot = await element.serialize();
  expect(snapshot.data).toContain("ready> next");
  expect(snapshot.data).toContain("NEW");
  expect(snapshot.data).not.toContain("record 898");
  expect(element.findNext("record 898")).toBe(false);
  const writeText = vi.fn();
  element.clipboard = { writeText };
  expect(await element.copyAll()).toBe(true);
  expect(writeText.mock.calls[0]![0]).not.toContain("record 898");
  expect(decoder.decode(element.getOutput())).toBe("next\r\nNEW");
});

it("clears a selection immediately and keeps the new prompt when writing again", async () => {
  const { element, write } = await mount();
  write("first\r\nready> ");
  await element.serialize();
  expect(element.findNext("first")).toBe(true);
  element.clearOutput();
  expect(element.findNext("first")).toBe(false);
  write("next\r\n");
  expect((await element.serialize()).data).toContain("ready> next");
});

it.each([
  ["erase", "\x1b[2K", false],
  ["same-width overwrite", "\rTHIRD", true],
  ["alternate screen", "\x1b[?1049h", false],
] as const)("drops cached search results after a %s without cursor movement", async (_, update, replacement) => {
  const { element, write } = await mount();
  write("first");
  await element.serialize();
  expect(element.findNext("first")).toBe(true);
  element.clearSearch();
  write(update);
  await element.serialize();
  expect(element.findNext("first")).toBe(false);
  expect(element.findPrevious("THIRD")).toBe(replacement);
});

it("keeps short echoes ordered after repeated bursts and keyboard input", async () => {
  const { element, write, replies } = await mount();
  element.focusInput();
  const input = element.shadowRoot!.querySelector("textarea")!;
  for (const key of ["a", "b", "c"]) {
    write(plain);
    write("\r\nready");
    input.dispatchEvent(new KeyboardEvent("keydown", { key, keyCode: key.toUpperCase().charCodeAt(0), bubbles: true }));
    write("\r\necho-" + key + "\x1b[6n");
    const snapshot = await element.serialize();
    expect(snapshot.data).toContain(plain.slice(-10));
    expect(snapshot.data).toContain("ready");
    expect(snapshot.data).toContain("echo-" + key);
  }
  await element.send(encoder.encode("x"));
  expect(replies).toEqual(["a", "\x1b[4;7R", "b", "\x1b[4;7R", "c", "\x1b[4;7R", "x"]);
});
