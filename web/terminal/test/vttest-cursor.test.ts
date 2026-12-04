// SPDX-License-Identifier: Apache-2.0
import { spawn } from "node:child_process";
import { ScoplenTerminalElement, type TerminalBytes } from "@scoplen/terminal";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
let terminal: ScoplenTerminalElement;
let emit: (bytes: TerminalBytes) => void;

beforeEach(async () => {
  vi.stubGlobal("matchMedia", () => ({ matches: false, addListener() {}, removeListener() {} }));
  terminal = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  document.body.append(terminal);
  await terminal.restore({ version: 1, columns: 80, rows: 24, data: "" });
  terminal.source = {
    subscribe(onChunk) {
      emit = onChunk;
    },
  };
});

afterEach(() => {
  terminal.remove();
  vi.unstubAllGlobals();
});

it("reports positions from the active origin across margin, buffer and reset changes", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += decoder.decode(bytes);
  };
  async function check(move: string, row: number, column: number) {
    replies = "";
    emit(encoder.encode(move + "\x1b[6n"));
    await terminal.serialize();
    await vi.waitFor(() => expect(replies).toBe("\x1b[" + row + ";" + column + "R"));
  }

  await check("\x1b[5;1H", 5, 1);
  await check("\x1b[?6h\x1b[4;18r\x1b[5;1H", 5, 1);
  await check("\x1b[18;4r", 5, 1); // Reversed margins leave the region intact.
  await check("\x1b[?6l\x1b[8;5H", 8, 5);
  await check("\x1b[?6h\x1b[?1049h\x1b[7;20r\x1b[4;6H", 4, 6);
  await check("\x1b[?1049l\x1b[?6h\x1b[6;3H", 6, 3);
  await check("\x1b[?1049h\x1b[3;8H", 3, 8); // The new alternate buffer has full-page margins.
  await check("\x1b[4;18r\x1b[!p\x1b[?6h\x1b[5;7H", 5, 7);
  await check("\x1b[4;18r\x1bc\x1b[?6h\x1b[5;8H", 5, 8);
  await check("\x1b[4;18r\x1b[5;2H", 5, 2);
  terminal.profile = { ...terminal.profile, scrollback: 200 };
  await check("\x1b[5;2H", 5, 2);
  await check("\x1b[4;18r\x1b[5;2H", 5, 2);
  const source = terminal.source;
  const sink = terminal.sink;
  terminal.source = null;
  terminal.sink = null;
  await terminal.restore({ version: 1, columns: 80, rows: 24, data: "" });
  terminal.source = source;
  terminal.sink = sink;
  await check("\x1b[?6h\x1b[5;2H", 5, 2);
});

it("clamps relative cursor movement to the edges of an 80-column page", async () => {
  let copied = "";
  terminal.clipboard = {
    readText: async () => "",
    writeText: async (text) => {
      copied = text;
    },
  };
  emit(encoder.encode("\x1b[1;1H\x1b[99A\x1b[99D1\x1b[99C2\x1b[99B3\x1b[99D4"));
  await terminal.serialize();
  await terminal.copyAll();
  const rows = copied.replaceAll("\r\n", "\n").split("\n").slice(-24);
  expect(rows[0]).toBe("1" + " ".repeat(78) + "2");
  expect(rows.slice(1, -1)).toEqual(Array<string>(22).fill(""));
  expect(rows[23]).toBe("4" + " ".repeat(78) + "3");
});

type Visit = (keys: string, marker: string) => Promise<string>;

async function withVttest(run: (visit: Visit) => Promise<void>) {
  const runner = spawn(process.execPath, ["scripts/run-vttest.mjs"], { stdio: ["pipe", "pipe", "inherit"] });
  const result = new Promise<number | null>((resolve, reject) => {
    runner.once("error", reject);
    runner.once("close", resolve);
  });
  let freshOutput = "";
  let copied = "";
  async function visit(keys: string, marker: string) {
    freshOutput = "";
    if (keys) await terminal.send(encoder.encode(keys));
    const deadline = Date.now() + 120_000;
    for (;;) {
      // Successive pages can display the same prompt and even the same picture.
      const wroteMarker = freshOutput.includes(marker);
      await terminal.serialize();
      await terminal.copyAll();
      const screen = copied.replaceAll("\r\n", "\n").split("\n").slice(-24).join("\n");
      if (wroteMarker && screen.includes(marker)) return screen;
      if (runner.exitCode !== null || runner.signalCode !== null || Date.now() >= deadline) {
        throw new Error("vttest did not display " + marker + "\n" + screen);
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }

  let input = "";
  try {
    terminal.clipboard = {
      readText: async () => "",
      writeText: async (text) => {
        copied = text;
      },
    };
    terminal.sink = async (bytes) => {
      input += decoder.decode(bytes);
      await new Promise<void>((resolve, reject) => {
        runner.stdin.write(bytes, (err) => (err ? reject(err) : resolve()));
      });
    };
    runner.stdout.on("data", (bytes: Buffer) => {
      freshOutput = (freshOutput + bytes.toString("latin1")).slice(-65536);
      emit(new Uint8Array(bytes));
    });
    await visit("", "Test of terminal reports");
    await run(visit);
    await terminal.send(encoder.encode("0\r"));
    expect(await result).toBe(0);
    return input;
  } finally {
    runner.stdin.end();
    await result;
  }
}

if (process.env.SCOPLEN_TEST_VTTEST === "1") {
  it(
    "answers the upstream vttest status and cursor-position queries over a live SSH PTY",
    { timeout: 180_000 },
    async () => {
      let report = "";
      const input = await withVttest(async (visit) => {
        await visit("6\r", "Device Status Report (DSR)");
        report = await visit("3\r", "Push <RETURN>");
        await visit("\r", "Device Status Report (DSR)");
        await visit("0\r", "Test of terminal reports");
      });
      expect(report).toContain('means "TERMINAL OK"');
      expect(report.match(/-- OK/g)).toHaveLength(2);
      expect(input).toContain("\x1b[0n\x1b[5;1R\x1b[5;1R");
    },
  );

  it("renders the complete vttest cursor-movement frame at 80 columns", { timeout: 180_000 }, async () => {
    const stars = "*".repeat(80);
    const plus = "*" + "+".repeat(78) + "*";
    const empty = "*+" + " ".repeat(76) + "+*";
    const side = "*+" + " ".repeat(8);
    const end = " ".repeat(8) + "+*";
    const frame = side + "E".repeat(60) + end;
    const message = (text: string) => side + "E " + text.padEnd(56) + " E" + end;
    const gap = Array<string>(6).fill(empty);
    const expected = [
      stars,
      plus,
      ...gap,
      frame,
      message(""),
      message("The screen should be cleared,  and have an unbroken bor-"),
      message("der of *'s and +'s around the edge,   and exactly in the"),
      message("middle  there should be a frame of E's around this  text"),
      message("with  one (1) free position around it.    Push <RETURN>"),
      message(""),
      frame,
      ...gap,
      plus,
      stars,
    ];
    const frames: string[] = [];
    await withVttest(async (visit) => {
      // Both vttest widths are fixed at 80 in this PTY.
      frames.push(await visit("1\r", "Push <RETURN>"));
      frames.push(await visit("\r", "Push <RETURN>"));
      for (let page = 0; page < 4; page++) await visit("\r", "Push <RETURN>");
      await visit("\r", "Test of terminal reports");
    });
    for (const screen of frames) expect(screen.split("\n")).toEqual(expected);
  });
}
