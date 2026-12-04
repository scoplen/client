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

if (process.env.SCOPLEN_TEST_VTTEST === "1") {
  it(
    "answers the upstream vttest status and cursor-position queries over a live SSH PTY",
    { timeout: 180_000 },
    async () => {
      const runner = spawn(process.execPath, ["scripts/run-vttest.mjs"], { stdio: ["pipe", "pipe", "inherit"] });
      const result = new Promise<number | null>((resolve, reject) => {
        runner.once("error", reject);
        runner.once("close", resolve);
      });
      let input = "";
      let copied = "";
      async function waitForText(text: string) {
        const deadline = Date.now() + 120_000;
        for (;;) {
          await terminal.serialize();
          await terminal.copyAll();
          const screen = copied.replaceAll("\r\n", "\n").split("\n").slice(-24).join("\n");
          if (screen.includes(text)) return screen;
          if (runner.exitCode !== null || runner.signalCode !== null || Date.now() >= deadline) {
            throw new Error("vttest did not display " + text + "\n" + screen);
          }
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
      }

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
        runner.stdout.on("data", (bytes: Buffer) => emit(new Uint8Array(bytes)));
        await waitForText("Test of terminal reports");
        await terminal.send(encoder.encode("6\r"));
        await waitForText("Device Status Report (DSR)");
        await terminal.send(encoder.encode("3\r"));
        const report = await waitForText("Push <RETURN>");
        await terminal.send(encoder.encode("\r"));
        await waitForText("Device Status Report (DSR)");
        await terminal.send(encoder.encode("0\r"));
        await waitForText("Test of terminal reports");
        await terminal.send(encoder.encode("0\r"));
        expect(await result).toBe(0);
        expect(report).toContain('means "TERMINAL OK"');
        expect(report.match(/-- OK/g)).toHaveLength(2);
        expect(input).toContain("\x1b[0n\x1b[5;1R\x1b[5;1R");
      } finally {
        runner.stdin.end();
        await result;
      }
    },
  );
}
