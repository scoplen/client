// SPDX-License-Identifier: Apache-2.0
import { spawn } from "node:child_process";
import { ScoplenTerminalElement, type TerminalBytes } from "@scoplen/terminal";

const encoder = new TextEncoder();
let terminal: ScoplenTerminalElement;
let receive: (bytes: TerminalBytes) => void;

beforeEach(async () => {
  vi.stubGlobal("matchMedia", () => ({ matches: false, addListener() {}, removeListener() {} }));
  terminal = document.createElement("scoplen-terminal") as ScoplenTerminalElement;
  document.body.append(terminal);
  await terminal.restore({ version: 1, rows: 25, columns: 80, data: "" });
  terminal.source = {
    subscribe: (callback) => {
      receive = callback;
    },
  };
});

afterEach(() => {
  terminal.remove();
  vi.unstubAllGlobals();
});

it("reports its cell grid across column changes and keeps other window operations disabled", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += new TextDecoder().decode(bytes);
  };
  for (const [mode, columns] of [
    ["", 80],
    ["\x1b[?3h", 132],
    ["\x1b[?3l", 80],
  ] as const) {
    replies = "";
    receive(encoder.encode(mode + "\x1b[8;50;150t\x1b[3;1;1t\x1b[13t\x1b[14t\x1b[16t\x1b[19t\x1b[20t\x1b[21t\x1b[18t"));
    const snapshot = await terminal.serialize();
    expect([snapshot.rows, snapshot.columns]).toEqual([25, columns]);
    await vi.waitFor(() => expect(replies).toBe("\x1b[8;25;" + columns + "t"));
  }
});

it("restores the shell text and saved cursor after leaving a full-screen application", async () => {
  let copied = "";
  let replies = "";
  terminal.clipboard = {
    readText: async () => "",
    writeText: async (text) => {
      copied = text;
    },
  };
  terminal.sink = (bytes) => {
    replies += new TextDecoder().decode(bytes);
  };
  receive(encoder.encode("shell> \x1b[?1049h\x1b[2J\x1b[Hactive editor"));
  await terminal.serialize();
  await terminal.copyAll();
  expect(copied.trimEnd()).toBe("active editor");
  receive(encoder.encode("\x1b[?1049l\x1b[6nnext"));
  await terminal.serialize();
  await terminal.copyAll();
  expect(copied.trimEnd()).toBe("shell> next");
  await vi.waitFor(() => expect(replies).toBe("\x1b[1;8R"));
});

it("reports the last visible column until the next character wraps", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += new TextDecoder().decode(bytes);
  };
  const queries = "\x1b[6n\x1b[?6n";
  for (const width of [80, 132]) {
    replies = "";
    const mode = width === 80 ? "" : "\x1b[?3h";
    receive(encoder.encode(mode + "\x1b[2;" + (width - 1) + "HA" + queries + "B" + queries + "C" + queries));
    await terminal.serialize();
    const margin = "\x1b[2;" + width + "R\x1b[?2;" + width + "R";
    await vi.waitFor(() => expect(replies).toBe(margin + margin + "\x1b[3;2R\x1b[?3;2R"));
  }
});

if (process.env.SCOPLEN_TEST_ESCTEST === "1") {
  it(
    "passes upstream cursor reporting, wrapping and saved-position checks over SSH",
    { timeout: 180_000 },
    async () => {
      const runner = spawn(process.execPath, ["scripts/run-esctest.mjs"], { stdio: ["pipe", "pipe", "inherit"] });
      const result = new Promise<number | null>((resolve, reject) => {
        runner.once("error", reject);
        runner.once("close", resolve);
      });
      let trace = "";
      runner.stdout.on("data", (chunk: Buffer) => {
        trace = (trace + chunk.toString("latin1")).slice(-8192);
        receive(new Uint8Array(chunk));
      });
      terminal.sink = (bytes) =>
        new Promise<void>((resolve, reject) => {
          runner.stdin.write(bytes, (error) => (error ? reject(error) : resolve()));
        });
      try {
        expect(await result, trace).toBe(0);
        expect(trace).toContain("DECRCTests.test_SaveRestoreCursor_AltVsMain");
        expect(trace).toContain("SCORCTests.test_SaveRestoreCursor_AltVsMain");
        expect(trace).toContain("DECSET_DECAWM_Tests.test_DECSET_DECAWM_CursorAtRightMargin");
        expect(trace).toContain("DECDSRTests.test_DECDSR_DECXCPR");
        expect(trace).toContain("*** 4 tests passed, 0 known bugs, 0 tests failed ***");
      } finally {
        runner.stdin.end();
        await result;
      }
    },
  );
}
