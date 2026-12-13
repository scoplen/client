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

it("answers device status requests on the requesting session only", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += new TextDecoder().decode(bytes);
  };
  const secondary = vi.fn();
  const copied = vi.fn();
  terminal.broadcastSink = secondary;
  terminal.addEventListener("terminal-broadcast-input", copied);
  expect(await terminal.setBroadcastInput(true, () => true)).toBe(true);
  receive(encoder.encode("\x1b[5n\x1b[6n\x1b[?6n\x1b[?15n\x1b[?25n\x1b[?26n\x1b[?55n\x1b[?56n"));
  receive(encoder.encode("\x1b[?62n\x1b[?63;12"));
  receive(encoder.encode("3n\x1b[?75n\x1b[?85n"));
  await terminal.serialize();
  await terminal.send(encoder.encode("A"));
  expect(secondary.mock.calls.map(([bytes]) => new TextDecoder().decode(bytes))).toEqual(["A"]);
  expect(copied).toHaveBeenCalledTimes(1);
  expect(replies).toBe(
    "\x1b[0n\x1b[1;1R\x1b[?1;1R\x1b[?11n\x1b[?21n\x1b[?27;0n\x1b[?53n\x1b[?57;0n" +
      "\x1b[0*{\x1bP123!~0000\x1b\\\x1b[?70n\x1b[?83nA",
  );
});

it("keeps xterm's own reports off the broadcast path but copies identical pasted bytes", async () => {
  const primary: string[] = [];
  const secondary: string[] = [];
  const decoder = new TextDecoder();
  terminal.sink = (bytes) => {
    primary.push(decoder.decode(bytes));
  };
  terminal.broadcastSink = (bytes) => {
    secondary.push(decoder.decode(bytes));
  };
  const copied = vi.fn();
  terminal.addEventListener("terminal-broadcast-input", copied);
  expect(await terminal.setBroadcastInput(true, () => true)).toBe(true);
  receive(encoder.encode("\x1b[c\x1b[>c\x1b[18t\x1b[4$p\x1b[?7$p\x1bP$qr\x1b\\"));
  receive(encoder.encode("\x1b]4;0;?;1;?\x07\x1b]10;?\x07\x1b]11;?\x07\x1b]12;?\x07\x1b[?1004h"));
  await terminal.serialize();
  await terminal.paste("\x1b[8;25;80t");
  expect(primary.slice(0, 6)).toEqual([
    "\x1b[?1;2c",
    "\x1b[>0;276;0c",
    "\x1b[8;25;80t",
    "\x1b[4;2$y",
    "\x1b[?7;1$y",
    "\x1bP1$r1;25r\x1b\\",
  ]);
  expect(primary.slice(6, 11).map((data) => data.split("rgb:")[0])).toEqual([
    "\x1b]4;0;",
    "\x1b]4;1;",
    "\x1b]10;",
    "\x1b]11;",
    "\x1b]12;",
  ]);
  expect(primary.slice(11)).toEqual(["\x1b[O", "\x1b[8;25;80t"]);
  expect(secondary).toEqual(["\x1b[8;25;80t"]);
  expect(copied).toHaveBeenCalledTimes(1);
});

it("reports the program's cursor shape and blink state without broadcasting them", async () => {
  const primary: string[] = [];
  const secondary = vi.fn();
  terminal.sink = (bytes) => {
    primary.push(new TextDecoder().decode(bytes));
  };
  terminal.broadcastSink = secondary;
  await terminal.setBroadcastInput(true, () => true);
  const query = "\x1bP$q q\x1b\\\x1b[?12$p";
  for (let style = 1; style <= 6; style++) {
    receive(encoder.encode("\x1b[" + style + " q" + query));
  }
  await terminal.serialize();
  await vi.waitFor(() => expect(primary).toHaveLength(12));
  expect(primary).toEqual(
    [1, 2, 3, 4, 5, 6].flatMap((style) => ["\x1bP1$r" + style + " q\x1b\\", "\x1b[?12;" + (style % 2 ? 1 : 2) + "$y"]),
  );
  expect(secondary).not.toHaveBeenCalled();
});

it("retains the program cursor across resizes and profile edits until a cursor or terminal reset", async () => {
  const primary: string[] = [];
  terminal.sink = (bytes) => {
    primary.push(new TextDecoder().decode(bytes));
  };
  const query = "\x1bP$q q\x1b\\";
  receive(encoder.encode("\x1b[4 q\x1b[?3h" + query));
  await terminal.serialize();
  terminal.profile = { cursorStyle: "bar", cursorBlink: true, scrollback: 512 };
  receive(encoder.encode(query + "\x1b[0 q" + query));
  receive(encoder.encode("\x1b[3 q\x1b[!p" + query + "\x1b[6 q\x1bc" + query));
  await terminal.serialize();
  await vi.waitFor(() => expect(primary).toHaveLength(5));
  expect(primary).toEqual([4, 4, 5, 5, 5].map((style) => "\x1bP1$r" + style + " q\x1b\\"));
});

it("ignores invalid cursor styles and discards an override when restoring offline output", async () => {
  const primary = vi.fn();
  terminal.sink = primary;
  const query = "\x1bP$q q\x1b\\";
  receive(encoder.encode("\x1b[3 q\x1b[7 q\x1b[1;2 q\x1b[6:1 q" + query));
  await terminal.serialize();
  await vi.waitFor(() => expect(primary).toHaveBeenCalledTimes(1));
  terminal.source = null;
  terminal.sink = null;
  await terminal.restore({ version: 1, rows: 25, columns: 80, data: query });
  terminal.sink = primary;
  terminal.source = { subscribe: (emit) => emit(encoder.encode(query)) };
  await terminal.serialize();
  await vi.waitFor(() => expect(primary).toHaveBeenCalledTimes(2));
  expect(primary.mock.calls.map(([bytes]) => new TextDecoder().decode(bytes))).toEqual([
    "\x1bP1$r3 q\x1b\\",
    "\x1bP1$r2 q\x1b\\",
  ]);
});

it("requires the new session to request its own focus reports", async () => {
  const received: string[] = [];
  terminal.sink = (bytes) => {
    received.push(new TextDecoder().decode(bytes));
  };
  const secondary = vi.fn();
  terminal.broadcastSink = secondary;
  await terminal.setBroadcastInput(true, () => true);
  receive(encoder.encode("\x1b[?1004h"));
  await terminal.serialize();
  await terminal.send(encoder.encode("x"));
  expect(received).toEqual(["\x1b[O", "x"]);
  terminal.source = {
    subscribe: (callback) => {
      receive = callback;
    },
  };
  await terminal.serialize();
  terminal.focusInput();
  receive(encoder.encode("\x1b[?7;1004h"));
  await terminal.serialize();
  terminal.shadowRoot?.querySelector("textarea")?.blur();
  await terminal.send(encoder.encode("y"));
  expect(received).toEqual(["\x1b[O", "x", "\x1b[I", "\x1b[O", "y"]);
  expect(secondary.mock.calls.map(([bytes]) => new TextDecoder().decode(bytes))).toEqual(["x", "y"]);
});

it("drops automatic xterm replies from stale output and replay after reattachment", async () => {
  const oldSink = vi.fn();
  const current = vi.fn();
  terminal.sink = oldSink;
  const queries = "\x1b[c\x1b[>c\x1b[18t\x1b[4$p\x1b[?7$p\x1bP$qm\x1b\\\x1b]11;?\x07";
  receive(encoder.encode(queries));
  terminal.sink = current;
  receive(encoder.encode(queries));
  terminal.source = {
    subscribe: (callback) => {
      receive = callback;
    },
  };
  terminal.readOnly = true;
  receive(encoder.encode(queries));
  terminal.readOnly = false;
  await terminal.serialize();
  terminal.remove();
  document.body.append(terminal);
  receive(encoder.encode("\x1b[18t"));
  await terminal.serialize();
  await terminal.send(encoder.encode("X"));
  expect(oldSink).not.toHaveBeenCalled();
  expect(current.mock.calls.map(([bytes]) => new TextDecoder().decode(bytes))).toEqual(["\x1b[8;24;80t", "X"]);
});

it("ignores invalid device status parameters and suppresses offline and replaced-session reports", async () => {
  const oldSink = vi.fn();
  const current = vi.fn();
  terminal.sink = oldSink;
  receive(encoder.encode("\x1b[?15n\x1b[6n"));
  terminal.sink = current;
  receive(encoder.encode("\x1b[?25n\x1b[5n"));
  terminal.source = {
    subscribe: (callback) => {
      receive = callback;
    },
  };
  receive(encoder.encode("\x1b[?26n"));
  terminal.readOnly = true;
  receive(encoder.encode("\x1b[?56n\x1b[?6n"));
  terminal.readOnly = false;
  receive(encoder.encode("\x1b[?26;5n\x1b[?63;1:2n\x1b[?63;1;2n\x1b[?999n\x1b[6;7n\x1b[?6:8n"));
  await terminal.serialize();
  expect(oldSink).not.toHaveBeenCalled();
  expect(current).not.toHaveBeenCalled();
  terminal.remove();
  document.body.append(terminal);
  receive(encoder.encode("\x1b[?63n"));
  await terminal.serialize();
  await terminal.send(encoder.encode("B"));
  expect(current.mock.calls.map(([bytes]) => new TextDecoder().decode(bytes))).toEqual(["\x1bP0!~0000\x1b\\", "B"]);
});

it("does not complete a previous source's unfinished report request", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += new TextDecoder().decode(bytes);
  };
  receive(encoder.encode("\x1b[?63;4"));
  terminal.source = { subscribe: (emit) => emit(encoder.encode("2n\x1b[6n")) };
  expect((await terminal.serialize()).data).toContain("2n");
  await terminal.send(encoder.encode("Z"));
  expect(replies).toBe("\x1b[1;3RZ");
});

it("drops a queued device reply when its source goes away while the sink is busy", async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  let replies = "";
  terminal.sink = async (bytes) => {
    replies += new TextDecoder().decode(bytes);
    await gate;
  };
  const pending = terminal.send(encoder.encode("X"));
  receive(encoder.encode("\x1b[?15n"));
  await terminal.serialize();
  terminal.source = { subscribe: (emit) => emit(encoder.encode("\x1b[?25n")) };
  release();
  await pending;
  await terminal.serialize();
  await terminal.send(encoder.encode("Y"));
  expect(replies).toBe("X\x1b[?21nY");
});

if (process.env.SCOPLEN_TEST_ESCTEST === "1") {
  it(
    "passes upstream cursor, mode reporting, wrapping and saved-position checks over SSH",
    { timeout: 180_000 },
    async () => {
      const secondary = vi.fn();
      terminal.broadcastSink = secondary;
      await terminal.setBroadcastInput(true, () => true);
      const runner = spawn(process.execPath, ["scripts/run-esctest.mjs"], { stdio: ["pipe", "pipe", "inherit"] });
      const result = new Promise<number | null>((resolve, reject) => {
        runner.once("error", reject);
        runner.once("close", resolve);
      });
      let trace = "";
      runner.stdout.on("data", (chunk: Buffer) => {
        trace = (trace + chunk.toString("latin1")).slice(-32768);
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
        expect(trace).toContain("DECDSRTests.test_DECDSR_DECCKSR");
        for (const mode of [
          "ANSI_IRM",
          "ANSI_LNM",
          "DEC_DECCKM",
          "DEC_DECCOLM",
          "DEC_DECOM",
          "DEC_DECAWM",
          "DEC_DECTCEM",
          "DEC_DECNKM",
        ]) {
          expect(trace).toContain("DECRQMTests.test_DECRQM_" + mode);
        }
        for (const setting of ["DECSCA", "DECSTBM", "DECSCUSR"]) {
          expect(trace).toContain("DECRQSSTests.test_DECRQSS_" + setting);
        }
        expect(trace).toContain("*** 24 tests passed, 0 known bugs, 0 tests failed ***");
        await terminal.serialize();
        expect(secondary).not.toHaveBeenCalled();
      } finally {
        runner.stdin.end();
        await result;
      }
    },
  );
}
