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
    emit(encoder.encode(move + "\x1b[6n\x1b[?6n"));
    await terminal.serialize();
    const position = row + ";" + column + "R";
    await vi.waitFor(() => expect(replies).toBe("\x1b[" + position + "\x1b[?" + position));
  }

  await check("\x1b[5;1H", 5, 1);
  await check("\x1b[?6h\x1b[4;18r\x1b[5;1H", 5, 1);
  await check("\x1b[18;4r", 5, 1); // Reversed margins leave the region intact.
  await check("\x1b[5;80HX", 5, 80); // The pending wrap is inside the active region.
  await check("Y", 6, 2);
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

it("executes cursor controls inside CSI and parses coordinates with leading zeros", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += decoder.decode(bytes);
  };
  // BS moves left before CUF moves two columns right. CR resets the column
  // before CUF completes, and VT advances a row before CUU completes.
  emit(encoder.encode("\x1b[00000004;00000003H\x1b[2\bC\x1b[6n\x1b[\r8C\x1b[6n\x1b[1\vA\x1b[6n"));
  await terminal.serialize();
  await vi.waitFor(() => expect(replies).toBe("\x1b[4;4R\x1b[4;9R\x1b[4;9R"));
});

it("switches between 80 and 132 columns, clears the page and homes the cursor", async () => {
  const columns: number[] = [];
  terminal.addEventListener("terminal-resize", (event) => columns.push(event.detail.columns));
  let copied = "";
  terminal.clipboard = {
    readText: async () => "",
    writeText: async (text) => {
      copied = text;
    },
  };
  emit(encoder.encode("\x1b[24;80Hold\x1b[?3hwide\x1b[1;132HZ"));
  expect((await terminal.serialize()).columns).toBe(132);
  await terminal.copyAll();
  expect(copied.trimEnd()).toBe("wide" + " ".repeat(127) + "Z");
  emit(encoder.encode("\x1b[?3lshort\x1b[8;40;180t\x1b[36t"));
  const snapshot = await terminal.serialize();
  expect([snapshot.columns, snapshot.rows]).toEqual([80, 24]);
  await terminal.copyAll();
  expect(copied.trimEnd()).toBe("short");
  expect(columns).toEqual([132, 80]);
});

it("keeps an ordinary pane width on a grouped reset and accepts a subsequent wide-mode request", async () => {
  const source = terminal.source;
  terminal.source = null;
  await terminal.restore({ version: 1, columns: 64, rows: 8, data: "" });
  terminal.source = source;
  let copied = "";
  terminal.clipboard = {
    readText: async () => "",
    writeText: async (text) => {
      copied = text;
    },
  };
  emit(encoder.encode("\x1b[3;6r\x1b[?6h\x1b[?3;6lX"));
  expect((await terminal.serialize()).columns).toBe(64);
  await terminal.copyAll();
  expect(copied.trimEnd()).toBe("X");
  emit(encoder.encode("\x1b[?3h"));
  expect((await terminal.serialize()).columns).toBe(132);
  emit(encoder.encode("\x1b[?3l"));
  expect((await terminal.serialize()).columns).toBe(80);
});

it("reports the actual column mode after fitting and restoring different grids", async () => {
  let reply = "";
  const source = terminal.source;
  const sink = (bytes: TerminalBytes) => {
    reply += decoder.decode(bytes);
  };
  terminal.sink = sink;
  async function report(sequence: string, state: number) {
    reply = "";
    emit(encoder.encode(sequence + "\x1b[?3$p"));
    await terminal.serialize();
    await vi.waitFor(() => expect(reply).toBe("\x1b[?3;" + state + "$y"));
  }
  await report("", 2);
  await report("\x1b[?3h", 1);
  for (const width of [64, 80]) {
    terminal.source = null;
    terminal.sink = null;
    await terminal.restore({ version: 1, columns: width, rows: 24, data: "" });
    terminal.source = source;
    terminal.sink = sink;
    await report(width === 64 ? "\x1b[?3;4l" : "", width === 64 ? 0 : 2);
  }
});

it("moves between configured tab stops and falls back to the right margin", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += decoder.decode(bytes);
  };
  emit(encoder.encode("\x1b[3g\x1b[1;7H\x1bH\x1b[1;13H\x1bH\x1b[1;19H\x1bH"));
  // Clear column 13. Parameters 1 and 2 leave the horizontal stop at 7 intact.
  emit(encoder.encode("\x1b[1;13H\x1b[0g\x1b[1;7H\x1b[1g\x1b[2g"));
  emit(encoder.encode("\x1b[3;1H\t\x1b[6n\t\x1b[6n\t\x1b[6n\x1b[2Z\x1b[6n"));
  await terminal.serialize();
  await vi.waitFor(() => expect(replies).toBe("\x1b[3;7R\x1b[3;19R\x1b[3;80R\x1b[3;7R"));
});

it("shifts text inside the editing row and discards cells beyond the right margin", async () => {
  let copied = "";
  terminal.clipboard = {
    readText: async () => "",
    writeText: async (text) => {
      copied = text.replaceAll("\r\n", "\n");
    },
  };
  emit(encoder.encode("\x1b[1;77HABCD\x1b[2;1Hother row\x1b[1;78H\x1b[4hX\x1b[4l"));
  await terminal.serialize();
  await terminal.copyAll();
  expect(copied.trimEnd()).toBe(" ".repeat(76) + "AXBC\nother row");
  emit(encoder.encode("\x1b[1;78H\x1b[P\x1b[2@"));
  await terminal.serialize();
  await terminal.copyAll();
  expect(copied.trimEnd()).toBe(" ".repeat(76) + "A  B\nother row");
});

function pressHostKey(key: string, extra: KeyboardEventInit = {}) {
  terminal.focus();
  expect(document.activeElement).toBe(terminal);
  expect(terminal.shadowRoot?.activeElement).toBeNull();
  terminal.dispatchEvent(new KeyboardEvent("keydown", { key, code: key, bubbles: true, cancelable: true, ...extra }));
}

it("sends the active cursor-key mode when the terminal host has focus", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += decoder.decode(bytes);
  };
  for (const [mode, prefix] of [
    ["\x1b[?1l", "\x1b["],
    ["\x1b[?1h", "\x1bO"],
    ["\x1b[?1l", "\x1b["],
  ]) {
    emit(encoder.encode(mode));
    await terminal.serialize();
    replies = "";
    for (const key of ["ArrowUp", "ArrowDown", "ArrowRight", "ArrowLeft"]) pressHostKey(key);
    for (const modifier of [{ shiftKey: true }, { altKey: true }, { ctrlKey: true }]) pressHostKey("ArrowUp", modifier);
    const arrows = ["A", "B", "C", "D"].map((suffix) => prefix + suffix).join("");
    await vi.waitFor(() => expect(replies).toBe(arrows + "\x1b[A".repeat(3)));
  }
});

function pressKey(code: string, key: string, keyCode: number, extra: KeyboardEventInit = {}) {
  terminal.focusInput();
  const target = terminal.shadowRoot?.activeElement;
  if (!(target instanceof HTMLTextAreaElement)) throw new Error("terminal input was not focused");
  const init = { code, key, keyCode, location: 3, bubbles: true, composed: true, cancelable: true, ...extra };
  if (target.dispatchEvent(new KeyboardEvent("keydown", init))) {
    const charCode = key === "Enter" ? 13 : key.length === 1 ? key.charCodeAt(0) : 0;
    if (charCode) target.dispatchEvent(new KeyboardEvent("keypress", { ...init, charCode }));
  }
  target.dispatchEvent(new KeyboardEvent("keyup", init));
}

it("distinguishes application keypad Enter and operators from ordinary typing", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += decoder.decode(bytes);
  };
  pressKey("NumpadEnter", "Enter", 13);
  emit(encoder.encode("\x1b="));
  await terminal.serialize();
  for (const [code, key, keyCode] of [
    ["NumpadEnter", "Enter", 13],
    ["NumpadMultiply", "*", 106],
    ["NumpadAdd", "+", 107],
    ["NumpadComma", ",", 108],
    ["NumpadSubtract", "-", 109],
    ["NumpadDivide", "/", 111],
    ["NumpadEqual", "=", 187],
  ] as const)
    pressKey(code, key, keyCode);
  pressKey("Enter", "Enter", 13, { location: 0 });
  pressKey("NumpadEnter", "Enter", 13, { modifierNumLock: true });
  emit(encoder.encode("\x1b>"));
  await terminal.serialize();
  pressKey("NumpadEnter", "Enter", 13);
  await vi.waitFor(() => expect(replies).toBe("\r\x1bOM\x1bOj\x1bOk\x1bOl\x1bOm\x1bOo\x1bOX\r\r\r"));
});

// With NumLock off the browser reports navigation keys for the physical digits.
const keypadDigits = [
  ["Insert", 45],
  ["End", 35],
  ["ArrowDown", 40],
  ["PageDown", 34],
  ["ArrowLeft", 37],
  ["Clear", 12],
  ["ArrowRight", 39],
  ["Home", 36],
  ["ArrowUp", 38],
  ["PageUp", 33],
] as const;

it("encodes physical digits and decimal in application mode at either focus target", async () => {
  let replies = "";
  terminal.sink = (bytes) => {
    replies += decoder.decode(bytes);
  };
  emit(encoder.encode("\x1b[?1;66h"));
  await terminal.serialize();
  for (const [digit, [key, keyCode]] of keypadDigits.entries()) {
    pressKey("Numpad" + digit, key, keyCode);
    pressHostKey(key, { code: "Numpad" + digit, keyCode, location: 3 });
  }
  pressKey("NumpadDecimal", "Delete", 46);
  pressHostKey("Delete", { code: "NumpadDecimal", keyCode: 46, location: 3 });
  const encoded = Array.from("pqrstuvwxyn", (suffix) => ("\x1bO" + suffix).repeat(2)).join("");
  await vi.waitFor(() => expect(replies).toBe(encoded));

  replies = "";
  pressKey("Numpad2", "2", 98, { modifierNumLock: true });
  pressKey("NumpadDecimal", ".", 110, { modifierNumLock: true });
  pressHostKey("ArrowDown");
  pressKey("Digit2", "2", 50, { location: 0 });
  emit(encoder.encode("\x1b[?66l"));
  await terminal.serialize();
  pressKey("Numpad2", "ArrowDown", 40);
  pressHostKey("Delete", { code: "NumpadDecimal", keyCode: 46, location: 3 });
  await vi.waitFor(() => expect(replies).toBe("2.\x1bOB2\x1bOB\x1b[3~"));
});

it("switches cursor, PF and keypad encodings with DECANM and resets on exit or restore", async () => {
  let replies = "";
  const sink = (bytes: TerminalBytes) => {
    replies += decoder.decode(bytes);
  };
  terminal.sink = sink;
  emit(encoder.encode("\x1b[?1;66h\x1b[?"));
  emit(encoder.encode("2l"));
  await terminal.serialize();
  pressHostKey("ArrowUp");
  pressKey("ArrowLeft", "ArrowLeft", 37, { location: 0 });
  pressHostKey("F1");
  pressKey("F4", "F4", 115, { location: 0 });
  pressKey("Numpad2", "ArrowDown", 40);
  pressHostKey("Enter", { code: "NumpadEnter", location: 3 });
  pressHostKey("ArrowRight", { ctrlKey: true });
  await vi.waitFor(() => expect(replies).toBe("\x1bA\x1bD\x1bP\x1bS\x1b?r\x1b?M\x1b[C"));

  for (const exit of ["\x1b<", "\x1b[?2h", "\x1b[!p", "\x1bc"]) {
    emit(encoder.encode("\x1b[?2l" + exit + "\x1b[?1;66h"));
    await terminal.serialize();
    replies = "";
    pressHostKey("ArrowUp");
    pressKey("NumpadEnter", "Enter", 13);
    await vi.waitFor(() => expect(replies).toBe("\x1bOA\x1bOM"));
  }
  emit(encoder.encode("\x1b[?2l"));
  await terminal.serialize();
  terminal.source = null;
  terminal.sink = null;
  await terminal.restore({ version: 1, columns: 80, rows: 24, data: "" });
  terminal.sink = sink;
  replies = "";
  pressHostKey("ArrowUp");
  await vi.waitFor(() => expect(replies).toBe("\x1b[A"));
});

it("leaves keypad modifiers, composition and read-only input to their existing handlers", async () => {
  const replies: string[] = [];
  terminal.sink = (bytes) => {
    replies.push(decoder.decode(bytes));
  };
  emit(encoder.encode("\x1b[?66h"));
  await terminal.serialize();
  for (const extra of [
    { shiftKey: true },
    { ctrlKey: true },
    { altKey: true },
    { metaKey: true },
    { isComposing: true },
  ]) {
    pressKey("NumpadEnter", "Enter", 13, extra);
  }
  pressKey("NumpadEnter", "Enter", 13);
  await vi.waitFor(() => expect(replies.filter((value) => value === "\x1bOM")).toHaveLength(1));
  terminal.readOnly = true;
  pressKey("NumpadEnter", "Enter", 13);
  await terminal.serialize();
  expect(replies.filter((value) => value === "\x1bOM")).toHaveLength(1);
});

type Visit = (keys: string | (() => void), marker: string, expectedColumns?: number) => Promise<string>;

async function withVttest(run: (visit: Visit) => Promise<void>) {
  const runner = spawn(process.execPath, ["scripts/run-vttest.mjs"], { stdio: ["pipe", "pipe", "inherit"] });
  const result = new Promise<number | null>((resolve, reject) => {
    runner.once("error", reject);
    runner.once("close", resolve);
  });
  let freshOutput = "";
  let copied = "";
  async function visit(keys: string | (() => void), marker: string, expectedColumns = 80) {
    freshOutput = "";
    if (typeof keys === "function") keys();
    else if (keys) await terminal.send(encoder.encode(keys));
    const deadline = Date.now() + 120_000;
    for (;;) {
      // Successive pages can display the same prompt and even the same picture.
      const wroteMarker = freshOutput.includes(marker);
      const snapshot = await terminal.serialize();
      await terminal.copyAll();
      // Copy joins soft-wrapped rows. The fixture runs in the C locale and
      // prints one cell per ASCII character, so split those logical lines.
      const chunks = new RegExp(".{1," + snapshot.columns + "}", "g");
      const screen = copied
        .replaceAll("\r\n", "\n")
        .split("\n")
        .flatMap((line) => line.match(chunks) ?? [""])
        .slice(-snapshot.rows)
        .map((line) => line.trimEnd())
        .join("\n");
      if (wroteMarker && screen.includes(marker)) {
        expect([snapshot.columns, snapshot.rows]).toEqual([expectedColumns, 24]);
        return screen;
      }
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
  it("recognizes host-focused arrow keys in both ANSI modes and VT52", { timeout: 180_000 }, async () => {
    await withVttest(async (visit) => {
      await visit("5\r", "Cursor Keys");
      await visit("4\r", "Cursor key mode RESET");
      for (const next of ["Cursor key mode SET", "VT52 Mode", "Push <RETURN>"]) {
        for (const direction of ["Up", "Down", "Right", "Left"])
          await visit(() => pressHostKey("Arrow" + direction), "(" + direction + " arrow key)");
        await visit("\t", next);
      }
      await visit("\r", "Cursor Keys");
      await visit("0\r", "Test of terminal reports");
    });
  });

  it("recognizes all 18 keys in the four upstream ANSI and VT52 keypad modes", { timeout: 180_000 }, async () => {
    await withVttest(async (visit) => {
      await visit("5\r", "Numeric Keypad");
      await visit("5\r", "ANSI Numeric mode");
      for (const [numeric, next] of [
        [true, "ANSI Application mode"],
        [false, "VT52 Numeric mode"],
        [true, "VT52 Application mode"],
        [false, "Push <RETURN>"],
      ] as const) {
        for (const [digit, [key, keyCode]] of keypadDigits.entries()) {
          await visit(
            () => {
              const code = "Numpad" + digit;
              if (numeric) pressKey(code, String(digit), 96 + digit, { modifierNumLock: true });
              else pressKey(code, key, keyCode);
            },
            "(Numeric " + digit + " key)",
          );
        }
        await visit(() => {
          if (numeric) pressKey("NumpadDecimal", ".", 110, { modifierNumLock: true });
          else pressKey("NumpadDecimal", "Delete", 46);
        }, "(Point key)");
        await visit(() => pressKey("NumpadComma", ",", 108), "(Comma key)");
        for (let fn = 1; fn <= 4; fn++)
          await visit(() => pressKey("F" + fn, "F" + fn, 111 + fn, { location: 0 }), "(PF" + fn + " key)");
        await visit(() => pressKey("NumpadEnter", "Enter", 13), "(ENTER key)");
        await visit(() => pressKey("NumpadSubtract", "-", 109), "(Minus key)");
        await visit("\t", next);
      }
      await visit("\r", "Numeric Keypad");
      await visit("0\r", "Test of terminal reports");
    });
  });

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

  it("renders all six upstream cursor-movement screens at their requested widths", { timeout: 180_000 }, async () => {
    function expectedFrame(width: number) {
      const stars = "*".repeat(width);
      const plus = "*" + "+".repeat(width - 2) + "*";
      const empty = "*+" + " ".repeat(width - 4) + "+*";
      const side = "*+" + " ".repeat((width - 64) / 2);
      const end = " ".repeat((width - 64) / 2) + "+*";
      const frame = side + "E".repeat(60) + end;
      const message = (text: string) => side + "E " + text.padEnd(56) + " E" + end;
      const gap = Array<string>(6).fill(empty);
      return [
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
    }
    const frames: string[] = [];
    const wraps: string[] = [];
    let controls = "";
    let zeros = "";
    await withVttest(async (visit) => {
      frames.push(await visit("1\r", "Push <RETURN>"));
      frames.push(await visit("\r", "Push <RETURN>", 132));
      for (const width of [80, 132]) wraps.push(await visit("\r", "Push <RETURN>", width));
      controls = await visit("\r", "Push <RETURN>");
      zeros = await visit("\r", "Push <RETURN>");
      await visit("\r", "Test of terminal reports");
    });
    for (const [index, width] of [80, 132].entries()) {
      expect(frames[index]!.split("\n")).toEqual(expectedFrame(width));
    }
    const blank = (count: number) => Array<string>(count).fill("");
    for (const [index, width] of [80, 132].entries()) {
      expect(wraps[index]!.split("\n")).toEqual([
        "Test of autowrap, mixing control and print characters.",
        "The left/right margins should have letters in order:",
        ...Array.from("IJKLMNOPQRSTUVWXYZ", (letter) => letter + " ".repeat(width - 2) + letter.toLowerCase()),
        "",
        "Push <RETURN>",
        "",
        "",
      ]);
    }
    expect(controls.split("\n")).toEqual([
      "Test of cursor-control characters inside ESC sequences.",
      "Below should be four identical lines:",
      "",
      "A B C D E F G H I",
      "A B C D E F G H I",
      "A B C D E F G H I",
      "A B C D E F G H I",
      "",
      "Push <RETURN>",
      ...blank(15),
    ]);
    expect(zeros.split("\n")).toEqual([
      "Test of leading zeros in ESC sequences.",
      'Two lines below you should see the sentence "This is a correct sentence".',
      "",
      "This is a correct sentence",
      ...blank(15),
      "Push <RETURN>",
      ...blank(4),
    ]);
  });

  it("aligns tab-separated columns in the upstream screen-features menu", { timeout: 180_000 }, async () => {
    let screen = "";
    await withVttest(async (visit) => {
      await visit("2\r", "Push <RETURN>");
      screen = await visit("\r", "Push <RETURN>");
      // The remaining prompts alternate widths four times, then stay at 80.
      for (const width of [132, 80, 132, 80]) await visit("\r", "Push <RETURN>", width);
      for (let page = 0; page < 9; page++) await visit("\r", "Push <RETURN>");
      await visit("\r", "Test of terminal reports");
    });
    const columns = " " + "     *".repeat(13);
    expect(screen.split("\n")).toEqual([
      columns,
      columns,
      "",
      "Test of TAB setting/resetting. These two lines",
      "should look the same. Push <RETURN>",
      ...Array<string>(19).fill(""),
    ]);
  });

  it("edits lines and characters in the upstream VT102 menu at both widths", { timeout: 180_000 }, async () => {
    await withVttest(async (visit) => {
      for (const width of [80, 132]) {
        const advance = () => visit("\r", "Push <RETURN>", width);
        const letters = "ABCDEFGHIJKLMNOPQRSTUVWX";
        const filled = Array.from(letters, (letter) => letter.repeat(width));
        filled[3] = "Screen accordion test (Insert & Delete Line). Push <RETURN>".padEnd(width, "D");
        const initial = await visit(width === 80 ? "8\r" : "\r", "Push <RETURN>", width);
        expect(initial.split("\n")).toEqual(filled);
        const accordion = (await advance()).split("\n");
        expect(accordion).toEqual([
          "A".repeat(width),
          "Top line: A's, bottom line: X's, this line, nothing more. Push <RETURN>",
          ...Array<string>(21).fill(""),
          "X".repeat(width),
        ]);
        for (const [top, prompt] of [
          ["A" + "*".repeat(width - 2) + "B", "Test of 'Insert Mode'. The top line should be 'A*** ... ***B'. "],
          ["AB", "Test of 'Delete Character'. The top line should be 'AB'. "],
        ] as const) {
          expect((await advance()).split("\n")).toEqual([
            top,
            "",
            "",
            prompt + "Push <RETURN>",
            ...Array<string>(20).fill(""),
          ]);
        }
        const staggered = Array.from(letters, (letter, index) => letter.repeat(width - index - 1));
        staggered[3] = "The right column should be staggered ".padEnd(width - 4, "D");
        staggered[4] = "by one.  Push <RETURN>".padEnd(width - 5, "E");
        expect((await advance()).split("\n")).toEqual(staggered);
        await advance(); // The next page also needs double-width glyph rendering.
        const alphabet = "  " + Array.from("ABCDEFGHIJKLMNOPQRSTUVWXYZ").join(" ");
        expect((await advance()).split("\n")).toEqual([
          "If your terminal has the ANSI 'Insert Character' function",
          "(the VT102 does not), then you should see a line like this",
          alphabet,
          "below:",
          "",
          alphabet,
          "",
          "",
          "",
          "Push <RETURN>",
          ...Array<string>(14).fill(""),
        ]);
      }
      await visit("\r", "Test of terminal reports");
    });
  });
}
