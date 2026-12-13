// SPDX-License-Identifier: Apache-2.0
import { renderTerminalSnapshot, TerminalSnapshotSizeError, type TerminalSnapshot } from "@scoplen/terminal";

const base: TerminalSnapshot = { version: 1, rows: 2, columns: 8, data: "" };

it("shows only the final viewport at its recorded grid, preserving Unicode 15 cell widths", async () => {
  const screen = await renderTerminalSnapshot({
    ...base,
    data: "earlier\r\n中e\u0301\u{1fae8}\x1b[32mX\x1b[m\r\nlast\x1b[6n",
  });
  expect(screen.tagName).toBe("PRE");
  expect(screen.textContent).toBe("中e\u0301\u{1fae8}X  \nlast    ");
  expect(Array.from(screen.children, (span) => (span as HTMLElement).style.width)).toEqual([
    "5ch",
    "1ch",
    "2ch",
    "8ch",
  ]);
  expect(screen.parentNode).toBeNull();
});

it("uses the active alternate grid without exposing the normal buffer", async () => {
  const screen = await renderTerminalSnapshot({ ...base, data: "normal\x1b[?1049h\x1b[Halt" });
  expect(screen.textContent).toBe("alt     \n        ");
});

it("retains indexed and true colors, reverse video and emphasis, and omits concealed text", async () => {
  const screen = await renderTerminalSnapshot({
    ...base,
    rows: 1,
    data: "\x1b[1;3;4;38;5;196;48;2;3;9;10mA\x1b[7mB\x1b[0;8msecret",
  });
  const [a, b] = Array.from(screen.querySelectorAll("span"));
  expect(screen.textContent).toBe("AB      ");
  expect(a.style.color).toBe("rgb(255, 0, 0)");
  expect(a.style.backgroundColor).toBe("rgb(3, 9, 10)");
  expect(a.style.fontStyle).toBe("italic");
  expect(a.style.fontWeight).toBe("bold");
  expect(a.style.textDecorationLine).toBe("underline");
  expect(b.style.color).toBe(a.style.backgroundColor);
  expect(b.style.backgroundColor).toBe(a.style.color);
});

it("treats markup, OSC links and clipboard controls as inert data", async () => {
  const screen = await renderTerminalSnapshot({
    ...base,
    columns: 40,
    data: "\x1b]8;;https://example.invalid\x07<img src=x>\x1b]8;;\x07\x1b]52;c;dGVzdA==\x07",
  });
  expect(screen.textContent?.trimEnd()).toBe("<img src=x>");
  expect(screen.querySelector(":not(span)")).toBeNull();
  expect(screen.querySelector("[href], [src], [tabindex], [contenteditable]")).toBeNull();
  expect(screen.outerHTML).not.toContain("example.invalid");
});

it.each([{ version: 2 }, { columns: 0 }, { rows: 1001 }, { rows: 1.5 }, { data: null }])(
  "rejects invalid snapshot metadata before parsing %o",
  async (invalid) => {
    await expect(renderTerminalSnapshot({ ...base, ...invalid } as TerminalSnapshot)).rejects.toThrow("dimensions");
  },
);

it("enforces the full serialized UTF-8 byte limit", async () => {
  await expect(renderTerminalSnapshot({ ...base, data: "中".repeat(350_000) })).rejects.toThrow("1 MiB");
  await expect(renderTerminalSnapshot({ ...base, data: "\x1b".repeat(175_000) })).rejects.toThrow("1 MiB");
});

it("distinguishes an oversized snapshot from bad dimensions without exposing output", async () => {
  const error = await renderTerminalSnapshot({ ...base, data: "private".repeat(150_000) }).catch((cause) => cause);
  expect(error).toBeInstanceOf(TerminalSnapshotSizeError);
  expect(error.code).toBe("snapshot");
  expect(error.message).not.toContain("private");
  await expect(renderTerminalSnapshot({ ...base, columns: 0 })).rejects.not.toBeInstanceOf(TerminalSnapshotSizeError);
});
