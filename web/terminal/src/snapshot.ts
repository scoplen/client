// SPDX-License-Identifier: Apache-2.0
import { Terminal, type IBufferCell } from "@xterm/xterm";
import { TerminalError, type TerminalSnapshot } from "./types";
import { Unicode15Provider } from "./unicode15";

export const DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;

export class TerminalSnapshotSizeError extends TerminalError {
  constructor() {
    super("snapshot", "terminal snapshot exceeds 1 MiB");
    this.name = "TerminalSnapshotSizeError";
  }
}

export function validateSnapshot(snapshot: TerminalSnapshot): void {
  if (
    snapshot.version !== 1 ||
    !Number.isSafeInteger(snapshot.columns) ||
    !Number.isSafeInteger(snapshot.rows) ||
    snapshot.columns < 1 ||
    snapshot.columns > 1000 ||
    snapshot.rows < 1 ||
    snapshot.rows > 1000 ||
    typeof snapshot.data !== "string"
  ) {
    throw new TerminalError("snapshot", "terminal snapshot has invalid dimensions or data");
  }
  if (
    snapshot.data.length > DEFAULT_MAX_OUTPUT_BYTES ||
    new TextEncoder().encode(JSON.stringify(snapshot)).byteLength > DEFAULT_MAX_OUTPUT_BYTES
  ) {
    throw new TerminalSnapshotSizeError();
  }
}

// A snapshot stores color indices, not the theme that displayed them.
const foreground = "#ece6dc";
const background = "#24201d";
const palette = [
  "#2a2622",
  "#ef7a6a",
  "#7fcf98",
  "#e8c06a",
  "#7aa7f0",
  "#d28fd0",
  "#7cc4bd",
  "#e7e1d7",
  "#5c564f",
  "#ff9a8b",
  "#9fe3b4",
  "#f5d58e",
  "#9cc0ff",
  "#e6aee4",
  "#9adad3",
  "#fbf8f2",
];
for (const r of [0, 95, 135, 175, 215, 255]) {
  for (const g of [0, 95, 135, 175, 215, 255]) {
    for (const b of [0, 95, 135, 175, 215, 255]) palette.push(`rgb(${r}, ${g}, ${b})`);
  }
}
for (let c = 8; c <= 238; c += 10) palette.push(`rgb(${c}, ${c}, ${c})`);

function cellColor(cell: IBufferCell, fg: boolean) {
  const value = fg ? cell.getFgColor() : cell.getBgColor();
  if (fg ? cell.isFgRGB() : cell.isBgRGB()) return "#" + value.toString(16).padStart(6, "0");
  if (fg ? cell.isFgPalette() : cell.isBgPalette())
    return palette[fg && value < 8 && cell.isBold() ? value + 8 : value];
  return fg ? foreground : background;
}

/** Render the recorded viewport without opening an interactive xterm renderer. */
export async function renderTerminalSnapshot(snapshot: TerminalSnapshot): Promise<HTMLPreElement> {
  validateSnapshot(snapshot);
  const { columns, rows, data } = snapshot;
  const parser = new Terminal({
    cols: columns,
    rows,
    scrollback: 0,
    allowProposedApi: true,
    disableStdin: true,
    logLevel: "off",
  });
  try {
    parser.unicode.register(new Unicode15Provider());
    parser.unicode.activeVersion = "15";
    await new Promise<void>((resolve) => parser.write(data, resolve));
    const buffer = parser.buffer.active;
    const cell = buffer.getNullCell();
    const screen = document.createElement("pre");
    screen.dir = "ltr";
    screen.style.whiteSpace = "pre";
    screen.style.width = "max-content";
    screen.style.fontVariantLigatures = "none";
    screen.style.color = foreground;
    screen.style.backgroundColor = background;
    for (let row = 0; row < rows; row++) {
      if (row) screen.append("\n");
      const line = buffer.getLine(buffer.baseY + row);
      let run: HTMLSpanElement | undefined;
      let last = "";
      let text = "";
      let width = 0;
      const flush = () => {
        if (!run) return;
        run.textContent = text;
        run.style.width = width + "ch";
        screen.append(run);
        text = "";
        width = 0;
      };
      for (let x = 0; x < columns; x++) {
        if (!line?.getCell(x, cell) || !cell.getWidth()) continue;
        const plain = cell.isAttributeDefault();
        const fg = plain ? foreground : cellColor(cell, !cell.isInverse());
        const bg = plain ? background : cellColor(cell, Boolean(cell.isInverse()));
        const decoration = plain
          ? ""
          : [
              cell.isUnderline() && "underline",
              cell.isStrikethrough() && "line-through",
              cell.isOverline() && "overline",
            ]
              .filter(Boolean)
              .join(" ");
        const style = plain ? "default" : [fg, bg, cell.isBold(), cell.isItalic(), cell.isDim(), decoration].join("/");
        if (style !== last) {
          flush();
          last = style;
          run = document.createElement("span");
          run.style.display = "inline-block";
          if (fg !== foreground) run.style.color = fg;
          if (bg !== background) run.style.backgroundColor = bg;
          if (cell.isBold()) run.style.fontWeight = "bold";
          if (cell.isItalic()) run.style.fontStyle = "italic";
          if (cell.isDim()) run.style.opacity = "0.65";
          if (decoration) run.style.textDecorationLine = decoration;
        }
        width += cell.getWidth();
        text += cell.isInvisible() ? " ".repeat(cell.getWidth()) : cell.getChars() || " ";
      }
      flush();
    }
    return screen;
  } finally {
    parser.dispose();
  }
}
