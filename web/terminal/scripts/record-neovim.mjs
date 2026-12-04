// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

// Replies from the public terminal's default profile to Neovim's startup probes.
const attributes = "\x1b[?1;2c";
const background = "\x1b]11;rgb:1111/1818/2727\x1b\\";
const status = "\x1b[0n";
const rendition = "\x1bP1$r0m\x1b\\";
const modes = [69, 2026, 2027, 2031, 2048]
  .map((mode) => "\x1b[?" + mode + ";" + (mode === 2026 ? 2 : 0) + "$y")
  .join("");

await recordProgram({
  program: "neovim",
  pkg: "neovim=0.12.2-r0",
  prepare: [
    "cat > /tmp/nvimrc <<'EOF'",
    "set nomodeline noswapfile nobackup nowritebackup",
    "set laststatus=0 noruler noshowcmd noshowmode nonumber signcolumn=no shortmess+=IF",
    "autocmd VimEnter * redraw! | echo 'EDITOR READY'",
    "EOF",
  ],
  checkpoints: [
    ["", "shell> "],
    ["nvim -u /tmp/nvimrc -i NONE /tmp/rows\r", "\x1b[5n"],
    [modes + rendition + attributes + background + status, "EDITOR READY"],
    [
      background + status + rendition + attributes + "jccchanged second row\x1b:echo join(['ED','ITED'],'')\r",
      "EDITED\x1b[22X",
    ],
    [":wq\r", "\x1b[c"],
    [attributes, "shell> "],
    [
      'head -2 /tmp/rows; test "$BEFORE" = "$$" && echo resumed\r',
      "row 01\r\nchanged second row\r\nresumed\r\nshell> ",
    ],
  ],
});
