// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

await recordProgram({
  program: "vim",
  pkg: "vim=9.2.1352-r0",
  prepare: [
    "cat > /tmp/vimrc <<'EOF'",
    "set nocompatible nomodeline noswapfile nobackup nowritebackup",
    "set laststatus=0 noruler noshowcmd noshowmode shortmess+=IF",
    "set t_u7= t_RV= t_RF= t_RB=",
    "autocmd VimEnter * redraw! | echo 'EDITOR READY'",
    "EOF",
  ],
  checkpoints: [
    ["", "shell> "],
    ["vim -Nu /tmp/vimrc -i NONE /tmp/rows\r", "EDITOR READY"],
    // Enabling focus reporting on an unfocused terminal sends CSI O before user input.
    ["\x1b[Occupdated row\x1b:echo join(['ED','ITED'],'')\r", "EDITED\x1b[8;7H\x1b[K"],
    [":wq\r", "shell> "],
    ['head -1 /tmp/rows; test "$BEFORE" = "$$" && echo resumed\r', "updated row\r\nresumed\r\nshell> "],
  ],
});
