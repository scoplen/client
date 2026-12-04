// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

await recordProgram({
  program: "emacs",
  pkg: "emacs-nox=30.2-r3",
  prepare: [
    "cat > /tmp/record.el <<'EOF'",
    "(menu-bar-mode -1)",
    '(setq-default mode-line-format \'(" Emacs: " mode-line-buffer-identification))',
    '(add-hook \'emacs-startup-hook (lambda () (message "EDITOR READY")))',
    "EOF",
  ],
  checkpoints: [
    ["", "shell> "],
    ["emacs -Q -nw -l /tmp/record.el /tmp/rows\r", "\x1b[>0c"],
    // Emacs asks for device attributes, the background color, then enables focus reporting.
    ["\x1b[>0;276;0c", "\x1b]11;?\x1b\\"],
    ["\x1b]11;rgb:1111/1818/2727\x1b\\", "\x1b[?1004h"],
    ["\x1b[O", "\x1b[39;49m\r\n\x1b[A\x1b[H"],
    ["\x0e\x01\x0bnew second row", "new second row"],
    ["\x18\x13", "Wrote /tmp/rows\x1b[K"],
    ["\x18\x03", "shell> "],
    ['head -2 /tmp/rows; test "$BEFORE" = "$$" && echo resumed\r', "row 01\r\nnew second row\r\nresumed\r\nshell> "],
  ],
});
