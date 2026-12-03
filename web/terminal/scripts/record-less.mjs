// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

const pagerPrompt = "\x1b[7mPAGER\x1b[27m\x1b[K";
await recordProgram({
  program: "less",
  pkg: "less=702-r0",
  checkpoints: [
    ["", "shell> "],
    ["less -PsPAGER /tmp/rows\r", pagerPrompt],
    [" ", pagerPrompt],
    ["q", "shell> "],
    ['test "$BEFORE" = "$$" && printf \'same shell\\n\'\r', "same shell\r\nshell> "],
  ],
});
