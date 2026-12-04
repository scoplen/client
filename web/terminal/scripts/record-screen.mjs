// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

await recordProgram({
  program: "screen",
  pkg: "screen=5.0.3-r0",
  prepare: [
    "export SCREENDIR=/tmp/recording-sockets",
    'mkdir -m 700 "$SCREENDIR"',
    "cat > /tmp/screenrc <<'EOF'",
    "startup_message off",
    "vbell off",
    "shell /tmp/recording-shell",
    "EOF",
    "cat > /tmp/recording-shell <<'EOF'",
    "#!/bin/sh",
    'printf "window %s\\n" "$WINDOW"',
    'export PS1="w$WINDOW> "',
    "exec /bin/bash --noprofile --norc --noediting -i",
    "EOF",
    "chmod 700 /tmp/recording-shell",
  ],
  checkpoints: [
    ["", "shell> "],
    ["screen -c /tmp/screenrc -S work\r", "w0> "],
    ["echo first-window\r", "w0> "],
    ["\x01c", "w1> "],
    ["echo second-window\r", "w1> "],
    ['\x01pecho current="$WINDOW"\r', "current=0"],
    ['\x01necho current="$WINDOW"\r', "current=1"],
    ["exit\r", "current=0\x1b[6;1Hw0>\x1b[C"],
    ["exit\r", "shell> "],
    ['test "$BEFORE" = "$$" && echo same-shell\r', "same-shell\r\nshell> "],
  ],
});
