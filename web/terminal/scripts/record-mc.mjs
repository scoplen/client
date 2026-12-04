// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

await recordProgram({
  program: "mc",
  pkg: "mc=4.8.33-r3",
  prepare: [
    "export XDG_CONFIG_HOME=/tmp/mc-config",
    'mkdir -p "$XDG_CONFIG_HOME/mc" /tmp/w/left /tmp/w/right',
    "cat > \"$XDG_CONFIG_HOME/mc/ini\" <<'EOF'",
    "[Layout]",
    "message_visible=false",
    "command_prompt=false",
    "free_space=false",
    "xterm_title=false",
    "[Midnight-Commander]",
    "nice_rotating_dash=false",
    "[Panels]",
    "show_mini_info=false",
    "EOF",
    "printf 'left file contents\\n' > /tmp/w/left/first.txt",
    "printf 'right file contents\\n' > /tmp/w/right/second.txt",
    "touch -t 200001010000 /tmp/w/left/first.txt /tmp/w/right/second.txt /tmp/w/left /tmp/w/right /tmp/w",
  ],
  checkpoints: [
    ["", "shell> "],
    ["mc -a -b -d -u /tmp/w/left /tmp/w/right\r", "Pu~Dn"],
    ["\x1bOB\x1bOR", "Fo~at"],
    ["\x1b[21~", "Pu~Dn"],
    ["\t\x1bOB\x1bOR", "Fo~at"],
    ["\x1b[21~", "Pu~Dn"],
    ["\x1b[21~", "shell> "],
    ['test "$BEFORE" = "$$" && echo resumed\r', "resumed\r\nshell> "],
  ],
});
