// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

const attach = "tmux -L recording attach -t work\r";
const verify = 'test "$BEFORE" = "$$" && echo same-shell\r';
// xterm.js sends these device and default-color replies before the next keystroke.
const terminalReplies = "\x1b[?1;2c\x1b[>0;276;0c\x1b]10;rgb:f3f3/f4f4/f6f6\x1b\\\x1b]11;rgb:1111/1818/2727\x1b\\";
const gridReply = "\x1b[8;8;64t";

await recordProgram({
  program: "tmux",
  pkg: "tmux=3.7c-r0",
  prepare: [
    "cat > /tmp/recording-tmux.conf <<'EOF'",
    "set -g status-style default",
    "set -g status-interval 0",
    "set -g status-format[0] 'tmux pane #{pane_index}'",
    "set -g pane-border-lines single",
    "set -g focus-events off",
    "set -g visual-activity off",
    "EOF",
    "cat > /tmp/recording-pane <<'EOF'",
    'printf "%s pane\\n" "$1"',
    "PS1='pane> ' exec /bin/bash --noprofile --norc --noediting -i",
    "EOF",
    "tmux -L recording -f /tmp/recording-tmux.conf new-session -d -x 64 -y 8 -s work 'sh /tmp/recording-pane first'",
    "tmux -L recording split-window -d -v -t work:0 'sh /tmp/recording-pane second'",
    "for pane in 0 1; do",
    '  for i in $(seq 1 50); do if tmux -L recording capture-pane -p -t "work:0.$pane" | grep -q "pane>"; then break; fi; sleep 0.1; done',
    '  tmux -L recording capture-pane -p -t "work:0.$pane" | grep -q "pane>"',
    "done",
  ],
  checkpoints: [
    ["", "shell> "],
    [attach, "tmux pane 0"],
    [terminalReplies, "\x1b[18t"],
    [gridReply + "\x02o", "tmux pane 1"],
    ["echo HELD\r", "\x1b[7;7H"],
    ["\x02d", "shell> "],
    [attach, "tmux pane 1"],
    [terminalReplies, "\x1b[18t"],
    [gridReply + "\x02d", "shell> "],
    [verify, "same-shell\r\nshell> "],
  ],
});
