// SPDX-License-Identifier: Apache-2.0
import { recordProgram } from "./record-pty.mjs";

const functionBarEnd = "\x1b[?7l+\x1b[?7h";

await recordProgram({
  program: "htop",
  pkg: "htop=3.5.3-r0",
  prepare: [
    "export HTOPRC=/tmp/recording-htoprc",
    "cat > \"$HTOPRC\" <<'EOF'",
    "header_margin=0",
    "header_layout=one_100",
    "column_meters_0=Blank",
    "column_meter_modes_0=2",
    "screen:Main=Command",
    "EOF",
    "sleep 300 </dev/null >/dev/null 2>&1 &",
    "export WATCHED=$!",
  ],
  checkpoints: [
    ["", "shell> "],
    ['htop -p "$WATCHED"\r', functionBarEnd],
    ["\x1bOS", "Filter:\x1b[K "],
    ["Z", "Z"],
    ["\r", functionBarEnd],
    ["\x1bOS\x1b", functionBarEnd],
    ["q", "shell> "],
    ['[ "$BEFORE" = "$$" ] && kill -0 "$WATCHED" && echo alive\r', "alive\r\nshell> "],
  ],
});
