// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import process from "node:process";
import { URL } from "node:url";
import { withSshPty } from "./ssh-pty.mjs";

export async function recordProgram({ program, pkg, prepare = [], checkpoints }) {
  const fixture = new URL("../test/fixtures/" + program + ".json", import.meta.url);
  const mode = process.argv[2];
  if (process.argv.length > 3 || (mode !== undefined && mode !== "--write" && mode !== "--stdout")) {
    throw new Error("usage: node record-" + program + ".mjs [--write|--stdout]");
  }

  const session = [
    "set -eu",
    "stty rows 8 cols 64",
    "export TERM=xterm-256color LC_ALL=C ENV=/dev/null HISTFILE=/dev/null LESSHISTFILE=-",
    "export PS1='shell> '",
    "export BEFORE=$$",
    "i=1; while [ $i -le 30 ]; do printf 'row %02d\\n' $i; i=$((i+1)); done > /tmp/rows",
    ...prepare,
    "exec /bin/bash --noprofile --norc --noediting -i",
  ].join("\n");

  await withSshPty(program, "RUN apk add --no-cache " + pkg, session, async (proc, result) => {
    proc.stdout.setEncoding("latin1");
    const stream = proc.stdout[Symbol.asyncIterator]();
    let pending = "";
    async function through(marker) {
      while (!pending.includes(marker)) {
        const { value, done } = await stream.next();
        if (done) throw new Error("SSH output ended before " + JSON.stringify(marker) + ": " + JSON.stringify(pending));
        pending += value;
      }
      const end = pending.indexOf(marker) + marker.length;
      const text = pending.slice(0, end);
      pending = pending.slice(end);
      return text;
    }

    const phases = [];
    async function record(input, marker) {
      if (input) proc.stdin.write(input);
      phases.push({ input, output: await through(marker) });
    }
    for (const [input, marker] of checkpoints) {
      await record(input, marker);
    }
    proc.stdin.end("exit\r");
    while (!(await stream.next()).done) {
      // Drain the exit echo and SSH shutdown after the last observable checkpoint.
    }
    assert.equal(await result, 0, "SSH session did not exit normally");
    const actual = JSON.stringify({ columns: 64, rows: 8, phases }, null, 2) + "\n";
    if (mode === "--write") writeFileSync(fixture, actual);
    else if (mode === "--stdout") process.stdout.write(actual);
    else {
      assert.equal(actual, readFileSync(fixture, "utf8"), program + " PTY recording changed");
      process.stdout.write(program + " recording matches all " + phases.length + " PTY checkpoints.\n");
    }
  });
}
