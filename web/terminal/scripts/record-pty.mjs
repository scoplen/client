// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import process from "node:process";
import { URL } from "node:url";

const image = "linuxserver/openssh-server@sha256:46f115de7c251558297e7e87566fc3fc08544b63e55502b5cf294454db5d29d1";

export async function recordProgram({ program, pkg, prepare = [], checkpoints }) {
  const name = "scoplen-" + program + "-" + randomUUID();
  const fixture = new URL("../test/fixtures/" + program + ".json", import.meta.url);
  const mode = process.argv[2];
  if (process.argv.length > 3 || (mode !== undefined && mode !== "--write" && mode !== "--stdout")) {
    throw new Error("usage: node record-" + program + ".mjs [--write|--stdout]");
  }

  function docker(args, input) {
    return execFileSync("docker", args, { encoding: "utf8", input, timeout: 120_000 });
  }

  const setup = [
    "set -eu",
    "for i in $(seq 1 60); do if [ -s /config/ssh_host_keys/ssh_host_ed25519_key.pub ] && [ -f /config/.ssh/authorized_keys ]; then break; fi; sleep 1; done",
    "ssh-keygen -q -t ed25519 -N '' -f /tmp/recording-key",
    "cat /tmp/recording-key.pub >> /config/.ssh/authorized_keys",
    "printf '[127.0.0.1]:2222 ' > /tmp/recording-host",
    "cut -d ' ' -f 1,2 /config/ssh_host_keys/ssh_host_ed25519_key.pub >> /tmp/recording-host",
  ].join("\n");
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

  let container;
  let tagged = false;
  try {
    // Install the signed Alpine package before starting the network-isolated SSH fixture.
    docker(["build", "-q", "-t", name, "-"], "FROM " + image + "\nRUN apk add --no-cache " + pkg + "\n");
    tagged = true;
    container = docker(["run", "-d", "--rm", "--network", "none", "-e", "USER_NAME=scoplen", name]).trim();
    docker(["exec", container, "sh", "-c", setup]);
    const client = [
      "ssh",
      "-F",
      "/dev/null",
      "-p",
      "2222",
      "-i",
      "/tmp/recording-key",
      "-o",
      "IdentitiesOnly=yes",
      "-o",
      "BatchMode=yes",
      "-o",
      "StrictHostKeyChecking=yes",
      "-o",
      "UserKnownHostsFile=/tmp/recording-host",
      "-o",
      "HostKeyAlgorithms=ssh-ed25519",
      "-o",
      "ConnectionAttempts=10",
      "-o",
      "LogLevel=ERROR",
    ];
    const proc = spawn("docker", ["exec", "-i", container, ...client, "-tt", "scoplen@127.0.0.1", session], {
      stdio: ["pipe", "pipe", "inherit"],
      timeout: 45_000,
    });
    const result = new Promise((resolve, reject) => {
      proc.once("error", reject);
      proc.once("close", resolve);
    });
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
  } finally {
    try {
      if (container) docker(["rm", "-fv", container]);
    } finally {
      if (tagged) docker(["image", "rm", name]);
    }
  }
}
