// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import process from "node:process";

const image = "linuxserver/openssh-server@sha256:46f115de7c251558297e7e87566fc3fc08544b63e55502b5cf294454db5d29d1";

export async function pipeSshPty(program, build, session) {
  // The live tests allow 180s. Leave time for both Docker cleanup commands.
  const deadline = Date.now() + 120_000;
  await withSshPty(
    program,
    build,
    session,
    async (child, done) => {
      const cancel = () => child.kill();
      process.stdin.once("end", cancel);
      process.stdin.pipe(child.stdin);
      child.stdout.pipe(process.stdout);
      try {
        assert.equal(await done, 0, program + " SSH session did not exit normally");
      } finally {
        process.stdin.off("end", cancel);
        process.stdin.unpipe(child.stdin);
        process.stdin.pause();
      }
    },
    deadline,
  );
}

export async function withSshPty(program, build, session, run, deadline = Infinity) {
  const name = "scoplen-" + program + "-" + randomUUID();
  function remaining(limit) {
    const timeout = Math.min(limit, deadline - Date.now());
    if (timeout <= 0) throw new Error(program + " SSH fixture exceeded its deadline");
    return timeout;
  }
  function docker(args, input, timeout = remaining(120_000)) {
    return execFileSync("docker", args, { encoding: "utf8", input, timeout });
  }
  function removeContainer(container, timeout) {
    try {
      docker(["rm", "-fv", container], undefined, timeout);
    } catch (error) {
      // A timed-out start may have failed before creating this fixture.
      if (!String(error.stderr).includes("No such container: " + container)) throw error;
    }
  }
  const setup = [
    "set -eu",
    "for i in $(seq 1 60); do if [ -s /config/ssh_host_keys/ssh_host_ed25519_key.pub ] && [ -f /config/.ssh/authorized_keys ]; then break; fi; sleep 1; done",
    "ssh-keygen -q -t ed25519 -N '' -f /tmp/recording-key",
    "cat /tmp/recording-key.pub >> /config/.ssh/authorized_keys",
    "printf '[127.0.0.1]:2222 ' > /tmp/recording-host",
    "cut -d ' ' -f 1,2 /config/ssh_host_keys/ssh_host_ed25519_key.pub >> /tmp/recording-host",
  ].join("\n");

  let container;
  let tagged = false;
  try {
    docker(["build", "-q", "-t", name, "-"], "FROM " + image + "\n" + build + "\n");
    tagged = true;
    container = name;
    docker(["run", "-d", "--rm", "--name", container, "--network", "none", "-e", "USER_NAME=scoplen", name]);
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
    const child = spawn("docker", ["exec", "-i", container, ...client, "-tt", "scoplen@127.0.0.1", session], {
      stdio: ["pipe", "pipe", "inherit"],
      timeout: remaining(45_000),
    });
    const done = new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", resolve);
    });
    await run(child, done);
  } finally {
    const cleanupTimeout = Number.isFinite(deadline) ? 20_000 : 120_000;
    try {
      if (container) removeContainer(container, cleanupTimeout);
    } finally {
      if (tagged) docker(["image", "rm", name], undefined, cleanupTimeout);
    }
  }
}
