// SPDX-License-Identifier: Apache-2.0
import { execFileSync, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";

const image = "linuxserver/openssh-server@sha256:46f115de7c251558297e7e87566fc3fc08544b63e55502b5cf294454db5d29d1";

export async function withSshPty(program, build, session, run) {
  const name = "scoplen-" + program + "-" + randomUUID();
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

  let container;
  let tagged = false;
  try {
    docker(["build", "-q", "-t", name, "-"], "FROM " + image + "\n" + build + "\n");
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
    const child = spawn("docker", ["exec", "-i", container, ...client, "-tt", "scoplen@127.0.0.1", session], {
      stdio: ["pipe", "pipe", "inherit"],
      timeout: 45_000,
    });
    const done = new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", resolve);
    });
    await run(child, done);
  } finally {
    try {
      if (container) docker(["rm", "-fv", container]);
    } finally {
      if (tagged) docker(["image", "rm", name]);
    }
  }
}
