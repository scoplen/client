// SPDX-License-Identifier: Apache-2.0
import { pipeSshPty } from "./ssh-pty.mjs";

const archive = "https://invisible-island.net/archives/vttest/vttest-20251205.tgz";
const digest = "cd6886f9aefe6a3f6c566fa61271a55710901a71849c630bf5376aa984bf77cc";
const build = [
  "RUN apk add --no-cache --virtual .vttest-build build-base ncurses-dev",
  "wget -qO /tmp/vttest.tgz " + archive,
  "echo '" + digest + "  /tmp/vttest.tgz' | sha256sum -c -",
  "tar -xzf /tmp/vttest.tgz -C /tmp",
  "cd /tmp/vttest-20251205",
  "./configure",
  "make",
  "cp vttest /usr/local/bin/",
  "cd /",
  "rm -r /tmp/vttest-20251205 /tmp/vttest.tgz",
  "apk del .vttest-build",
].join(" && ");
const session = "stty rows 24 cols 80 && TERM=xterm-256color LC_ALL=C exec vttest 24x80.132";

await pipeSshPty("vttest", build, session);
