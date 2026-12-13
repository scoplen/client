// SPDX-License-Identifier: Apache-2.0
import { pipeSshPty } from "./ssh-pty.mjs";

const revision = "82893b9fcf97cedc5c856d70dc2fbfde8a3bc6bb";
const digest = "b067a5e4feb3c23d75b14a159462d5aefcd649343a6be66481acdc26032f0478";
const build = [
  "RUN apk add --no-cache python3",
  "wget -qO /tmp/esctest.tgz https://codeload.github.com/ThomasDickey/esctest2/tar.gz/" + revision,
  "echo '" + digest + "  /tmp/esctest.tgz' | sha256sum -c -",
  "mkdir /opt/esctest2",
  "tar -xzf /tmp/esctest.tgz -C /opt/esctest2 --strip-components=1",
  "rm /tmp/esctest.tgz",
].join(" && ");

const cases = [
  "(DECRCTests|SCORCTests)[.]test_SaveRestoreCursor_AltVsMain",
  "DECSET_DECAWM_Tests[.]test_DECSET_DECAWM_CursorAtRightMargin",
  "DECDSRTests[.]test_DECDSR_.*",
  "DECRQMTests[.]test_DECRQM_ANSI_(IRM|LNM)",
  "DECRQMTests[.]test_DECRQM_DEC_(DECCKM|DECCOLM|DECOM|DECAWM|DECTCEM|DECNKM)",
  "DECRQSSTests[.]test_DECRQSS_(DECSCA|DECSTBM|DECSCUSR)",
].join("|");
const session = [
  "set -eu",
  "stty rows 25 cols 80",
  "cd /opt/esctest2/esctest",
  "TERM=xterm-256color LC_ALL=C python3 esctest.py --expected-terminal=xterm --max-vt-level=4 --stop-on-failure --no-print-logs --include='^(" +
    cases +
    ")$' --logfile=/tmp/result.log",
  "cat /tmp/result.log",
  // The upstream process also exits successfully after a failed or empty selection.
  "grep -Fxq '*** 24 tests passed, 0 known bugs, 0 tests failed ***' /tmp/result.log",
].join("\n");

await pipeSshPty("esctest", build, session);
