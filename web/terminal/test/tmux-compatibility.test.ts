// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process";
import fixture from "./fixtures/tmux.json";
import { expectRecordedSession } from "./recorded-session";

function expectTmuxSession(recording: typeof fixture) {
  const attach = "tmux -L recording attach -t work";
  const verify = 'test "$BEFORE" = "$$" && echo same-shell';
  const shellCommand = "shell> " + attach;
  const detached = "[detached (from session work)]";
  const panes = ["first pane", "pane>", "", "─".repeat(64)];
  const original = [...panes, "second pane", "pane>", ""];
  const changed = [...panes, "pane> echo HELD", "HELD", "pane>", "tmux pane 1"];

  return expectRecordedSession(recording, [
    { keys: "", rows: ["shell>"] },
    { keys: attach + "\r", afterPhase: 2, rows: [...original, "tmux pane 0"] },
    { keys: "\x02o", rows: [...original, "tmux pane 1"] },
    { keys: "echo HELD\r", rows: changed },
    { keys: "\x02d", rows: [shellCommand, detached, "shell>"] },
    { keys: attach + "\r", afterPhase: 7, rows: changed },
    { keys: "\x02d", rows: [shellCommand, detached, shellCommand, detached, "shell>"] },
    {
      keys: verify + "\r",
      rows: [shellCommand, detached, shellCommand, detached, "shell> " + verify, "same-shell", "shell>"],
    },
  ]);
}

it("switches panes and reattaches to the same tmux session over a recorded SSH connection", async () => {
  await expectTmuxSession(fixture);
});

if (process.env.SCOPLEN_TEST_RECORD_TMUX === "1") {
  it("matches the same screens from a fresh OpenSSH recording", { timeout: 240_000 }, async () => {
    const recording: typeof fixture = JSON.parse(
      execFileSync(process.execPath, ["scripts/record-tmux.mjs", "--stdout"], { encoding: "utf8", timeout: 230_000 }),
    );
    await expectTmuxSession(recording);
  });
}
