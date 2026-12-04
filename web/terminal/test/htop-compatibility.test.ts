// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process";
import fixture from "./fixtures/htop.json";
import { expectRecordedSession } from "./recorded-session";

function expectHtopSession(recording: typeof fixture) {
  const open = 'htop -p "$WATCHED"';
  const verify = '[ "$BEFORE" = "$$" ] && kill -0 "$WATCHED" && echo alive';
  const processList = ["", "Command", "sleep 300", "", "", "", ""];
  const filteredList = ["", "Command", "", "", "", "", ""];
  const functionBar = "F1Help  F2Setup F3SearchF4FilterF5Tree  F6SortByF7Nice -F8Nice +";
  const filterPrompt = "EnterDone  EscClear    Filter:";
  const shell = "shell> " + open;
  return expectRecordedSession(recording, [
    { keys: "", rows: ["shell>"] },
    { keys: open + "\r", rows: [...processList, functionBar] },
    { keys: "\x1bOS", rows: [...processList, filterPrompt] },
    { keys: "Z", rows: [...filteredList, filterPrompt + " Z"] },
    { keys: "\r", rows: [...filteredList, functionBar.replace("Filter", "FILTER")] },
    { keys: "\x1bOS\x1b", rows: [...processList, functionBar] },
    { keys: "q", rows: [shell, "shell>"] },
    { keys: verify + "\r", rows: [shell, "shell> " + verify, "alive", "shell>"] },
  ]);
}

it("filters and restores a process in htop and verifies it is still running in the original shell", async () => {
  await expectHtopSession(fixture);
});

if (process.env.SCOPLEN_TEST_RECORD_HTOP === "1") {
  it("renders the same htop screens from a fresh OpenSSH session", { timeout: 240_000 }, async () => {
    const recording: typeof fixture = JSON.parse(
      execFileSync(process.execPath, ["scripts/record-htop.mjs", "--stdout"], { encoding: "utf8", timeout: 230_000 }),
    );
    await expectHtopSession(recording);
  });
}
