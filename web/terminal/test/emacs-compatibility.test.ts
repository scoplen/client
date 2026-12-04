// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process";
import fixture from "./fixtures/emacs.json";
import { expectRecordedSession } from "./recorded-session";

function expectEmacsSession(recording: typeof fixture) {
  const open = "emacs -Q -nw -l /tmp/record.el /tmp/rows";
  const verify = 'head -2 /tmp/rows; test "$BEFORE" = "$$" && echo resumed';
  const tail = ["row 03", "row 04", "row 05", "row 06", " Emacs: rows"];
  const edited = ["row 01", "new second row", ...tail];
  const shell = "shell> " + open;
  return expectRecordedSession(recording, [
    { keys: "", rows: ["shell>"] },
    { keys: open + "\r", afterPhase: 4, rows: ["row 01", "row 02", ...tail, "EDITOR READY"] },
    { keys: "\x0e\x01\x0bnew second row", rows: edited },
    { keys: "\x18\x13", rows: [...edited, "Wrote /tmp/rows"] },
    { keys: "\x18\x03", rows: [shell, "shell>"] },
    { keys: verify + "\r", rows: [shell, "shell> " + verify, "row 01", "new second row", "resumed", "shell>"] },
  ]);
}

it("edits and saves in terminal Emacs and reads the saved lines from the original shell", async () => {
  await expectEmacsSession(fixture);
});

if (process.env.SCOPLEN_TEST_RECORD_EMACS === "1") {
  it("renders the same screens from a fresh Emacs session over OpenSSH", { timeout: 240_000 }, async () => {
    const recording: typeof fixture = JSON.parse(
      execFileSync(process.execPath, ["scripts/record-emacs.mjs", "--stdout"], { encoding: "utf8", timeout: 230_000 }),
    );
    await expectEmacsSession(recording);
  });
}
