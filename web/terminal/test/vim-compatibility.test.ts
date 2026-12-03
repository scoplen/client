// SPDX-License-Identifier: Apache-2.0
import fixture from "./fixtures/vim.json";
import { expectRecordedSession } from "./recorded-session";

it("edits and saves the first line in Vim and returns to the original shell", async () => {
  const open = "vim -Nu /tmp/vimrc -i NONE /tmp/rows";
  const verify = 'head -1 /tmp/rows; test "$BEFORE" = "$$" && echo resumed';
  const unchanged = ["row 02", "row 03", "row 04", "row 05", "row 06", "row 07"];
  await expectRecordedSession(fixture, [
    { keys: "", rows: ["shell>"] },
    { keys: open + "\r", rows: ["row 01", ...unchanged, "EDITOR READY"] },
    { keys: "ccupdated row\x1b:echo join(['ED','ITED'],'')\r", rows: ["updated row", ...unchanged, "EDITED"] },
    { keys: ":wq\r", rows: ["shell> " + open, "shell>"] },
    { keys: verify + "\r", rows: ["shell> " + open, "shell> " + verify, "updated row", "resumed", "shell>"] },
  ]);
});
