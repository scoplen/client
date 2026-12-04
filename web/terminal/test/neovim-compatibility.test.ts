// SPDX-License-Identifier: Apache-2.0
import fixture from "./fixtures/neovim.json";
import { expectRecordedSession } from "./recorded-session";

it("edits a file in Neovim and verifies the saved lines in the original shell", async () => {
  const open = "nvim -u /tmp/nvimrc -i NONE /tmp/rows";
  const verify = 'head -2 /tmp/rows; test "$BEFORE" = "$$" && echo resumed';
  const unchanged = ["row 03", "row 04", "row 05", "row 06", "row 07"];
  await expectRecordedSession(fixture, [
    { keys: "", rows: ["shell>"] },
    { keys: open + "\r", afterPhase: 2, rows: ["row 01", "row 02", ...unchanged, "EDITOR READY"] },
    {
      keys: "jccchanged second row\x1b:echo join(['ED','ITED'],'')\r",
      rows: ["row 01", "changed second row", ...unchanged, "EDITED"],
    },
    { keys: ":wq\r", afterPhase: 5, rows: ["shell> " + open, "shell>"] },
    {
      keys: verify + "\r",
      rows: ["shell> " + open, "shell> " + verify, "row 01", "changed second row", "resumed", "shell>"],
    },
  ]);
});
