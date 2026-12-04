// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from "node:child_process";
import fixture from "./fixtures/mc.json";
import { expectRecordedSession } from "./recorded-session";

function expectMcSession(recording: typeof fixture) {
  const open = "mc -a -b -d -u /tmp/w/left /tmp/w/right";
  const verify = 'test "$BEFORE" = "$$" && echo resumed';
  const panels = [
    "  Left     File     Command     Options     Right",
    "+<- /tmp/w/left ----------.[^]>++<- /tmp/w/right ---------.[^]>+",
    "|.n  Name   | Size |Modify time||.n  Name   | Size |Modify time|",
    "|/..        |P--DIR|an  1  2000||/..        |P--DIR|an  1  2000|",
    "| first.txt |    19|an  1  2000|| second.txt|    20|an  1  2000|",
    "|           |      |           ||           |      |           |",
  ];
  const panelKeys = " 1Help  2Menu  3View  4Edit  5Copy  6Re~ov 7Mkdir 8De~te 9Pu~Dn";
  const viewerFooter = ["", "", "", "", "", " 1Help  2Un~ap 3Quit  4Hex   5Goto  6      7Se~ch 8Raw   9Fo~at"];
  const noSelection = "+------------------------------+";
  const firstFile = "+--- 19 B ---------------------+";
  const secondFile = "+--- 20 B ---------------------+";
  const view = "\x1bOB\x1bOR";
  const quit = "\x1b[21~";
  const shell = ["shell> " + open, ""];
  return expectRecordedSession(recording, [
    { keys: "", rows: ["shell>"] },
    { keys: open + "\r", rows: [...panels, noSelection + noSelection, panelKeys] },
    {
      keys: view,
      rows: ["/tmp/w/left/first.txt                  19/19                100%", "left file contents", ...viewerFooter],
    },
    { keys: quit, rows: [...panels, firstFile + noSelection, panelKeys] },
    {
      keys: "\t" + view,
      rows: [
        "/tmp/w/right/second.txt                20/20                100%",
        "right file contents",
        ...viewerFooter,
      ],
    },
    { keys: quit, rows: [...panels, firstFile + secondFile, panelKeys] },
    { keys: quit, rows: [...shell, "shell>"] },
    { keys: verify + "\r", rows: [...shell, "shell> " + verify, "resumed", "shell>"] },
  ]);
}

it("opens each panel's file in Midnight Commander and exits to the original shell", async () => {
  await expectMcSession(fixture);
});

if (process.env.SCOPLEN_TEST_RECORD_MC === "1") {
  it("renders the same eight screens from a fresh Midnight Commander SSH session", { timeout: 240_000 }, async () => {
    const recording: typeof fixture = JSON.parse(
      execFileSync(process.execPath, ["scripts/record-mc.mjs", "--stdout"], { encoding: "utf8", timeout: 230_000 }),
    );
    await expectMcSession(recording);
  });
}
