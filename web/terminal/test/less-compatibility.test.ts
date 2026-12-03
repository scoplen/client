// SPDX-License-Identifier: Apache-2.0
import fixture from "./fixtures/less.json";
import { expectRecordedSession } from "./recorded-session";

it("pages through a recorded less session and returns to the original shell", async () => {
  const open = "less -PsPAGER /tmp/rows";
  const resume = 'test "$BEFORE" = "$$" && printf \'same shell\\n\'';
  const page = (start: number) => [
    ...Array.from({ length: 7 }, (_, i) => "row " + String(start + i).padStart(2, "0")),
    "PAGER",
  ];
  const checkpoints = [
    { keys: "", rows: ["shell>"] },
    { keys: open + "\r", rows: page(1) },
    { keys: " ", rows: page(8) },
    { keys: "q", rows: ["shell> " + open, "shell>"] },
    { keys: resume + "\r", rows: ["shell> " + open, "shell> " + resume, "same shell", "shell>"] },
  ];
  await expectRecordedSession(fixture, checkpoints);
});
