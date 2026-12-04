// SPDX-License-Identifier: Apache-2.0
import fixture from "./fixtures/screen.json";
import { expectRecordedSession } from "./recorded-session";

it("restores each GNU Screen window's output and returns to the original shell", async () => {
  const open = "screen -c /tmp/screenrc -S work";
  const verify = 'test "$BEFORE" = "$$" && echo same-shell';
  const identify = 'echo current="$WINDOW"';
  const first = ["window 0", "w0> echo first-window", "first-window"];
  const second = ["window 1", "w1> echo second-window", "second-window"];
  const restoredFirst = [...first, "w0> " + identify, "current=0"];
  const shell = ["shell> " + open, "[screen is terminating]"];
  await expectRecordedSession(fixture, [
    { keys: "", rows: ["shell>"] },
    { keys: open + "\r", rows: ["window 0", "w0>"] },
    { keys: "echo first-window\r", rows: [...first, "w0>"] },
    { keys: "\x01c", rows: ["window 1", "w1>"] },
    { keys: "echo second-window\r", rows: [...second, "w1>"] },
    { keys: "\x01p" + identify + "\r", rows: restoredFirst },
    { keys: "\x01n" + identify + "\r", rows: [...second, "w1> " + identify, "current=1"] },
    { keys: "exit\r", rows: [...restoredFirst, "w0>"] },
    { keys: "exit\r", rows: [...shell, "shell>"] },
    { keys: verify + "\r", rows: [...shell, "shell> " + verify, "same-shell", "shell>"] },
  ]);
});
