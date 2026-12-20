// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import { batchTargetKey, isDangerousBatchCommand } from "../src/session-batch";

describe("session batch safety", () => {
  it("requires a second review for destructive commands", () => {
    expect(isDangerousBatchCommand("sudo systemctl restart api")).toBe(true);
    expect(isDangerousBatchCommand("rm -rf ./build")).toBe(true);
    expect(isDangerousBatchCommand("pwd && /usr/bin/rm -fr ./build")).toBe(true);
    expect(isDangerousBatchCommand("sync;reboot")).toBe(true);
    expect(isDangerousBatchCommand("true&&mkfs.ext4 /dev/example")).toBe(true);
    expect(isDangerousBatchCommand("printf 'hello'\n")).toBe(false);
  });

  it("keeps target identity scoped to the live transport", () => {
    expect(batchTargetKey({ sessionId: "s-1", transportId: "t-1" })).toBe("s-1:t-1");
    expect(batchTargetKey({ sessionId: "s-1", transportId: "t-2" })).not.toBe("s-1:t-1");
  });
});
