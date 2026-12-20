// SPDX-License-Identifier: Apache-2.0
import { createSessionDiagnostics } from "../src/session-diagnostics";

it("measures setup and total connected time without counting retry delays", () => {
  const now = vi.spyOn(performance, "now");
  try {
    const activity = createSessionDiagnostics();
    now.mockReturnValue(0);
    activity.record("connecting");
    now.mockReturnValue(123);
    activity.record("connected");
    activity.output(1024, 123);
    activity.input(8);
    now.mockReturnValue(1123);
    activity.record("retrying", 1);
    now.mockReturnValue(3123);
    expect(activity.snapshot()).toMatchObject({ setup: 123, online: 1000 });
    activity.record("reconnecting");
    expect(activity.snapshot().setup).toBeNull();
    now.mockReturnValue(3300);
    activity.record("connected");
    now.mockReturnValue(4000);
    activity.record("closed");
    now.mockReturnValue(5000);
    expect(activity.snapshot()).toMatchObject({ setup: 177, online: 1700, queued: 8, received: 1024, lastOutput: 123 });
  } finally {
    now.mockRestore();
  }
});

it("bounds history per session, without accumulating output frames as individual events", () => {
  const activity = createSessionDiagnostics();
  for (let n = 0; n < 20; n++) {
    activity.record("connecting");
    activity.record("failed");
  }
  for (let n = 0; n < 5000; n++) activity.output(500, n);
  const stats = activity.snapshot();
  expect(stats.events).toHaveLength(32);
  expect(stats.received).toBe(2500000);
  expect(stats.setup).toBeNull();
  expect(createSessionDiagnostics().snapshot().events).toEqual([]);
});
