// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { StrictMode } from "react";
import { I18nProvider } from "../src/i18n";
import { SessionMonitor, type HostSample } from "../src/session-monitor";

const first: HostSample = {
  cpuTotal: 500,
  cpuIdle: 400,
  uptimeSeconds: 86400,
  loadOne: 0.5,
  memoryTotalKiB: 4096,
  memoryAvailableKiB: 3072,
  swapTotalKiB: 0,
  swapFreeKiB: 0,
  rootTotalKiB: null,
  rootUsedKiB: null,
  rxBytes: 100,
  txBytes: null,
};

const next = { ...first, cpuTotal: 600, cpuIdle: 425, uptimeSeconds: 86405, rxBytes: 5220 };

function mount(sample: () => Promise<HostSample>, locale: "en" | "zh-Hans" = "en") {
  const onClose = vi.fn();
  const view = render(
    <StrictMode>
      <I18nProvider locale={locale}>
        <SessionMonitor sample={sample} onClose={onClose} />
      </I18nProvider>
    </StrictMode>,
  );
  return { onClose, ...view };
}

async function tick(ms = 0) {
  await act(async () => {
    await vi.advanceTimersByTimeAsync(ms);
  });
}

function row(name: string) {
  return within(screen.getByRole("rowheader", { name }).closest("tr")!).getAllByRole("cell");
}

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

it("waits for deltas, scales units, keeps peaks and rejects counter resets", async () => {
  const sample = vi
    .fn<() => Promise<HostSample>>()
    .mockResolvedValueOnce(first)
    .mockResolvedValueOnce(next)
    .mockResolvedValueOnce({ ...next, cpuIdle: 20, cpuTotal: 100, uptimeSeconds: 86410, rxBytes: 45 })
    .mockResolvedValue({ ...first, uptimeSeconds: 4 });
  mount(sample);
  await tick();
  expect(sample).toHaveBeenCalledOnce();
  expect(row("CPU")[0]?.textContent).toBe("—");
  expect(row("Receive")[0]?.textContent).toBe("—");
  expect(screen.getByText("Off")).toBeTruthy();
  expect(screen.getByText("Unavailable")).toBeTruthy();
  expect(screen.getByText("1 MiB")).toBeTruthy();
  await tick(5000);
  expect(row("CPU")[0]?.textContent).toBe("75%");
  expect(row("Receive")[0]?.textContent).toBe("1 KiB/s");
  expect(row("Send")[0]?.textContent).toBe("—");
  await tick(5000);
  expect(row("CPU")[0]?.textContent).toBe("—");
  expect(row("Receive")[0]?.textContent).toBe("—");
  expect(row("CPU")[1]?.textContent).toBe("75%");
  await tick(5000);
  expect(row("CPU")[1]?.textContent).toBe("—");
});

it("stops when hidden or paused and refreshes on demand without stale rates", async () => {
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  const sample = vi.fn().mockResolvedValueOnce(first).mockResolvedValue(next);
  const { unmount, onClose } = mount(sample);
  await tick(10000);
  expect(sample).not.toHaveBeenCalled();
  hidden.mockReturnValue(false);
  fireEvent(document, new Event("visibilitychange"));
  await tick();
  expect(sample).toHaveBeenCalledOnce();
  fireEvent.click(screen.getByRole("button", { name: "Pause sampling" }));
  await tick(30000);
  expect(sample).toHaveBeenCalledOnce();
  fireEvent.click(screen.getByRole("button", { name: "Resume sampling" }));
  await tick();
  expect(row("CPU")[0]?.textContent).toBe("—");
  fireEvent.click(screen.getByRole("button", { name: "Refresh now" }));
  await tick();
  expect(sample).toHaveBeenCalledTimes(3);
  fireEvent.click(screen.getByRole("button", { name: "Close monitor" }));
  expect(onClose).toHaveBeenCalledOnce();
  await tick(10000);
  expect(sample).toHaveBeenCalledTimes(3);
  unmount();
  await tick(10000);
  expect(sample).toHaveBeenCalledTimes(3);
});

it("serializes polling even if a hidden window resumes before the previous reply", async () => {
  let finish!: (value: HostSample) => void;
  const pending = new Promise<HostSample>((resolve) => {
    finish = resolve;
  });
  const sample = vi.fn().mockReturnValueOnce(pending).mockResolvedValue(next);
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  mount(sample);
  await tick(10000);
  hidden.mockReturnValue(true);
  fireEvent(document, new Event("visibilitychange"));
  hidden.mockReturnValue(false);
  fireEvent(document, new Event("visibilitychange"));
  await tick(10000);
  expect(sample).toHaveBeenCalledOnce();
  await act(async () => {
    finish(first);
  });
  expect(sample).toHaveBeenCalledTimes(2);
  expect(row("CPU")[0]?.textContent).toBe("—");
});

it("redacts failed replies, stops polling and allows a manual retry", async () => {
  const sample = vi
    .fn()
    .mockResolvedValueOnce(first)
    .mockRejectedValueOnce(new Error("private detail"))
    .mockResolvedValue(next);
  mount(sample, "zh-Hans");
  await tick();
  await tick(5000);
  await tick(10000);
  expect(sample).toHaveBeenCalledTimes(2);
  expect(screen.getByRole("alert").textContent).not.toContain("private detail");
  expect(screen.getByText("1 MiB")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "重试" }));
  await tick();
  expect(sample).toHaveBeenCalledTimes(3);
  expect(screen.queryByRole("alert")).toBeNull();
});
