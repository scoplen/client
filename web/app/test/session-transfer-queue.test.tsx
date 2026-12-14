// SPDX-License-Identifier: Apache-2.0
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider } from "../src/i18n";
import type { SessionTransferItem, SessionTransferQueueSnapshot } from "../src/ipc/bindings";
import { SessionTransferQueue } from "../src/session-transfer-queue";

const actions = vi.hoisted(() => ({ cancel: vi.fn(), pause: vi.fn(), resume: vi.fn(), acknowledge: vi.fn() }));
vi.mock("../src/ipc/bindings", () => ({
  commands: {
    sessionCancelTransfer: actions.cancel,
    sessionPauseTransfer: actions.pause,
    sessionResumeTransfer: actions.resume,
    sessionAcknowledgeTransfer: actions.acknowledge,
  },
}));

function row(changes: Partial<SessionTransferItem> = {}): SessionTransferItem {
  return {
    itemId: "item-1",
    executionId: "execution-1",
    transportId: "transport-1",
    name: "archive.bin",
    direction: "upload",
    state: "queued",
    transferredBytes: "0",
    totalBytes: "4096",
    canCancel: true,
    canPause: false,
    canResume: false,
    canAcknowledge: false,
    issue: null,
    stagingMayRemain: false,
    directoryCopy: null,
    directorySync: null,
    ...changes,
  };
}

function snapshot(items: SessionTransferItem[], recent: SessionTransferItem[] = []): SessionTransferQueueSnapshot {
  return {
    sessionId: "session-1",
    queueId: "queue-1",
    revision: "1",
    capacity: 16,
    outstanding: items.length,
    pickerBusy: false,
    blocksFileOperations: items.length > 0,
    items,
    recent,
  };
}

function view(value: SessionTransferQueueSnapshot | null, locale: "en" | "zh-Hans" = "en") {
  return (
    <I18nProvider locale={locale}>
      <SessionTransferQueue snapshot={value} issue={null} />
    </I18nProvider>
  );
}

beforeEach(() => {
  actions.cancel.mockReset().mockResolvedValue({ status: "ok", data: null });
  actions.pause.mockReset().mockResolvedValue({ status: "ok", data: null });
  actions.resume.mockReset().mockResolvedValue({ status: "ok", data: null });
  actions.acknowledge.mockReset().mockResolvedValue({ status: "ok", data: null });
});

it("cancels only the selected queue item and execution", async () => {
  render(view(snapshot([row()])));
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of archive.bin" }));
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  expect(actions.acknowledge).not.toHaveBeenCalled();
  expect(screen.getByText("Queued")).toBeTruthy();
});

it("keeps 100 percent separate from a saved result and respects the core publication boundary", () => {
  render(view(snapshot([row({ state: "finalizing", transferredBytes: "4096", canCancel: false })])));
  expect(screen.getByText("Verifying and saving")).toBeTruthy();
  expect(screen.queryByText("Saved")).toBeNull();
  expect(screen.getByRole("progressbar", { name: "Transfer progress for archive.bin" }).getAttribute("value")).toBe(
    "100",
  );
  expect(screen.queryByRole("button", { name: /Cancel transfer/ })).toBeNull();
});

it("acknowledges an unknown result without inventing success or replaying it", async () => {
  render(
    view(snapshot([row({ state: "unknown", canCancel: false, canAcknowledge: true, issue: "publicationUnknown" })])),
  );
  expect(screen.getByText("Save result unknown")).toBeTruthy();
  expect(screen.getByText(/Dismiss only clears this reminder/)).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Dismiss unknown-result reminder for archive.bin" }));
  expect(actions.acknowledge).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  expect(actions.cancel).not.toHaveBeenCalled();
  expect(screen.getByText("Save result unknown")).toBeTruthy();
  expect(screen.queryByText("Saved")).toBeNull();
});

it("shows typed failure feedback without exposing a thrown command message", async () => {
  actions.cancel.mockRejectedValueOnce(new Error("synthetic private native detail"));
  render(view(snapshot([row()])));
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of archive.bin" }));
  await waitFor(() => expect(screen.getByRole("alert").textContent).toContain("transfer or status request failed"));
  expect(screen.queryByText(/synthetic private/)).toBeNull();
});

it("drops an uncertain action error when a fresh snapshot proves the item settled", async () => {
  actions.acknowledge.mockRejectedValueOnce(new Error("lost acknowledgement"));
  const rendered = render(view(snapshot([row({ state: "unknown", canCancel: false, canAcknowledge: true })])));
  await userEvent.click(screen.getByRole("button", { name: "Dismiss unknown-result reminder for archive.bin" }));
  await screen.findByRole("alert");
  rendered.rerender(view(snapshot([])));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(actions.acknowledge).toHaveBeenCalledTimes(1);
  expect(actions.cancel).not.toHaveBeenCalled();
});

it("allows a distinct action after a snapshot settles an action whose reply is still pending", async () => {
  actions.acknowledge.mockReturnValueOnce(new Promise(() => {}));
  const first = row({ state: "unknown", canCancel: false, canAcknowledge: true });
  const rendered = render(view(snapshot([first])));
  await userEvent.click(screen.getByRole("button", { name: "Dismiss unknown-result reminder for archive.bin" }));
  rendered.rerender(view(snapshot([row({ itemId: "item-2", executionId: "execution-2", name: "next.bin" })])));
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of next.bin" }));
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-2", "execution-2");
  expect(actions.acknowledge).toHaveBeenCalledTimes(1);
});

it("renders empty, interrupted and confirmed recent results without retry actions", () => {
  const rendered = render(view(snapshot([])));
  expect(screen.getByText("Upload or download a file to start.")).toBeTruthy();
  expect(screen.queryByText("Transfers continue when you hide Files.")).toBeNull();
  rendered.rerender(view(snapshot([], [row({ state: "interrupted", canCancel: false })])));
  expect(screen.getByText("Connection ended · Not retried")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(actions.cancel).not.toHaveBeenCalled();
});

it("does not turn invalid byte counts into a broken or misleading progress display", () => {
  render(view(snapshot([row({ state: "transferring", transferredBytes: "18446744073709551616" })])));
  expect(screen.getByText("Transferring")).toBeTruthy();
  expect(screen.queryByRole("progressbar")).toBeNull();
  expect(screen.queryByText(/NaN/)).toBeNull();
});

it.each(["upload", "download"] as const)("requests Pause for the exact running %s", async (direction) => {
  render(view(snapshot([row({ direction, state: "transferring", canPause: true })])));
  expect(screen.getByText("Transfers continue when you hide Files.")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Pause transfer of archive.bin" }));
  expect(actions.pause).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  expect(actions.cancel).not.toHaveBeenCalled();
  expect(actions.resume).not.toHaveBeenCalled();
  expect(screen.getByText("Transferring")).toBeTruthy();
  expect(screen.queryByText("Paused")).toBeNull();
});

it("permits Cancel after a Pausing snapshot even if the Pause reply has been lost", async () => {
  let rejectPause!: (reason: Error) => void;
  actions.pause.mockReturnValueOnce(
    new Promise((_, reject) => {
      rejectPause = reject;
    }),
  );
  const download = row({ direction: "download", state: "transferring", canPause: true });
  const rendered = render(view(snapshot([download])));
  await userEvent.click(screen.getByRole("button", { name: "Pause transfer of archive.bin" }));
  rendered.rerender(view(snapshot([{ ...download, state: "pausing", canPause: false }])));
  expect(screen.getByText("Finishing the current part before pausing")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of archive.bin" }));
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  rejectPause(new Error("synthetic old pause error"));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  expect(screen.queryByText("Paused")).toBeNull();
});

it("allows Cancel to supersede a pending Pause before another snapshot arrives", async () => {
  actions.pause.mockReturnValueOnce(new Promise(() => {}));
  render(view(snapshot([row({ direction: "download", state: "transferring", canPause: true })])));
  await userEvent.click(screen.getByRole("button", { name: "Pause transfer of archive.bin" }));
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of archive.bin" }));
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  expect(actions.pause).toHaveBeenCalledTimes(1);
});

it("allows Cancel to supersede a pending Resume and ignores its late failure", async () => {
  let rejectResume!: (reason: Error) => void;
  actions.resume.mockReturnValueOnce(
    new Promise((_, reject) => {
      rejectResume = reject;
    }),
  );
  render(view(snapshot([row({ direction: "download", state: "paused", canResume: true })])));
  await userEvent.click(screen.getByRole("button", { name: "Resume transfer of archive.bin" }));
  const cancel = screen.getByRole("button", { name: "Cancel transfer of archive.bin" });
  expect(cancel.hasAttribute("disabled")).toBe(false);
  await userEvent.click(cancel);
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  await act(async () => rejectResume(new Error("synthetic old resume failure")));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("Paused")).toBeTruthy();
});

it("does not let a late Resume success clear a newer Cancel failure", async () => {
  let finishResume!: (value: { status: "ok"; data: null }) => void;
  actions.resume.mockReturnValueOnce(
    new Promise((resolve) => {
      finishResume = resolve;
    }),
  );
  actions.cancel.mockResolvedValueOnce({ status: "error", error: "localIo" });
  render(view(snapshot([row({ direction: "download", state: "paused", canResume: true })])));
  await userEvent.click(screen.getByRole("button", { name: "Resume transfer of archive.bin" }));
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of archive.bin" }));
  expect((await screen.findByRole("alert")).textContent).toContain("The local file could not be read or saved");
  await act(async () => finishResume({ status: "ok", data: null }));
  expect(screen.getByRole("alert").textContent).toContain("The local file could not be read or saved");
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
});

it("resumes a retained download by keyboard using its existing item and execution", async () => {
  const user = userEvent.setup();
  render(view(snapshot([row({ direction: "download", state: "paused", canResume: true, transferredBytes: "1024" })])));
  expect(screen.getByText(/Resume joins the end of the queue/)).toBeTruthy();
  await user.tab();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Resume transfer of archive.bin" }));
  await user.keyboard("{Enter}");
  expect(actions.resume).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  expect(actions.pause).not.toHaveBeenCalled();
  expect(screen.getByText("Paused")).toBeTruthy();
  expect(screen.getByRole("progressbar").getAttribute("value")).toBe("25");
});

it("releases a lost Resume reply on the new execution and ignores its late failure", async () => {
  let rejectResume!: (reason: Error) => void;
  actions.resume.mockReturnValueOnce(
    new Promise((_, reject) => {
      rejectResume = reject;
    }),
  );
  const download = row({ direction: "download", state: "paused", canResume: true, transferredBytes: "1024" });
  const rendered = render(view(snapshot([download])));
  await userEvent.click(screen.getByRole("button", { name: "Resume transfer of archive.bin" }));
  rendered.rerender(
    view(snapshot([{ ...download, executionId: "execution-2", state: "validating", canResume: false }])),
  );
  expect(screen.getByText("Checking transferred bytes")).toBeTruthy();
  expect(screen.getByRole("progressbar").getAttribute("value")).toBe("25");
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of archive.bin" }));
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-2");
  rejectResume(new Error("synthetic old resume error"));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  expect(actions.resume).toHaveBeenCalledTimes(1);
});

it("retains absolute progress while a resumed download waits at the queue tail", () => {
  render(view(snapshot([row({ direction: "download", state: "queued", transferredBytes: "1024" })])));
  expect(screen.getByText("Queued")).toBeTruthy();
  expect(screen.getByRole("progressbar").getAttribute("value")).toBe("25");
  expect(screen.queryByRole("button", { name: /Resume transfer/ })).toBeNull();
});

it.each(["unknown", "interrupted", "finalizing"] as const)(
  "does not expose pause or resume for %s even with inconsistent action flags",
  (kind) => {
    render(
      view(
        snapshot([
          row({
            direction: "upload",
            state: kind,
            canPause: true,
            canResume: true,
            canCancel: false,
          }),
        ]),
      ),
    );
    expect(screen.queryByRole("button", { name: /Pause transfer|Resume transfer/ })).toBeNull();
    expect(actions.pause).not.toHaveBeenCalled();
    expect(actions.resume).not.toHaveBeenCalled();
  },
);

it.each(["upload", "download"] as const)("localizes paused-%s controls and failures", async (direction) => {
  actions.resume.mockRejectedValueOnce(new Error("synthetic private checkpoint path"));
  render(view(snapshot([row({ direction, state: "paused", canResume: true })]), "zh-Hans"));
  expect(screen.getByText("已暂停")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "继续传输 archive.bin" }));
  expect(actions.resume).toHaveBeenCalledTimes(1);
  await screen.findByRole("alert");
  expect(screen.queryByText(/synthetic private/)).toBeNull();
});

it("keeps ordinary uploads available without an admitted Pause capability", () => {
  render(view(snapshot([row({ direction: "upload", state: "transferring", canPause: false })])));
  expect(screen.queryByRole("button", { name: /Pause transfer|Resume transfer/ })).toBeNull();
  expect(screen.getByRole("button", { name: "Cancel transfer of archive.bin" })).toBeTruthy();
});

function folder(changes: Partial<NonNullable<SessionTransferItem["directoryCopy"]>> = {}) {
  return {
    phase: "copying" as const,
    filesTotal: 24,
    directoriesTotal: 3,
    filesCompleted: 8,
    directoriesCreated: 2,
    currentName: "nested/data.bin",
    rootCreated: true,
    rootCreationUnknown: false,
    issue: null,
    ...changes,
  };
}

it("shows scanning without a byte percentage before the whole tree is known", () => {
  render(
    view(
      snapshot([
        row({
          state: "transferring",
          directoryCopy: folder({
            phase: "scanning",
            filesTotal: null,
            directoriesTotal: null,
            filesCompleted: 0,
            directoriesCreated: 0,
            rootCreated: false,
            currentName: null,
          }),
          totalBytes: "0",
        }),
      ]),
    ),
  );
  expect(screen.getByText("Scanning the complete folder")).toBeTruthy();
  expect(screen.getByText("Files complete: 0 · Folders created: 0 · Totals pending")).toBeTruthy();
  expect(screen.queryByRole("progressbar")).toBeNull();
  expect(screen.queryByText(/100%/)).toBeNull();
});

it("keeps one directory row with aggregate counts and bytes across child finalization", () => {
  const rendered = render(
    view(snapshot([row({ state: "transferring", transferredBytes: "2048", directoryCopy: folder() })])),
  );
  expect(screen.getByText("Copying folder contents")).toBeTruthy();
  expect(screen.getByText("Files: 8 / 24 · Folders: 2 / 3")).toBeTruthy();
  expect(screen.getByText("2,048 / 4,096 bytes · 50%")).toBeTruthy();
  expect(screen.getByText("Current: nested/data.bin")).toBeTruthy();
  expect(screen.getByRole("progressbar")).toHaveProperty("value", 50);
  rendered.rerender(
    view(
      snapshot([
        row({
          state: "finalizing",
          transferredBytes: "4096",
          canCancel: false,
          directoryCopy: folder({ phase: "finalizing", filesCompleted: 23, directoriesCreated: 3 }),
        }),
      ]),
    ),
  );
  expect(screen.getByText("Verifying and saving folder contents")).toBeTruthy();
  expect(screen.getByText("Files: 23 / 24 · Folders: 3 / 3")).toBeTruthy();
  expect(screen.queryByText("Saved")).toBeNull();
  expect(screen.queryByRole("button", { name: /Cancel transfer/ })).toBeNull();
});

it("finishes empty folders through directory counts without a byte ratio", () => {
  render(
    view(
      snapshot(
        [],
        [
          row({
            state: "saved",
            totalBytes: "0",
            canCancel: false,
            directoryCopy: folder({
              filesTotal: 0,
              filesCompleted: 0,
              directoriesTotal: 1,
              directoriesCreated: 1,
              currentName: null,
            }),
          }),
        ],
      ),
    ),
  );
  expect(screen.getByText("Saved")).toBeTruthy();
  expect(screen.getByText("Files: 0 / 0 · Folders: 1 / 1")).toBeTruthy();
  expect(screen.queryByRole("progressbar")).toBeNull();
  expect(screen.queryByText(/100%/)).toBeNull();
});

it.each(["failed", "cancelled", "interrupted"] as const)(
  "discloses retained partial output after directory %s",
  (state) => {
    render(view(snapshot([], [row({ state, canCancel: false, directoryCopy: folder({ issue: "sourceChanged" }) })])));
    expect(screen.getByText(/Completed files and created folders remain at the destination/)).toBeTruthy();
    expect(screen.getByText("Files: 8 / 24 · Folders: 2 / 3")).toBeTruthy();
    expect(screen.getByText("0 / 4,096 bytes · 0%")).toBeTruthy();
    expect(screen.getByText(/The source changed/)).toBeTruthy();
    expect(screen.queryByText("Saved")).toBeNull();
  },
);

it.each(["failed", "conflict"] as const)(
  "identifies a preexisting root without reporting partial completion (%s)",
  (state) => {
    render(
      view(
        snapshot(
          [],
          [
            row({
              state,
              canCancel: false,
              directoryCopy: folder({
                rootCreated: false,
                filesCompleted: 0,
                directoriesCreated: 0,
                issue: "destinationExists",
              }),
            }),
          ],
        ),
      ),
    );
    expect(screen.getByText(/The destination folder already exists/)).toBeTruthy();
    expect(screen.getByText("Folder already exists")).toBeTruthy();
    expect(screen.queryByText(/File changed/)).toBeNull();
    expect(screen.queryByText(/Completed files and created folders remain at the destination/)).toBeNull();
  },
);

it("explains unconfirmed root creation and acknowledges without replay", async () => {
  render(
    view(
      snapshot([
        row({
          state: "unknown",
          canCancel: false,
          canAcknowledge: true,
          directoryCopy: folder({
            rootCreated: false,
            rootCreationUnknown: true,
            filesCompleted: 0,
            directoriesCreated: 0,
            issue: "publicationUnknown",
          }),
        }),
      ]),
    ),
  );
  expect(screen.getByText(/Creation of the destination folder could not be confirmed/)).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Dismiss unknown-result reminder for archive.bin" }));
  expect(actions.acknowledge).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
  expect(actions.resume).not.toHaveBeenCalled();
});

it.each(["transferring", "paused"] as const)(
  "never offers directory Pause or Resume in %s despite inconsistent flags",
  (state) => {
    render(view(snapshot([row({ state, canPause: true, canResume: true, directoryCopy: folder() })])));
    expect(screen.queryByRole("button", { name: /Pause transfer|Resume transfer/ })).toBeNull();
    expect(screen.queryByText(/Resume joins the end of the queue/)).toBeNull();
  },
);

it("localizes directory phase, partial counts and fixed issue", () => {
  render(
    view(
      snapshot([], [row({ state: "failed", canCancel: false, directoryCopy: folder({ issue: "remoteDenied" }) })]),
      "zh-Hans",
    ),
  );
  expect(screen.getByText("文件：8 / 24 · 文件夹：2 / 3")).toBeTruthy();
  expect(screen.getByText("当前：nested/data.bin")).toBeTruthy();
  expect(screen.getByText(/已完成的文件和已创建的文件夹仍保留/)).toBeTruthy();
  expect(screen.getByText("服务器拒绝文件访问，请检查权限并核对目标。")).toBeTruthy();
});

function synchronization(changes: Partial<NonNullable<SessionTransferItem["directorySync"]>> = {}) {
  return {
    phase: "copying" as const,
    filesTotal: 4,
    directoriesTotal: 2,
    filesCreated: 1,
    filesUpdated: 2,
    filesSkipped: 8,
    directoriesCreated: 1,
    currentName: "nested/data.bin",
    failedName: null,
    issue: null,
    ...changes,
  };
}

it("shows incremental synchronization counts independently of new-root folder copy", () => {
  render(view(snapshot([row({ state: "transferring", transferredBytes: "2048", directorySync: synchronization() })])));
  expect(screen.getByText("Synchronizing folder contents")).toBeTruthy();
  expect(
    screen.getByText("Created: 1 · Updated: 2 · Files to transfer: 4 · Skipped: 8 · Folders created: 1 / 2"),
  ).toBeTruthy();
  expect(screen.getByText("Current: nested/data.bin")).toBeTruthy();
  expect(screen.getByRole("progressbar", { name: "Transfer progress for archive.bin" })).toBeTruthy();
  expect(screen.queryByText("Saved")).toBeNull();
});

it("keeps stopped folder results reachable by keyboard without adding an empty queue tab stop", async () => {
  const rendered = render(view(snapshot([])));
  await userEvent.tab();
  expect(document.activeElement).toBe(document.body);
  rendered.rerender(view(snapshot([row({ state: "transferring", directorySync: synchronization() })])));
  await userEvent.tab();
  expect(document.activeElement).toBe(screen.getByRole("list", { name: "Transfers" }));
  rendered.rerender(
    view(
      snapshot(
        [],
        [
          row({
            state: "cancelled",
            canCancel: false,
            directorySync: synchronization({ failedName: "nested/next.bin" }),
          }),
        ],
      ),
    ),
  );
  expect(document.activeElement).toBe(screen.getByRole("list", { name: "Transfers" }));
  await userEvent.tab({ shift: true });
  expect(document.activeElement).toBe(document.body);
  await userEvent.tab();
  expect(document.activeElement).toBe(screen.getByRole("list", { name: "Transfers" }));
  expect(document.activeElement?.textContent).toContain("Stopped at: nested/next.bin");
});

it.each(["copy", "sync"])("returns focus to the queue when cancelling a folder %s", async (operation) => {
  const active = row({
    state: "transferring",
    ...(operation === "sync" ? { directorySync: synchronization() } : { directoryCopy: folder() }),
  });
  const rendered = render(view(snapshot([active])));
  await userEvent.click(screen.getByRole("button", { name: "Cancel transfer of archive.bin" }));
  rendered.rerender(view(snapshot([], [{ ...active, state: "cancelled", canCancel: false }])));
  expect(document.activeElement).toBe(screen.getByRole("list", { name: "Transfers" }));
  expect(actions.cancel).toHaveBeenCalledExactlyOnceWith("session-1", "queue-1", "item-1", "execution-1");
});

it.each(["cancelled", "failed", "interrupted", "unknown"] as const)(
  "discloses retained incremental changes for %s with an already existing root",
  (state) => {
    render(
      view(
        snapshot(
          [],
          [
            row({
              state,
              canCancel: false,
              directorySync: synchronization({ failedName: "nested/next.bin", issue: "publicationUnknown" }),
            }),
          ],
        ),
      ),
    );
    expect(screen.getByText("Stopped at: nested/next.bin")).toBeTruthy();
    expect(screen.queryByText("Current: nested/data.bin")).toBeNull();
    expect(screen.getByText(/Synchronization stopped. Completed changes were kept/)).toBeTruthy();
    expect(screen.getByText(/A file or folder's saved state could not be confirmed/)).toBeTruthy();
    expect(screen.getByText(/Created: 1 · Updated: 2/)).toBeTruthy();
    expect(actions.resume).not.toHaveBeenCalled();
  },
);

it("keeps empty-directory synchronization progress separate from byte percentages", () => {
  render(
    view(
      snapshot([
        row({
          state: "transferring",
          totalBytes: "0",
          directorySync: synchronization({ filesTotal: 0, filesCreated: 0, filesUpdated: 0, filesSkipped: 0 }),
        }),
      ]),
    ),
  );
  expect(screen.getByText(/Folders created: 1 \/ 2/)).toBeTruthy();
  expect(screen.queryByRole("progressbar")).toBeNull();
  expect(screen.queryByText(/100%/)).toBeNull();
});

it.each(["transferring", "paused"] as const)("offers no synchronization Pause or Resume in %s", (state) => {
  render(view(snapshot([row({ state, canPause: true, canResume: true, directorySync: synchronization() })])));
  expect(screen.queryByRole("button", { name: /Pause transfer|Resume transfer/ })).toBeNull();
  expect(screen.queryByText(/Resume joins the end of the queue/)).toBeNull();
});

it("localizes synchronization results and partial completion", () => {
  render(
    view(
      snapshot(
        [],
        [
          row({
            state: "failed",
            canCancel: false,
            directorySync: synchronization({ failedName: "nested/next.bin", issue: "remoteDenied" }),
          }),
        ],
      ),
      "zh-Hans",
    ),
  );
  expect(screen.getByText("已新建：1 · 已更新：2 · 待传输文件总数：4 · 已跳过：8 · 已创建文件夹：1 / 2")).toBeTruthy();
  expect(screen.getByText("停止于：nested/next.bin")).toBeTruthy();
  expect(screen.getByText(/同步已停止，已完成的变化予以保留/)).toBeTruthy();
  expect(screen.getByText("服务器拒绝了文件访问。请检查文件夹权限。")).toBeTruthy();
});
