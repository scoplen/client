// SPDX-License-Identifier: Apache-2.0
import { act, render, screen, waitFor, within } from "@testing-library/react";
import { ContextMenuProvider } from "@scoplen/ui";
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { StrictMode, type ComponentProps } from "react";
import { I18nProvider } from "../src/i18n";
import type { SessionTransferItem, SessionTransferQueueSnapshot } from "../src/ipc/bindings";
import { SessionFiles } from "../src/session-files";

const fileCommands = vi.hoisted(() => ({
  list: vi.fn(),
  preview: vi.fn(),
  compare: vi.fn(),
  download: vi.fn(),
  upload: vi.fn(),
  create: vi.fn(),
  rename: vi.fn(),
  delete: vi.fn(),
  cancel: vi.fn(),
  editorSnapshot: vi.fn(),
}));

vi.mock("../src/ipc/bindings", () => ({
  commands: {
    sessionListFiles: fileCommands.list,
    sessionPreviewFile: fileCommands.preview,
    sessionCompareFiles: fileCommands.compare,
    sessionEnqueueDownload: fileCommands.download,
    sessionEnqueueUpload: fileCommands.upload,
    sessionCreateRemoteDirectory: fileCommands.create,
    sessionRenameRemoteEntry: fileCommands.rename,
    sessionDeleteRemoteEntry: fileCommands.delete,
    sessionCancelFileOperation: fileCommands.cancel,
    sessionEditorSnapshot: fileCommands.editorSnapshot,
  },
}));

type Entry = { name: string; path: number[]; kind: "file" | "directory" | "other"; sizeBytes: string | null };
type Listed = { status: "ok"; data: { entries: Entry[] } } | { status: "error"; error: string };
function queue(changes: Partial<SessionTransferQueueSnapshot> = {}): SessionTransferQueueSnapshot {
  return {
    sessionId: "session-1",
    queueId: "queue-1",
    revision: "1",
    capacity: 16,
    outstanding: 0,
    pickerBusy: false,
    blocksFileOperations: false,
    items: [],
    recent: [],
    ...changes,
  };
}

const queuedItem: SessionTransferItem = {
  itemId: "item-1",
  executionId: "execution-1",
  transportId: "transport-1",
  name: "existing.bin",
  direction: "upload",
  state: "transferring",
  transferredBytes: "0",
  totalBytes: "4",
  canCancel: false,
  canPause: false,
  canResume: false,
  canAcknowledge: false,
  issue: null,
  stagingMayRemain: false,
  directoryCopy: null,
  directorySync: null,
};

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((yes) => {
    resolve = yes;
  });
  return { promise, resolve };
}

function view(
  transportId: string | null = "transport-1",
  onClose = vi.fn(),
  onUploadOutcome = vi.fn(),
  locale: "en" | "zh-Hans" = "en",
  transfers = queue(),
  active = true,
  options: Partial<ComponentProps<typeof SessionFiles>> = {},
) {
  return (
    <I18nProvider locale={locale}>
      <SessionFiles
        sessionId="session-1"
        transportId={transportId}
        connectionLabel="fixture@example"
        active={active}
        onClose={onClose}
        onFileOutcome={onUploadOutcome}
        queue={transfers}
        queueIssue={null}
        onEnqueueFeedback={vi.fn()}
        {...options}
      />
    </I18nProvider>
  );
}

const directory: Entry = { name: "logs", path: [46, 47, 108, 111, 103, 115], kind: "directory", sizeBytes: null };
const file: Entry = { name: "raw.bin", path: [46, 47, 255, 46, 98, 105, 110], kind: "file", sizeBytes: "4" };
const other: Entry = { name: "socket", path: [46, 47, 115, 111, 99, 107, 101, 116], kind: "other", sizeBytes: null };

it("retains an opaque restored directory after failure and retries it until explicit Home", async () => {
  const path = [46, 47, 255, 60, 62];
  const changed = vi.fn();
  const bridgeDetail = "Could not read private fixture path";
  fileCommands.list.mockRejectedValueOnce(new Error(bridgeDetail));
  render(
    view("transport-1", vi.fn(), vi.fn(), "en", queue(), true, {
      initialDirectory: { path, label: "./<img src=x>" },
      onDirectoryChange: changed,
    }),
  );
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Could not complete the file operation.");
  expect(alert.textContent).not.toContain(bridgeDetail);
  expect(fileCommands.list.mock.calls[0]?.[3]).toEqual(path);
  expect(changed).toHaveBeenLastCalledWith(path);
  expect(screen.getByText("./<img src=x>").querySelector("img")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
  expect(fileCommands.list.mock.calls[1]?.[3]).toEqual(path);
  await screen.findByText("This directory is empty.");
  await userEvent.click(screen.getByRole("button", { name: "Home" }));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(3));
  expect(fileCommands.list.mock.calls[2]?.[3]).toEqual([46]);
  expect(changed).toHaveBeenLastCalledWith([46]);
  expect(fileCommands.upload).not.toHaveBeenCalled();
  expect(fileCommands.download).not.toHaveBeenCalled();
});

beforeEach(() => {
  mockIPC(() => undefined);
  fileCommands.list.mockReset().mockResolvedValue({ status: "ok", data: { entries: [] } });
  fileCommands.preview.mockReset().mockResolvedValue({ status: "ok", data: { text: "sample", sizeBytes: 6 } });
  const added = {
    status: "ok",
    data: { status: "queued", queueId: "queue-1", itemId: "item-1", executionId: "execution-1" },
  };
  fileCommands.download.mockReset().mockResolvedValue(added);
  fileCommands.upload.mockReset().mockResolvedValue(added);
  fileCommands.create.mockReset().mockResolvedValue({ status: "ok", data: { status: "saved", message: null } });
  fileCommands.rename.mockReset().mockResolvedValue({ status: "ok", data: { status: "saved", message: null } });
  fileCommands.delete.mockReset().mockResolvedValue({ status: "ok", data: { status: "saved", message: null } });
  fileCommands.cancel.mockReset().mockResolvedValue({ status: "ok", data: null });
  fileCommands.editorSnapshot.mockReset().mockResolvedValue({ status: "ok", data: null });
});

afterEach(() => clearMocks());

it.each([true, false])(
  "only compares Home files after reviewing the resolved path and choosing a peer (resolved %s)",
  async (resolved) => {
    const path = Array.from(new TextEncoder().encode("/home/source/project/config.toml"));
    const source = {
      sessionId: "session-1",
      transportId: "transport-1",
      hostId: "a",
      host: "Source",
      endpoint: "qa@a.test:22",
      route: "Direct",
    };
    const peer = {
      ...source,
      hostId: "b",
      sessionId: "session-2",
      transportId: "transport-2",
      host: "Peer",
      endpoint: "qa@b.test:22",
    };
    const entry = { ...file, name: "config.toml", path: Array.from(new TextEncoder().encode("./project/config.toml")) };
    fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [entry] } });
    fileCommands.preview.mockResolvedValueOnce({
      status: "ok",
      data: { text: "test", sizeBytes: 4, comparisonPath: resolved ? path : null },
    });
    fileCommands.compare.mockReset().mockResolvedValue({
      status: "ok",
      data: { identical: true, differences: 0, blocks: [], omittedRows: 0, alignmentLimited: false },
    });
    render(view("transport-1", vi.fn(), vi.fn(), "en", queue(), true, { comparison: { source, peers: [peer] } }));
    await userEvent.click(await screen.findByRole("button", { name: "Preview config.toml" }));
    if (!resolved) {
      expect(await screen.findByText(/did not provide a usable absolute path/)).toBeTruthy();
      expect(screen.queryByRole("button", { name: "Compare with another host" })).toBeNull();
      expect(fileCommands.compare).not.toHaveBeenCalled();
      return;
    }
    await userEvent.click(await screen.findByRole("button", { name: "Compare with another host" }));
    expect(await screen.findByText("/home/source/project/config.toml")).toBeTruthy();
    expect(fileCommands.compare).not.toHaveBeenCalled();
    await userEvent.click(await screen.findByRole("button", { name: /qa@b.test/ }));
    expect(fileCommands.compare).toHaveBeenCalledExactlyOnceWith(
      { sessionId: "session-1", transportId: "transport-1" },
      { sessionId: "session-2", transportId: "transport-2" },
      expect.any(String),
      path,
    );
  },
);

it("previews only an explicit ordinary file and renders markup as literal text", async () => {
  const literal = '<img src="https://invalid.example/image">\r\n中文\t<a href="https://invalid.example">link</a>';
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [directory, file, other] } });
  fileCommands.preview.mockResolvedValueOnce({ status: "ok", data: { text: literal, sizeBytes: 96 } });
  render(view());
  const preview = await screen.findByRole("button", { name: "Preview raw.bin" });
  expect(fileCommands.preview).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Preview socket" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Preview logs" })).toBeNull();
  await userEvent.click(preview);
  expect(fileCommands.preview).toHaveBeenCalledExactlyOnceWith(
    "session-1",
    "transport-1",
    expect.any(String),
    file.path,
  );
  const content = await screen.findByLabelText("Remote file text");
  expect(content.textContent).toBe(literal);
  expect(content.querySelector("img, a, script, iframe")).toBeNull();
  expect(screen.getByText("fixture@example")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Download raw.bin" }));
  await waitFor(() =>
    expect(fileCommands.download).toHaveBeenCalledExactlyOnceWith("session-1", "transport-1", file.path, "en"),
  );
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(fileCommands.upload).not.toHaveBeenCalled();
  expect(fileCommands.create).not.toHaveBeenCalled();
});

it("shows an empty complete preview in Chinese", async () => {
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  fileCommands.preview.mockResolvedValueOnce({ status: "ok", data: { text: "", sizeBytes: 0 } });
  render(view("transport-1", vi.fn(), vi.fn(), "zh-Hans"));
  await userEvent.click(await screen.findByRole("button", { name: "预览 raw.bin" }));
  expect(await screen.findByText("此文本文件为空。")).toBeTruthy();
  expect(screen.getByText("0 字节 · UTF-8")).toBeTruthy();
  expect(screen.queryByLabelText("远程文件文本")).toBeNull();
});

it.each([
  ["tooLarge", "256 KiB"],
  ["notText", "not supported UTF-8 text"],
  ["fileChanged", "changed while reading"],
  ["notRegularFile", "Only ordinary remote files"],
  ["missingMetadata", "file metadata needed"],
  ["remoteDenied", "server refused the preview"],
  ["timeout", "timed out"],
  ["unavailable", "file access is unavailable"],
] as const)("localizes a %s refusal and retries only after explicit intent", async (issue, message) => {
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  fileCommands.preview.mockResolvedValueOnce({ status: "error", error: issue });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  expect((await screen.findByRole("alert")).textContent).toContain(message);
  const download = within(screen.getByRole("dialog")).queryByRole("button", { name: "Download raw.bin" });
  expect(!!download).toBe(issue === "tooLarge" || issue === "notText");
  expect(fileCommands.download).not.toHaveBeenCalled();
  expect(fileCommands.preview).toHaveBeenCalledTimes(1);
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByLabelText("Remote file text")).toBeTruthy();
  expect(fileCommands.preview).toHaveBeenCalledTimes(2);
});

it("does not reveal bridge exception contents in a preview", async () => {
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  fileCommands.preview.mockRejectedValueOnce(new Error("private remote file contents"));
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  expect((await screen.findByRole("alert")).textContent).toContain("could not be previewed safely");
  expect(screen.queryByText(/private remote/)).toBeNull();
});

it("cancels closing preview and discards its late text", async () => {
  const pending = deferred<{ status: "ok"; data: { text: string; sizeBytes: number } }>();
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  fileCommands.preview.mockReturnValueOnce(pending.promise);
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  expect(await screen.findByText("Reading remote text…")).toBeTruthy();
  const operation = fileCommands.preview.mock.calls[0]?.[2];
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(fileCommands.cancel).toHaveBeenCalledWith("session-1", "transport-1", operation);
  await act(async () => pending.resolve({ status: "ok", data: { text: "late private text", sizeBytes: 17 } }));
  expect(screen.queryByText("late private text")).toBeNull();
});

it("a late close acknowledgement cannot close a newer preview of the same file", async () => {
  const oldRead = deferred<{ status: "ok"; data: { text: string; sizeBytes: number } }>();
  const oldCancel = deferred<{ status: "ok"; data: null }>();
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  fileCommands.preview.mockReturnValueOnce(oldRead.promise);
  fileCommands.cancel.mockReturnValueOnce(oldCancel.promise);
  const rendered = render(view("old-transport"));
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  await screen.findByText("Reading remote text…");
  await userEvent.keyboard("{Escape}");
  rendered.rerender(view("new-transport"));
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  await screen.findByLabelText("Remote file text");
  await act(async () => oldCancel.resolve({ status: "ok", data: null }));
  expect(screen.getByRole("dialog")).toBeTruthy();
  expect(screen.getByLabelText("Remote file text").textContent).toBe("sample");
  await act(async () => oldRead.resolve({ status: "ok", data: { text: "stale", sizeBytes: 5 } }));
  expect(screen.queryByText("stale")).toBeNull();
});

it("discards the preview when its tab becomes inactive without reopening it on return", async () => {
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  const rendered = render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  await screen.findByLabelText("Remote file text");
  rendered.rerender(view("transport-1", vi.fn(), vi.fn(), "en", queue(), false));
  expect(screen.queryByRole("dialog")).toBeNull();
  rendered.rerender(view());
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Preview raw.bin" }).hasAttribute("disabled")).toBe(false),
  );
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(fileCommands.preview).toHaveBeenCalledTimes(1);
});

it("opens and closes preview by keyboard and returns focus to its action", async () => {
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  render(view());
  const action = await screen.findByRole("button", { name: "Preview raw.bin" });
  action.focus();
  await userEvent.keyboard("{Enter}");
  await screen.findByLabelText("Remote file text");
  await waitFor(() => expect(screen.getByRole("dialog").contains(document.activeElement)).toBe(true));
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await waitFor(() => expect(document.activeElement).toBe(action));
});

it("restores preview focus to the rebuilt action after a delayed directory response", async () => {
  const reloaded = deferred<Listed>();
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [file] } })
    .mockReturnValueOnce(reloaded.promise);
  render(view());
  const oldAction = await screen.findByRole("button", { name: "Preview raw.bin" });
  oldAction.focus();
  await userEvent.keyboard("{Enter}");
  await screen.findByLabelText("Remote file text");
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
  expect(oldAction.isConnected).toBe(false);
  await act(async () => reloaded.resolve({ status: "ok", data: { entries: [file] } }));
  const newAction = await screen.findByRole("button", { name: "Preview raw.bin" });
  expect(newAction).not.toBe(oldAction);
  await waitFor(() => expect(document.activeElement).toBe(newAction));
});

it("keeps the focus request when a frame runs before the old listing unmounts", async () => {
  const reloaded = deferred<Listed>();
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [file] } })
    .mockReturnValueOnce(reloaded.promise);
  render(view());
  const oldAction = await screen.findByRole("button", { name: "Preview raw.bin" });
  await userEvent.click(oldAction);
  await screen.findByLabelText("Remote file text");
  await waitFor(() => expect(screen.getByRole("dialog").contains(document.activeElement)).toBe(true));

  // Let the closing frame run before React commits the asynchronous listing update.
  const frames = vi.spyOn(window, "requestAnimationFrame").mockImplementation((callback) => {
    queueMicrotask(() => callback(performance.now()));
    return 0;
  });
  try {
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(oldAction.isConnected).toBe(false));
  } finally {
    frames.mockRestore();
  }
  await act(async () => reloaded.resolve({ status: "ok", data: { entries: [file] } }));
  const newAction = await screen.findByRole("button", { name: "Preview raw.bin" });
  await waitFor(() => expect(document.activeElement).toBe(newAction));
});

it("returns focus to Files when a transfer prevents a refresh on close", async () => {
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  const rendered = render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  await screen.findByLabelText("Remote file text");
  rendered.rerender(view("transport-1", vi.fn(), vi.fn(), "en", queue({ blocksFileOperations: true })));
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: "Close files" })));
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
});

it("returns focus to Files when the previewed file disappears and leaves it there after refresh", async () => {
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [file] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [] } })
    .mockResolvedValue({ status: "ok", data: { entries: [file] } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  await screen.findByLabelText("Remote file text");
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: "Close files" })));
  const refresh = screen.getByRole("button", { name: "Refresh files" });
  await userEvent.click(refresh);
  await screen.findByRole("button", { name: "Preview raw.bin" });
  await act(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
  expect(document.activeElement).toBe(refresh);
});

it("keeps the chosen control focused while the directory refreshes after preview", async () => {
  const reloaded = deferred<Listed>();
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [file] } })
    .mockReturnValueOnce(reloaded.promise);
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Preview raw.bin" }));
  await screen.findByLabelText("Remote file text");
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
  const close = screen.getByRole("button", { name: "Close files" });
  close.focus();
  await act(async () => reloaded.resolve({ status: "ok", data: { entries: [file] } }));
  await screen.findByRole("button", { name: "Preview raw.bin" });
  await act(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));
  expect(document.activeElement).toBe(close);
});

it("blocks preview behind runnable queue work but allows it with only paused or unknown items", async () => {
  fileCommands.list.mockResolvedValue({ status: "ok", data: { entries: [file] } });
  const rendered = render(view());
  await screen.findByRole("button", { name: "Preview raw.bin" });
  rendered.rerender(
    view(
      "transport-1",
      vi.fn(),
      vi.fn(),
      "en",
      queue({ blocksFileOperations: true, outstanding: 1, items: [queuedItem] }),
    ),
  );
  expect(screen.getByRole("button", { name: "Preview raw.bin" }).hasAttribute("disabled")).toBe(true);
  expect(fileCommands.preview).not.toHaveBeenCalled();
  rendered.rerender(
    view("transport-1", vi.fn(), vi.fn(), "en", queue({ blocksFileOperations: false, outstanding: 16 })),
  );
  await waitFor(() =>
    expect(screen.getByRole("button", { name: "Preview raw.bin" }).hasAttribute("disabled")).toBe(false),
  );
  await userEvent.click(screen.getByRole("button", { name: "Preview raw.bin" }));
  expect(await screen.findByLabelText("Remote file text")).toBeTruthy();
  const download = screen.getByRole("button", { name: "Download raw.bin" });
  expect(download).toHaveProperty("disabled", true);
  await userEvent.click(download);
  expect(fileCommands.download).not.toHaveBeenCalled();
  expect(screen.getByLabelText("Remote file text")).toBeTruthy();
  rendered.rerender(view("transport-1", vi.fn(), vi.fn(), "en", queue({ pickerBusy: true })));
  expect(download).toHaveProperty("disabled", true);
  rendered.rerender(view());
  expect(download).toHaveProperty("disabled", false);
  await userEvent.click(download);
  expect(fileCommands.download).toHaveBeenCalledExactlyOnceWith("session-1", "transport-1", file.path, "en");
  expect(fileCommands.preview).toHaveBeenCalledTimes(1);
});

it("adds native-selected uploads to the queue with the current raw directory", async () => {
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [directory] } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "logs" }));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
  await userEvent.click(screen.getByRole("button", { name: "Upload file" }));
  expect(fileCommands.upload).toHaveBeenCalledExactlyOnceWith("session-1", "transport-1", directory.path, "en");
  expect(screen.queryByText("Saved")).toBeNull();
  expect(fileCommands.list).toHaveBeenCalledTimes(2);
});

it("passes the current Chinese language to native selection", async () => {
  render(view("transport-1", vi.fn(), vi.fn(), "zh-Hans"));
  await screen.findByText("此目录为空。");
  await userEvent.click(screen.getByRole("button", { name: "上传文件" }));
  expect(fileCommands.upload).toHaveBeenCalledExactlyOnceWith("session-1", "transport-1", [46], "zh-Hans");
});

it("keeps the listing available for enqueueing while transfers block browsing and mutations", async () => {
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [directory, file] } });
  const rendered = render(view());
  await screen.findByRole("button", { name: "logs" });
  rendered.rerender(
    view(
      "transport-1",
      vi.fn(),
      vi.fn(),
      "en",
      queue({ outstanding: 1, blocksFileOperations: true, items: [queuedItem] }),
    ),
  );
  expect(screen.getByRole("button", { name: "logs" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByRole("button", { name: "Refresh files" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByRole("button", { name: "Delete raw.bin" }).hasAttribute("disabled")).toBe(true);
  await userEvent.click(screen.getByRole("button", { name: "Download raw.bin" }));
  expect(fileCommands.download).toHaveBeenCalledExactlyOnceWith("session-1", "transport-1", file.path, "en");
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
});

it("does not cancel or replay an enqueue when Files closes", async () => {
  const pending = deferred<{ status: "ok"; data: { status: "cancelled" } }>();
  fileCommands.upload.mockReturnValueOnce(pending.promise);
  const rendered = render(view());
  await screen.findByText("This directory is empty.");
  await userEvent.click(screen.getByRole("button", { name: "Upload file" }));
  rendered.unmount();
  expect(fileCommands.cancel).not.toHaveBeenCalled();
  await act(async () => pending.resolve({ status: "ok", data: { status: "cancelled" } }));
  expect(fileCommands.upload).toHaveBeenCalledTimes(1);
});

it("keeps one native selection pending and renders fixed enqueue failures", async () => {
  const pending = deferred<{ status: "error"; error: "nativeDialogBusy" }>();
  fileCommands.upload.mockReturnValueOnce(pending.promise);
  render(view());
  await screen.findByText("This directory is empty.");
  const upload = screen.getByRole("button", { name: "Upload file" });
  await userEvent.dblClick(upload);
  expect(fileCommands.upload).toHaveBeenCalledTimes(1);
  expect(upload.hasAttribute("disabled")).toBe(true);
  await act(async () => pending.resolve({ status: "error", error: "nativeDialogBusy" }));
  expect(screen.getByRole("alert").textContent).toContain("Finish the current file selection");
});

it("does not expose or replay a rejected native enqueue", async () => {
  fileCommands.upload.mockRejectedValueOnce(new Error("synthetic private path"));
  render(view());
  await screen.findByText("This directory is empty.");
  await userEvent.click(screen.getByRole("button", { name: "Upload file" }));
  expect(screen.getByRole("alert").textContent).toContain("transfer or status request failed");
  expect(screen.queryByText(/synthetic private/)).toBeNull();
  expect(fileCommands.upload).toHaveBeenCalledTimes(1);
});

it("reserves full capacity for unknown results while allowing directory inspection", async () => {
  render(view("transport-1", vi.fn(), vi.fn(), "en", queue({ outstanding: 16 })));
  await screen.findByText("This directory is empty.");
  expect(screen.getByRole("button", { name: "Upload file" }).hasAttribute("disabled")).toBe(true);
  await userEvent.click(screen.getByRole("button", { name: "Refresh files" }));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
  expect(fileCommands.upload).not.toHaveBeenCalled();
});

it("shows retained transfer results without issuing file requests after disconnect", async () => {
  render(view(null, vi.fn(), vi.fn(), "en", queue({ recent: [{ ...queuedItem, state: "interrupted" }] })));
  expect(screen.getByText("Connection ended · Not retried")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Upload file" }).hasAttribute("disabled")).toBe(true);
  await act(async () => {});
  expect(fileCommands.list).not.toHaveBeenCalled();
});

it("opens one directory request in StrictMode and reports an empty directory", async () => {
  render(<StrictMode>{view()}</StrictMode>);
  await waitFor(() => expect(screen.getByText("This directory is empty.")).toBeTruthy());
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
  expect(fileCommands.list.mock.calls[0]).toMatchObject(["session-1", "transport-1", expect.any(String), [46]]);
});

function namedFile(name: string, sizeBytes: string | null = "4"): Entry {
  return { ...file, name, path: Array.from(new TextEncoder().encode("./" + name)), sizeBytes };
}

it("filters the current listing and sorts full-width byte sizes without requesting another directory", async () => {
  const user = userEvent.setup();
  const entries = [
    directory,
    namedFile("run-2.TXT", "9007199254740992"),
    namedFile("run-10.log", "9007199254740993"),
    namedFile(".env"),
    other,
  ];
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries } });
  render(view());
  const rows = () =>
    within(screen.getByRole("region", { name: "Remote directory files" }))
      .getAllByRole("listitem")
      .map((row) => row.textContent);
  await screen.findByText(".env");
  await user.click(screen.getByRole("button", { name: "Show hidden files" }));
  expect(screen.queryByText(".env")).toBeNull();
  const filter = screen.getByRole("searchbox", { name: "Filter files" });
  await user.type(filter, "RUN");
  expect(rows()).toEqual(["run-2.TXT", "run-10.log"]);
  await user.click(screen.getByRole("combobox", { name: "Sort files by" }));
  await user.click(await screen.findByRole("option", { name: "Size" }));
  expect(rows()[0]).toContain("run-10.log");
  await user.click(screen.getByRole("button", { name: "Sort ascending" }));
  expect(rows()[0]).toContain("run-2.TXT");
  await user.click(screen.getByRole("combobox", { name: "Sort files by" }));
  await user.click(await screen.findByRole("option", { name: "Type" }));
  expect(rows()[0]).toContain("run-10.log");
  await user.type(filter, "?");
  expect(screen.getByText("No matching files.")).toBeTruthy();
  await user.keyboard("{Escape}");
  expect(rows()[0]).toContain("logs");
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
});

it("filters and sorts by the complete basename even when the display label was shortened", async () => {
  const user = userEvent.setup();
  const prefix = "a".repeat(128);
  const long = { ...namedFile(prefix + "-backup.zip"), name: prefix + "…" };
  const entries = [long, namedFile("release.pdf"), file];
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries } });
  render(view());
  await screen.findByText(long.name);
  await user.click(screen.getByRole("combobox", { name: "Sort files by" }));
  await user.click(await screen.findByRole("option", { name: "Type" }));
  const rows = within(screen.getByRole("region", { name: "Remote directory files" })).getAllByRole("listitem");
  expect(rows.map((row) => row.textContent)).toEqual([file.name, "release.pdf", long.name]);
  await user.type(screen.getByRole("searchbox", { name: "Filter files" }), "BACKUP.ZIP");
  expect(screen.getByText(long.name)).toBeTruthy();
  expect(screen.queryByText(file.name)).toBeNull();
  await user.click(screen.getByRole("button", { name: "Download " + long.name }));
  expect(fileCommands.download).toHaveBeenCalledExactlyOnceWith("session-1", "transport-1", long.path, "en");
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
});

it("revisits opaque paths, clears the forward branch and drops pins on reconnect", async () => {
  const user = userEvent.setup();
  const opaque = { ...directory, name: "bad-byte", path: [46, 47, 255] };
  fileCommands.list.mockImplementation((_session, _transport, _operation, path: number[]) => ({
    status: "ok",
    data: { entries: path.length === 1 ? [opaque, directory] : [file] },
  }));
  const rendered = render(view());
  const click = async (name: string) => user.click(await screen.findByRole("button", { name }));
  await click("bad-byte");
  await screen.findByText("raw.bin");
  await click("Pin folder in Files");
  await click("Back");
  await screen.findByText("logs");
  await click("Forward");
  await screen.findByText("raw.bin");
  expect(fileCommands.list.mock.calls.at(-1)?.[3]).toEqual(opaque.path);
  await click("Back");
  await click("logs");
  await screen.findByText("raw.bin");
  expect(screen.getByRole("button", { name: "Forward" })).toHaveProperty("disabled", true);
  await user.click(screen.getByRole("combobox", { name: "Pinned folders" }));
  await user.click(await screen.findByRole("option", { name: "bad-byte" }));
  await waitFor(() => expect(fileCommands.list.mock.calls.at(-1)?.[3]).toEqual(opaque.path));
  rendered.rerender(view("replacement"));
  await screen.findByText("logs");
  expect(screen.queryByRole("combobox", { name: "Pinned folders" })).toBeNull();
  expect(screen.getByRole("button", { name: "Back" })).toHaveProperty("disabled", true);
  expect(fileCommands.list.mock.calls.at(-1)?.[3]).toEqual([46]);
});

it("copies or proposes only exact printable UTF-8 SFTP paths after explicit selection", async () => {
  const user = userEvent.setup();
  const onInsertPath = vi.fn();
  const ordinary = namedFile("测试 '$(date).txt");
  const entries = [file, ordinary, namedFile("line\nbreak"), namedFile("escape\x1b"), namedFile("hidden\u202evalue")];
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries } });
  render(
    <ContextMenuProvider editLabels={{ cut: "Cut", copy: "Copy", paste: "Paste", selectAll: "Select all" }}>
      {view("transport-1", vi.fn(), vi.fn(), "en", queue(), true, { onInsertPath })}
    </ContextMenuProvider>,
  );
  const actions = await screen.findAllByRole("button", { name: /^Path actions for/ });
  expect(actions).toHaveLength(1);
  await user.click(actions[0]!);
  await user.click(await screen.findByRole("menuitem", { name: "Copy SFTP path" }));
  expect(await navigator.clipboard.readText()).toBe("./" + ordinary.name);
  expect(onInsertPath).not.toHaveBeenCalled();
  await user.click(actions[0]!);
  await user.click(await screen.findByRole("menuitem", { name: "Insert path from $HOME" }));
  expect(onInsertPath).toHaveBeenCalledExactlyOnceWith("./" + ordinary.name);
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
});

it("navigates with raw path bytes and downloads only regular files", async () => {
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [directory, file, other] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [file] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [directory, file, other] } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "logs" }));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
  expect(fileCommands.list.mock.calls[1]?.[3]).toEqual(directory.path);
  await userEvent.click(screen.getByRole("button", { name: "Home" }));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(3));
  expect(screen.queryByRole("button", { name: "Download socket" })).toBeNull();
  await userEvent.click(await screen.findByRole("button", { name: "Download raw.bin" }));
  expect(fileCommands.download).toHaveBeenCalledWith("session-1", "transport-1", file.path, "en");
  expect(screen.queryByText("Saved")).toBeNull();
});

it("cancels the old transport and ignores its late directory response", async () => {
  const old = deferred<Listed>();
  fileCommands.list
    .mockReturnValueOnce(old.promise)
    .mockResolvedValueOnce({ status: "ok", data: { entries: [directory] } });
  const rendered = render(view("old-transport"));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(1));
  const oldOperation = fileCommands.list.mock.calls[0]?.[2];
  rendered.rerender(view("new-transport"));
  await waitFor(() => expect(fileCommands.cancel).toHaveBeenCalledWith("session-1", "old-transport", oldOperation));
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
  await act(async () => old.resolve({ status: "ok", data: { entries: [file] } }));
  expect(screen.getByRole("button", { name: "logs" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Download raw.bin" })).toBeNull();
});

it("keeps directory navigation available when Rust reports only paused downloads", async () => {
  const paused = { ...queuedItem, direction: "download" as const, state: "paused" as const, canResume: true };
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [directory] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [] } });
  render(
    view(
      "transport-1",
      vi.fn(),
      vi.fn(),
      "en",
      queue({
        items: [paused],
        outstanding: 1,
        blocksFileOperations: false,
      }),
    ),
  );
  await userEvent.click(await screen.findByRole("button", { name: "logs" }));
  await screen.findByText("This directory is empty.");
  expect(fileCommands.list).toHaveBeenLastCalledWith("session-1", "transport-1", expect.any(String), directory.path);
  expect(screen.getByText("Paused")).toBeTruthy();
  expect(screen.getByRole("button", { name: "New folder" }).hasAttribute("disabled")).toBe(false);
  expect(fileCommands.upload).not.toHaveBeenCalled();
  expect(fileCommands.download).not.toHaveBeenCalled();
});

it("creates one folder in the current opaque directory and refreshes after success", async () => {
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [directory] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [{ ...directory, name: "snapshots" }] } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "logs" }));
  await screen.findByText("This directory is empty.");
  await userEvent.click(screen.getByRole("button", { name: "New folder" }));
  const submit = screen.getByRole("button", { name: "Create folder" });
  expect(submit.hasAttribute("disabled")).toBe(true);
  await userEvent.type(screen.getByRole("textbox", { name: "Name" }), "snapshots");
  await userEvent.click(submit);
  expect(fileCommands.create).toHaveBeenCalledWith(
    "session-1",
    "transport-1",
    expect.any(String),
    directory.path,
    "snapshots",
    "en",
  );
  expect(await screen.findByText("Folder created in this directory.")).toBeTruthy();
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(3));
});

it("passes the Chinese locale to folder creation and keeps directory paths as bytes", async () => {
  render(view("transport-1", vi.fn(), vi.fn(), "zh-Hans"));
  await screen.findByText("此目录为空。");
  await userEvent.click(screen.getByRole("button", { name: "新建文件夹" }));
  await userEvent.type(screen.getByRole("textbox", { name: "名称" }), "归档");
  await userEvent.click(screen.getByRole("button", { name: "创建文件夹" }));
  expect(fileCommands.create).toHaveBeenCalledWith(
    "session-1",
    "transport-1",
    expect.any(String),
    [46],
    "归档",
    "zh-Hans",
  );
});

it.each([file, directory])("renames only listed regular items using their opaque source path", async (entry) => {
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [entry, other] } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: `Rename ${entry.name}` }));
  expect(screen.getByText(/a simultaneous remote change may be replaced on some servers/i)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Rename socket" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Delete socket" })).toBeNull();
  const field = screen.getByRole("textbox", { name: "Name" });
  expect((field as HTMLInputElement).value).toBe("");
  await userEvent.type(field, "new-name");
  await userEvent.click(screen.getByRole("button", { name: "Rename" }));
  expect(fileCommands.rename).toHaveBeenCalledWith(
    "session-1",
    "transport-1",
    expect.any(String),
    [46],
    entry.path,
    "new-name",
    "en",
  );
  expect(await screen.findByText("Remote item renamed.")).toBeTruthy();
  await waitFor(() => expect(fileCommands.list).toHaveBeenCalledTimes(2));
});

it("sends deletion directly to Rust for native confirmation and keeps a cancelled listing", async () => {
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [file, directory] } });
  fileCommands.delete.mockResolvedValueOnce({ status: "ok", data: { status: "cancelled", message: null } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Delete raw.bin" }));
  expect(fileCommands.delete).toHaveBeenCalledWith(
    "session-1",
    "transport-1",
    expect.any(String),
    [46],
    file.path,
    "en",
  );
  expect(await screen.findByText("Remote operation cancelled.")).toBeTruthy();
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
  await userEvent.click(screen.getByRole("button", { name: "Delete logs" }));
  expect(fileCommands.delete).toHaveBeenCalledWith(
    "session-1",
    "transport-1",
    expect.any(String),
    [46],
    directory.path,
    "en",
  );
  expect(fileCommands.delete).toHaveBeenCalledTimes(2);
});

it("deletes a nested file with the current directory and entry paths kept separate", async () => {
  const nested = { ...file, path: [...directory.path, 47, 255, 46, 98, 105, 110] };
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [directory] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [nested] } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "logs" }));
  await userEvent.click(await screen.findByRole("button", { name: "Delete raw.bin" }));
  expect(fileCommands.delete).toHaveBeenCalledWith(
    "session-1",
    "transport-1",
    expect.any(String),
    directory.path,
    nested.path,
    "en",
  );
});

it("keeps a mutation inside the single-operation fence until Rust returns", async () => {
  const pending = deferred<{ status: "ok"; data: { status: "cancelled"; message: null } }>();
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [file] } });
  fileCommands.delete.mockReturnValueOnce(pending.promise);
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Delete raw.bin" }));
  expect(screen.getByRole("button", { name: "Upload file" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByRole("button", { name: "New folder" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByRole("button", { name: "Rename raw.bin" }).hasAttribute("disabled")).toBe(true);
  const operationId = fileCommands.delete.mock.calls[0]?.[2];
  await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(fileCommands.cancel).toHaveBeenCalledWith("session-1", "transport-1", operationId);
  await act(async () => pending.resolve({ status: "ok", data: { status: "cancelled", message: null } }));
  expect(await screen.findByText("Remote operation cancelled.")).toBeTruthy();
  expect(fileCommands.delete).toHaveBeenCalledTimes(1);
});

it.each([
  ["conflict", "The remote item changed or the target name already exists. Refresh the directory before trying again."],
  ["unsupported", "This type of remote directory or item cannot be changed here. Refresh to check it."],
  ["failed", "Could not complete the remote operation. Refresh the directory and check before trying again."],
])("shows a %s mutation without refreshing or retrying", async (status, copy) => {
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [file] } });
  fileCommands.delete.mockResolvedValueOnce({ status: "ok", data: { status, message: "untrusted detail" } });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Delete raw.bin" }));
  expect(await screen.findByText(copy)).toBeTruthy();
  expect(screen.queryByText("untrusted detail")).toBeNull();
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
  expect(fileCommands.delete).toHaveBeenCalledTimes(1);
});

it("keeps an uncertain old-transport mutation in the session outcome channel", async () => {
  const pending = deferred<{ status: "ok"; data: { status: "unknown"; message: null } }>();
  fileCommands.rename.mockReturnValueOnce(pending.promise);
  fileCommands.list
    .mockResolvedValueOnce({ status: "ok", data: { entries: [file] } })
    .mockResolvedValueOnce({ status: "ok", data: { entries: [directory] } });
  const onFileOutcome = vi.fn();
  const rendered = render(view("old-transport", vi.fn(), onFileOutcome));
  await userEvent.click(await screen.findByRole("button", { name: "Rename raw.bin" }));
  await userEvent.type(screen.getByRole("textbox", { name: "Name" }), "new.bin");
  await userEvent.click(screen.getByRole("button", { name: "Rename" }));
  const oldOperation = fileCommands.rename.mock.calls[0]?.[2];
  rendered.rerender(view("new-transport", vi.fn(), onFileOutcome));
  await waitFor(() => expect(fileCommands.cancel).toHaveBeenCalledWith("session-1", "old-transport", oldOperation));
  await screen.findByRole("button", { name: "logs" });
  await act(async () => pending.resolve({ status: "ok", data: { status: "unknown", message: null } }));
  expect(onFileOutcome).toHaveBeenCalledWith({
    transportId: "old-transport",
    operationId: oldOperation,
    status: "unknown",
    stagingMayRemain: false,
  });
  expect(fileCommands.rename).toHaveBeenCalledTimes(1);
  expect(fileCommands.list).toHaveBeenCalledTimes(2);
  expect(screen.getByRole("button", { name: "logs" })).toBeTruthy();
});

it("treats a rejected mutation IPC promise as unknown without an automatic retry", async () => {
  fileCommands.list.mockResolvedValueOnce({ status: "ok", data: { entries: [file] } });
  fileCommands.delete.mockRejectedValueOnce(new Error("untrusted bridge detail"));
  const onFileOutcome = vi.fn();
  render(view("transport-1", vi.fn(), onFileOutcome));
  await userEvent.click(await screen.findByRole("button", { name: "Delete raw.bin" }));
  await waitFor(() => expect(onFileOutcome).toHaveBeenCalledTimes(1));
  expect(onFileOutcome.mock.calls[0]?.[0]).toMatchObject({ status: "unknown", stagingMayRemain: false });
  expect(screen.queryByText("untrusted bridge detail")).toBeNull();
  expect(fileCommands.list).toHaveBeenCalledTimes(1);
  expect(fileCommands.delete).toHaveBeenCalledTimes(1);
});
