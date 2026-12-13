// SPDX-License-Identifier: Apache-2.0
import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider } from "../src/i18n";
import type { FileComparison } from "../src/ipc/bindings";
import { SessionFileComparison, type ComparisonPeer } from "../src/session-file-comparison";

const commands = vi.hoisted(() => ({
  sessionCompareFiles: vi.fn(),
  sessionCancelFileOperation: vi.fn(),
}));
vi.mock("../src/ipc/bindings", () => ({ commands }));

const peer = (host: string): ComparisonPeer => ({
  host,
  sessionId: `session-${host}`,
  transportId: `transport-${host}`,
  hostId: `host-${host}`,
  endpoint: `ops@${host}.test`,
  route: "Direct",
});

function view(onClose = vi.fn(), source = peer("source"), path = [47, 97]) {
  return (
    <I18nProvider locale="en">
      <SessionFileComparison source={source} peers={[peer("other")]} path={path} onClose={onClose} />
    </I18nProvider>
  );
}

const sparse: FileComparison = {
  identical: false,
  alignmentLimited: false,
  differences: 2,
  omittedRows: 494,
  blocks: [
    { leftStart: 1, rightStart: 1, count: 1, changed: true, left: "first\n", right: "first\r\n" },
    { leftStart: 2, rightStart: 2, count: 2, changed: false, left: "context\n\n", right: "context\n\n" },
    { leftStart: 498, rightStart: 498, count: 2, changed: false, left: "a\nb\n", right: "a\nb\n" },
    { leftStart: 500, rightStart: 500, count: 1, changed: true, left: "last\n", right: "<img src=x>" },
  ],
};

beforeEach(() => {
  commands.sessionCompareFiles.mockReset().mockResolvedValue({ status: "ok", data: sparse });
  commands.sessionCancelFileOperation.mockReset().mockResolvedValue(null);
});

it("keeps the first and last differences, blank rows and exact line endings when folding context", async () => {
  const user = userEvent.setup();
  const app = render(view());
  await user.click(screen.getByRole("button", { name: /ops@other/ }));
  await screen.findByText("2 changed rows");
  expect(screen.getByText("494 matching rows hidden")).toBeTruthy();
  expect(screen.getByRole("table").querySelectorAll("tbody tr")).toHaveLength(6);
  await user.click(screen.getByRole("button", { name: "Show only changes" }));
  const table = screen.getByRole("table");
  expect(table.querySelectorAll("tbody tr")).toHaveLength(2);
  expect(screen.getByText("CRLF")).toBeTruthy();
  expect(screen.getByText("No newline")).toBeTruthy();
  expect(screen.getAllByText("500")).toHaveLength(2);
  expect(screen.getByText("<img src=x>")).toBeTruthy();
  expect(table.querySelector("img")).toBeNull();
  expect(screen.queryByText("context")).toBeNull();
  app.rerender(view());
  expect(commands.sessionCompareFiles).toHaveBeenCalledTimes(1);
  app.rerender(view(vi.fn(), { ...peer("source"), transportId: "replacement" }));
  expect(screen.queryByText("last")).toBeNull();
  expect(commands.sessionCompareFiles).toHaveBeenCalledTimes(1);
});

it.each([false, true])("pages inserted lines without rereading either host (limited = %s)", async (limited) => {
  const data: FileComparison = {
    identical: false,
    alignmentLimited: limited,
    differences: 241,
    omittedRows: 0,
    blocks: [
      { leftStart: 1, rightStart: 1, count: 1, changed: false, left: "head\n", right: "head\n" },
      { leftStart: 2, rightStart: 2, count: 240, changed: true, left: "old\n", right: "new\n".repeat(239) + "end\n" },
      { leftStart: 3, rightStart: 242, count: 1, changed: true, left: "", right: "inserted\n" },
    ],
  };
  commands.sessionCompareFiles.mockResolvedValueOnce({ status: "ok", data });
  const user = userEvent.setup();
  render(view());
  await user.click(screen.getByRole("button", { name: /ops@other/ }));
  await screen.findByText("Page 1 of 2");
  expect(screen.getByRole("table").querySelectorAll("tbody tr")).toHaveLength(240);
  expect(screen.queryByText("end")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Next page" }));
  expect(screen.getByText("Page 2 of 2")).toBeTruthy();
  expect(screen.getByText("241")).toBeTruthy();
  expect(screen.getByText("end")).toBeTruthy();
  expect(screen.getByText("inserted")).toBeTruthy();
  expect(screen.getByText("242")).toBeTruthy();
  expect((screen.getByRole("button", { name: "Next page" }) as HTMLButtonElement).disabled).toBe(true);
  if (limited) {
    expect(screen.getByText(/alignment reached its size limit/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Show only changes" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Previous page" }));
  } else {
    await user.click(screen.getByRole("button", { name: "Show only changes" }));
    expect(screen.getByText("end")).toBeTruthy();
    expect(screen.queryByText("head")).toBeNull();
  }
  expect(screen.getByText("Page 1 of 2")).toBeTruthy();
  expect(commands.sessionCompareFiles).toHaveBeenCalledTimes(1);
});

it("expands a long changed line to expose changes beyond the first displayed span", async () => {
  const content = "x".repeat(1500) + "second change";
  commands.sessionCompareFiles.mockResolvedValueOnce({
    status: "ok",
    data: {
      ...sparse,
      differences: 1,
      omittedRows: 0,
      blocks: [{ leftStart: 1, rightStart: 1, count: 1, changed: true, left: "", right: content }],
    },
  });
  const user = userEvent.setup();
  render(view());
  await user.click(screen.getByRole("button", { name: /ops@other/ }));
  await user.click(await screen.findByRole("button", { name: "Show full line" }));
  expect(screen.getByText(content)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Shorten line" }));
  expect(screen.queryByText(content)).toBeNull();
  expect(commands.sessionCompareFiles).toHaveBeenCalledTimes(1);
});

it("cancels both pending reads on path replacement and rejects a late result", async () => {
  const onClose = vi.fn();
  let resolve!: (result: unknown) => void;
  commands.sessionCompareFiles.mockReturnValueOnce(new Promise((yes) => (resolve = yes)));
  const app = render(view(onClose));
  await userEvent.click(screen.getByRole("button", { name: /ops@other/ }));
  await screen.findByText("Reading both files…");
  app.rerender(view(onClose, peer("source"), [47, 98]));
  expect(onClose).toHaveBeenCalledTimes(1);
  expect(commands.sessionCancelFileOperation).toHaveBeenCalledTimes(2);
  await act(() => resolve({ status: "ok", data: sparse }));
  expect(screen.queryByText("last")).toBeNull();
  expect(commands.sessionCompareFiles).toHaveBeenCalledTimes(1);
});
