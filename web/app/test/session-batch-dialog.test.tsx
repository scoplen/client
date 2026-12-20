// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { SessionBatchDialog, type BatchSendResult } from "../src/session-batch";
import type { SnippetTarget } from "../src/session-snippets";

afterEach(cleanup);

function terminal(name: string, transportId = "initial"): SnippetTarget {
  return { target: name, sessionId: name, transportId, canSend: () => true };
}

function fixture(targets: SnippetTarget[]) {
  const send = vi
    .fn<(target: SnippetTarget, bytes: Uint8Array) => Promise<BatchSendResult>>()
    .mockResolvedValue("sent");
  const onSent = vi.fn();
  const onClose = vi.fn();
  const dialog = (live: SnippetTarget[], open = true) => (
    <SessionBatchDialog targets={live} open={open} onClose={onClose} send={send} onSent={onSent} />
  );
  const { rerender } = render(dialog(targets));
  return {
    user: userEvent.setup(),
    send,
    onSent,
    onClose,
    update: (live: SnippetTarget[], open = true) => rerender(dialog(live, open)),
  };
}

const input = () => screen.getByRole<HTMLTextAreaElement>("textbox", { name: "Command" });
const checkbox = (name: string) => screen.getByRole<HTMLInputElement>("checkbox", { name });
const run = () => screen.getByRole<HTMLButtonElement>("button", { name: "Run command" });

it("rejects pasted line breaks and terminal controls before sending or recording input", async () => {
  const { user, send, onSent } = fixture([terminal("a")]);
  for (const value of ["uname\nid", "id\r", "id\t", "ls\x1b[A", "ls\x7f", "ls\u0085", "uname\u2028id"]) {
    fireEvent.change(input(), { target: { value } });
    await user.click(run());
    expect(screen.getByText("Use one line without control characters.")).toBeTruthy();
  }
  expect(send).not.toHaveBeenCalled();
  expect(onSent).not.toHaveBeenCalled();
});

it("keeps the draft and explicit selection while terminals are added or reconnected", async () => {
  const a = terminal("a");
  const b = terminal("b");
  const { user, send, update } = fixture([a, b]);
  await user.type(input(), "uptime");
  await user.click(checkbox("b"));
  const replacement = terminal("a", "reconnected");
  const c = terminal("c");
  update([replacement, b, c]);
  expect(input().value).toBe("uptime");
  expect(checkbox("a").checked).toBe(false);
  expect(checkbox("b").checked).toBe(false);
  expect(checkbox("c").checked).toBe(false);
  expect(run().disabled).toBe(true);
  await user.click(checkbox("c"));
  await user.click(run());
  expect(send).toHaveBeenCalledExactlyOnceWith(c, new TextEncoder().encode("uptime\r"));
  update([], false);
  update([replacement]);
  expect(input().value).toBe("");
  expect(checkbox("a").checked).toBe(true);
});

it("confirms the reviewed command and transports without sending to replacements", async () => {
  const a = terminal("a");
  const b = terminal("b");
  const { user, send, onSent, update } = fixture([a, b]);
  await user.type(input(), "sudo reboot");
  await user.click(run());
  const confirmation = within(await screen.findByRole("alertdialog"));
  expect(confirmation.getByText("a")).toBeTruthy();
  expect(confirmation.getByText("b")).toBeTruthy();
  update([terminal("a", "new"), b, terminal("c")]);
  await user.click(confirmation.getByRole("button", { name: "Send command" }));
  expect(send).toHaveBeenCalledExactlyOnceWith(b, new TextEncoder().encode("sudo reboot\r"));
  expect(onSent).toHaveBeenCalledExactlyOnceWith("sudo reboot", b);
  expect(await screen.findByText("Unavailable")).toBeTruthy();
});

it("locks the form while sending and retries only definite failures", async () => {
  const a = terminal("a");
  const b = terminal("b");
  const c = terminal("c");
  const { user, send, onSent, onClose, update } = fixture([a, b, c]);
  let finish!: (result: BatchSendResult) => void;
  const pending = new Promise<BatchSendResult>((resolve) => {
    finish = resolve;
  });
  send.mockReturnValueOnce(pending).mockResolvedValueOnce("failed").mockRejectedValueOnce(new Error("lost"));
  await user.type(input(), "git status");
  await user.click(run());
  update([a, b, c, terminal("d")]);
  expect(input().disabled).toBe(true);
  expect(checkbox("d").checked).toBe(false);
  expect(checkbox("d").disabled).toBe(true);
  expect(run().disabled).toBe(true);
  await user.click(run());
  await user.keyboard("{Escape}");
  expect(onClose).not.toHaveBeenCalled();
  expect(send).toHaveBeenCalledTimes(3);
  await act(async () => finish("sent"));
  expect(onSent).toHaveBeenCalledExactlyOnceWith("git status", a);
  await user.click(screen.getByRole("button", { name: "Retry failed" }));
  expect(send).toHaveBeenCalledTimes(4);
  expect(send).toHaveBeenLastCalledWith(b, new TextEncoder().encode("git status\r"));
  expect(onSent).toHaveBeenCalledTimes(2);
  expect(onSent).toHaveBeenLastCalledWith("git status", b);
  expect(screen.getAllByText("Sent")).toHaveLength(2);
  expect(screen.getByText("Delivery unknown")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Retry failed" })).toBeNull();
});
