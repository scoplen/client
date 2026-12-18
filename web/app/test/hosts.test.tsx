// SPDX-License-Identifier: Apache-2.0
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { sampleHosts, sampleInventory } from "../src/gallery/sample-inventory";
import { I18nProvider } from "../src/i18n";
import { InventoryContext, type InventoryApi } from "../src/inventory/api";
import { HostsHome, type ActiveTerminal } from "../src/inventory/home";
import { Menus } from "../src/menus";
import { SettingsView } from "../src/settings";
import { violations } from "../../ui/test/axe";
import type { SessionTarget } from "../src/ipc/bindings";
import { selectOption } from "./select-option";

function show(
  api: InventoryApi,
  locale: "en" | "zh-Hans" = "en",
  onConnect?: (target: SessionTarget, label: string) => void,
  onViewOutput?: (output: import("../src/ipc/bindings").SavedTerminalOutput) => void,
  activeTerminals?: ReadonlyMap<string, ActiveTerminal>,
) {
  return render(
    <I18nProvider locale={locale}>
      <Menus>
        <InventoryContext.Provider value={api}>
          <HostsHome onConnect={onConnect} onViewOutput={onViewOutput} activeTerminals={activeTerminals} />
        </InventoryContext.Provider>
      </Menus>
    </I18nProvider>,
  );
}

const list = () => screen.getByRole("list", { name: "Hosts" });
const names = () =>
  within(list())
    .getAllByRole("button", { name: /^(?!Add|Remove)/ })
    .map((b) => b.textContent);

async function openHostMenu(name: string, listName = "Hosts") {
  fireEvent.contextMenu(within(screen.getByRole("list", { name: listName })).getByText(name), {
    clientX: 10,
    clientY: 10,
  });
  await screen.findByRole("heading", { name });
}

describe("the host list", () => {
  it("reports a failed connection lookup and retries the same host", async () => {
    const hosts = sampleHosts();
    const api = sampleInventory(hosts);
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    await screen.findByText("7 hosts");
    await openHostMenu("prod-api-01");
    const host = vi.spyOn(api, "host").mockResolvedValueOnce({
      status: "error",
      error: { kind: "failed", reference: "lookup-123" },
    });
    await userEvent.click(await screen.findByRole("menuitem", { name: /Connect as deploy/ }));
    expect(await screen.findByText(/Could not prepare a connection to prod-api-01/)).toHaveProperty(
      "textContent",
      expect.stringContaining(
        "Could not prepare a connection to prod-api-01. No connection was started. Reference: lookup-123",
      ),
    );
    expect(onConnect).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(host.mock.calls).toEqual([[hosts[0]!.id], [hosts[0]!.id]]);
    await waitFor(() =>
      expect(onConnect).toHaveBeenCalledWith(
        { kind: "personal", profileId: "l-1" },
        "prod-api-01 · deploy",
        false,
        "l-1",
      ),
    );
  });

  it.each(["missing host", "missing login"])("explains a %s during connection lookup", async (missing) => {
    const api = sampleInventory(sampleHosts());
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    await screen.findByText("7 hosts");
    await openHostMenu("prod-api-01");
    const host = sampleHosts()[0]!;
    vi.spyOn(api, "host").mockResolvedValueOnce({
      status: "ok",
      data: missing === "missing host" ? null : { ...host, logins: [] },
    });
    await userEvent.click(await screen.findByRole("menuitem", { name: /Connect as deploy/ }));
    expect(await screen.findByText(/prod-api-01 or its login is no longer available/)).toBeTruthy();
    expect(onConnect).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(onConnect).toHaveBeenCalledTimes(1));
  });

  it("handles a rejected lookup without displaying its internal error", async () => {
    const api = sampleInventory(sampleHosts());
    const onConnect = vi.fn();
    show(api, "zh-Hans", onConnect);
    await screen.findByText("7 台主机");
    await openHostMenu("prod-api-01", "主机列表");
    vi.spyOn(api, "host").mockRejectedValueOnce(new Error("internal details"));
    const user = userEvent.setup();
    await user.click(await screen.findByRole("menuitem", { name: /以 deploy 登录/ }));
    expect(await screen.findByText("无法准备连接 prod-api-01，没有发起连接。")).toBeTruthy();
    expect(screen.queryByText(/internal details/)).toBeNull();
    expect(onConnect).not.toHaveBeenCalled();
    screen.getByRole("button", { name: "再试一次" }).focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(onConnect).toHaveBeenCalledTimes(1));
  });

  it("does not let an older lookup open a second or different connection", async () => {
    const api = sampleInventory(sampleHosts());
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    await screen.findByText("7 hosts");
    await openHostMenu("prod-api-01");
    let resolveFirst!: (result: Awaited<ReturnType<InventoryApi["host"]>>) => void;
    vi.spyOn(api, "host").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveFirst = resolve;
        }),
    );
    await userEvent.click(await screen.findByRole("menuitem", { name: /Connect as deploy/ }));
    await openHostMenu("prod-db-01");
    await userEvent.click(await screen.findByRole("menuitem", { name: "Connect" }));
    await waitFor(() =>
      expect(onConnect).toHaveBeenCalledWith({ kind: "personal", profileId: "l-3" }, "prod-db-01 · dba", false, "l-3"),
    );
    await act(async () => resolveFirst({ status: "ok", data: sampleHosts()[0]! }));
    expect(onConnect).toHaveBeenCalledTimes(1);
  });

  it("does not open a connection after the Hosts view is closed", async () => {
    const api = sampleInventory(sampleHosts());
    const onConnect = vi.fn();
    const { unmount } = show(api, "en", onConnect);
    await screen.findByText("7 hosts");
    await openHostMenu("prod-api-01");
    let resolveFirst!: (result: Awaited<ReturnType<InventoryApi["host"]>>) => void;
    vi.spyOn(api, "host").mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveFirst = resolve;
        }),
    );
    await userEvent.click(await screen.findByRole("menuitem", { name: /Connect as deploy/ }));
    unmount();
    await act(async () => resolveFirst({ status: "ok", data: sampleHosts()[0]! }));
    expect(onConnect).not.toHaveBeenCalled();
  });

  it.each(["en", "zh-Hans"] as const)("offers only the exact open terminal in this window in %s", async (locale) => {
    const api = sampleInventory(sampleHosts());
    const read = api.recentSessions;
    api.recentSessions = async () => {
      const original = await read();
      if (original.status !== "ok") return original;
      const ended = original.data[0]!;
      const active = { ...ended, id: "active", endedAt: null, outcome: null };
      return {
        ...original,
        data: [
          active,
          { ...active, id: "other-window" },
          { ...active, id: "unknown", ownershipUnknown: true },
          { ...active, id: "files", kind: "files" as const },
          ended,
        ],
      };
    };
    const focus = vi.fn();
    const onConnect = vi.fn();
    const wrong = { tab: 1, pane: 1, focus: vi.fn() };
    show(
      api,
      locale,
      onConnect,
      undefined,
      new Map([
        ["active", { tab: 2, pane: 3, focus }],
        ["unknown", wrong],
        ["files", wrong],
        ["s-api-1", wrong],
      ]),
    );
    const en = locale === "en";
    await userEvent.click(await screen.findByRole("button", { name: en ? "Recent" : "最近" }));
    const action = await screen.findByRole("button", {
      name: en ? "Go to terminal for prod-api-01 · Tab 2 · Pane 3" : "切换到终端 · prod-api-01 · 标签 2 · 窗格 3",
    });
    expect(screen.getByText(en ? "Tab 2 · Pane 3" : "标签 2 · 窗格 3")).toBeTruthy();
    expect(screen.getAllByText(en ? "Go to terminal" : "切换到终端")).toHaveLength(1);
    action.focus();
    await userEvent.keyboard("{Enter}");
    expect(focus).toHaveBeenCalledOnce();
    expect(wrong.focus).not.toHaveBeenCalled();
    expect(onConnect).not.toHaveBeenCalled();
    expect(screen.getAllByRole("button", { name: en ? /Reconnect prod/ : /重新连接 prod/ })).toHaveLength(1);
  });

  it.each([
    ["reconnect", "unmount"],
    ["read", "unmount"],
    ["reconnect", "sidebar"],
    ["read", "sidebar"],
  ])("ignores a late %s after leaving Recent via %s", async (operation, exit) => {
    const api = sampleInventory(sampleHosts());
    const read = api.recentSessions;
    api.recentSessions = async () => {
      const rows = await read();
      if (rows.status !== "ok") return rows;
      return { ...rows, data: rows.data.map((entry) => ({ ...entry, hasSavedOutput: true })) };
    };
    let finish!: () => void;
    const pending = new Promise<void>((resolve) => {
      finish = resolve;
    });
    const response = await api.reconnectSession("s-api-1");
    api.reconnectSession = async () => {
      await pending;
      return response;
    };
    api.savedOutput = async () => {
      await pending;
      return {
        status: "ok",
        data: {
          target: {
            target: { kind: "personal", profileId: "l-1" },
            hostName: "prod-api-01",
            loginName: "deploy",
            terminalProfile: null,
          },
          snapshot: { version: 1, columns: 8, rows: 2, data: "private" },
        },
      };
    };
    const onConnect = vi.fn();
    const onView = vi.fn();
    const view = show(api, "en", onConnect, onView);
    await userEvent.click(await screen.findByRole("button", { name: "Recent" }));
    await userEvent.click(
      await screen.findByRole("button", {
        name: operation === "read" ? "View output" : "Reconnect prod-api-01",
      }),
    );
    if (exit === "sidebar") await userEvent.click(screen.getByRole("button", { name: "My hosts" }));
    else view.unmount();
    await act(async () => finish());
    expect(onConnect).not.toHaveBeenCalled();
    expect(onView).not.toHaveBeenCalled();
  });

  it("keeps saved output readable on an unverified terminal without offering reconnect or forget", async () => {
    const api = sampleInventory(sampleHosts());
    const read = api.recentSessions;
    api.recentSessions = async () => {
      const result = await read();
      if (result.status !== "ok") return result;
      return {
        ...result,
        data: result.data.map((row) => ({
          ...row,
          ownershipUnknown: true,
          endedAt: null,
          outcome: null,
          hasSavedOutput: true,
        })),
      };
    };
    show(api, "en", vi.fn(), vi.fn());
    await screen.findByText("7 hosts");
    await userEvent.click(
      within(screen.getByRole("navigation", { name: "Hosts" })).getByRole("button", { name: "Recent" }),
    );
    const list = await screen.findByRole("list", { name: "Recent sessions" });
    expect(within(list).getAllByText("Status unknown")).toHaveLength(2);
    expect(within(list).getByRole("button", { name: "View output" })).toBeTruthy();
    expect(within(list).queryByRole("button", { name: /Reconnect|Forget session/ })).toBeNull();
  });

  it("reads saved output only after an explicit action, with local unavailable handling", async () => {
    const api = sampleInventory(sampleHosts());
    const recent = api.recentSessions;
    api.recentSessions = async () => {
      const result = await recent();
      return result.status === "ok"
        ? { ...result, data: result.data.map((entry) => ({ ...entry, hasSavedOutput: true })) }
        : result;
    };
    const output = {
      target: { target: { kind: "personal", profileId: "l-1" }, hostName: "prod-api-01", loginName: "deploy" },
      snapshot: { version: 1, columns: 80, rows: 24, data: "saved terminal screen" },
    };
    api.savedOutput = vi.fn().mockResolvedValue({ status: "ok", data: output });
    const onView = vi.fn();
    const onConnect = vi.fn();
    show(api, "en", onConnect, onView);
    await screen.findByText("7 hosts");
    await userEvent.click(
      within(screen.getByRole("navigation", { name: "Hosts" })).getByRole("button", { name: "Recent" }),
    );
    expect(api.savedOutput).not.toHaveBeenCalled();
    expect(screen.getAllByRole("button", { name: "View output" })).toHaveLength(1);
    await userEvent.click(screen.getByRole("button", { name: "View output" }));
    expect(onView).toHaveBeenCalledWith(output);
    expect(onConnect).not.toHaveBeenCalled();
    api.savedOutput = vi.fn().mockResolvedValue({ status: "error", error: "unavailable" });
    await userEvent.click(screen.getByRole("button", { name: "View output" }));
    expect(await screen.findByText(/Saved output is unavailable/)).toBeTruthy();
    expect(onView).toHaveBeenCalledTimes(1);
  });
  it("previews only the requested saved grid and ignores late reads after closing", async () => {
    const api = sampleInventory(sampleHosts());
    const recent = api.recentSessions;
    api.recentSessions = async () => {
      const result = await recent();
      return result.status === "ok"
        ? { ...result, data: result.data.map((entry) => ({ ...entry, hasSavedOutput: true })) }
        : result;
    };
    const output = {
      target: { target: { kind: "personal", profileId: "l-1" }, hostName: "prod-api-01", loginName: "deploy" },
      snapshot: { version: 1, columns: 8, rows: 2, data: "earlier\r\nlast\r\nline" },
    };
    let finish!: () => void;
    api.savedOutput = vi
      .fn()
      .mockImplementationOnce(
        () =>
          new Promise((resolve) => {
            finish = () => resolve({ status: "error", error: "unavailable" });
          }),
      )
      .mockResolvedValueOnce({ status: "ok", data: output })
      .mockResolvedValueOnce({ status: "ok", data: { ...output, snapshot: { ...output.snapshot, version: 2 } } });
    const onConnect = vi.fn();
    const onView = vi.fn();
    show(api, "en", onConnect, onView);
    await screen.findByText("7 hosts");
    const user = userEvent.setup();
    await user.click(within(screen.getByRole("navigation", { name: "Hosts" })).getByRole("button", { name: "Recent" }));
    const trigger = await screen.findByRole("button", { name: /Preview saved screen for/ });
    expect(api.savedOutput).not.toHaveBeenCalled();
    await user.click(trigger);
    expect(await screen.findByText(/Reading the saved screen/)).toBeTruthy();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    await user.keyboard("{Enter}");
    const dialog = await screen.findByRole("dialog", { name: /Preview saved screen for/ });
    const region = await within(dialog).findByRole("region", { name: "Terminal output" });
    expect(within(dialog).getByText(/8 × 2/)).toBeTruthy();
    expect(region.querySelector("pre")?.textContent).toBe("last    \nline    ");
    await act(async () => finish());
    expect(within(dialog).queryByRole("alert")).toBeNull();
    expect(document.body.contains(region)).toBe(true);
    await user.keyboard("{Escape}");
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    await user.keyboard("{Enter}");
    expect(await screen.findByText(/Saved output is unavailable/)).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Terminal output" })).toBeNull();
    expect(api.savedOutput).toHaveBeenCalledTimes(3);
    expect(onConnect).not.toHaveBeenCalled();
    expect(onView).not.toHaveBeenCalled();
  });

  it("lists hosts with favorites first and shows the count", async () => {
    const { container } = show(sampleInventory(sampleHosts()));
    expect(await screen.findByText("7 hosts")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Import OpenSSH config" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Export OpenSSH" })).toBeNull();
    const rows = names();
    expect(rows[0]).toContain("prod-api-01");
    expect(rows[1]).toContain("prod-db-01");
    expect(screen.getByText("dba@10.0.4.12")).toBeTruthy();
    expect(screen.getByText("Through prod-jump")).toBeTruthy();
    expect(screen.getByText("mia@jump.example.com:2222")).toBeTruthy();
    expect(await violations(container)).toEqual([]);
  });

  it("searches by name, address, user, and tag, and explains no match", async () => {
    show(sampleInventory(sampleHosts()));
    await screen.findByText("7 hosts");
    const search = screen.getByRole("searchbox", { name: "Search hosts" });
    await userEvent.type(search, "role:queue");
    await waitFor(() => expect(names()).toHaveLength(1));
    expect(names()[0]).toContain("staging-worker-03");
    await userEvent.clear(search);
    await userEvent.type(search, "nothing-like-this");
    expect(await screen.findByText("No hosts match “nothing-like-this”.")).toBeTruthy();
    // The field's own clear button and the one in the message both work; use the message's.
    const clear = screen.getAllByRole("button", { name: "Clear search" });
    await userEvent.click(clear[clear.length - 1]!);
    expect(await screen.findByText("7 hosts")).toBeTruthy();
  });

  it("offers all logins for a host match and rejects an edited route or credential reference", async () => {
    const api = sampleInventory(sampleHosts());
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    await userEvent.type(await screen.findByRole("searchbox", { name: "Search hosts" }), "prod-api-01");
    await screen.findByRole("list", { name: "Hosts" });
    await openHostMenu("prod-api-01");
    expect(await screen.findByRole("menuitem", { name: /Connect as deploy/ })).toBeTruthy();
    const current = sampleHosts()[0]!;
    current.connectionLogins[1]!.revision = "modified";
    vi.spyOn(api, "host").mockResolvedValueOnce({ status: "ok", data: current });
    await userEvent.click(await screen.findByRole("menuitem", { name: /Connect as Break glass/ }));
    expect(await screen.findByText(/prod-api-01 or its login is no longer available/)).toBeTruthy();
    expect(onConnect).not.toHaveBeenCalled();
  });

  it("connects a searched non-default login and refreshes a removed match without falling back", async () => {
    const api = sampleInventory(sampleHosts());
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    const search = await screen.findByRole("searchbox", { name: "Search hosts" });
    await userEvent.type(search, "break glass");
    expect(await screen.findByText("root@10.0.1.24")).toBeTruthy();
    await openHostMenu("prod-api-01");
    await userEvent.click(await screen.findByRole("menuitem", { name: /Connect as Break glass \(root\)/ }));
    await waitFor(() =>
      expect(onConnect).toHaveBeenCalledWith(
        { kind: "personal", profileId: "l-1b" },
        "prod-api-01 · Break glass",
        false,
        "l-1b",
      ),
    );

    await openHostMenu("prod-api-01");
    await act(async () => {
      await api.deleteAccessProfile("l-1b");
    });
    await userEvent.click(await screen.findByRole("menuitem", { name: /Connect as Break glass \(root\)/ }));
    expect(await screen.findByText(/prod-api-01 or its login is no longer available/)).toBeTruthy();
    expect(onConnect).toHaveBeenCalledOnce();
    expect(await screen.findByText(/No hosts match/)).toBeTruthy();
  });

  it("filters by sidebar sources, including nested groups", async () => {
    show(sampleInventory(sampleHosts()));
    await screen.findByText("7 hosts");
    const sidebar = screen.getByRole("navigation", { name: "Hosts" });
    await userEvent.click(within(sidebar).getByRole("button", { name: "Databases" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Databases" })).toBeTruthy();
    await waitFor(() => expect(names()).toHaveLength(1));
    expect(within(sidebar).getByRole("button", { name: "Databases" }).getAttribute("aria-current")).toBe("page");
  });

  it("shows redacted recent session history and keeps it separate from host loading", async () => {
    const onConnect = vi.fn();
    const { unmount } = show(sampleInventory(sampleHosts()), "en", onConnect);
    await screen.findByText("7 hosts");
    const sidebar = screen.getByRole("navigation", { name: "Hosts" });
    const recent = within(sidebar).getByRole("button", { name: "Recent" });
    recent.focus();
    await userEvent.keyboard("{Enter}");
    expect(recent.getAttribute("aria-current")).toBe("page");
    expect(await screen.findByRole("heading", { level: 2, name: "Recent sessions" })).toBeTruthy();
    expect(screen.getByRole("list", { name: "Recent sessions" })).toBeTruthy();
    expect(screen.getByRole("button", { name: /prod-api-01.*Terminal/i })).toBeTruthy();
    expect(screen.getByRole("button", { name: /prod-db-01.*Files/i })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Reconnect prod-db-01" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Reconnect prod-api-01" }));
    await waitFor(() =>
      expect(onConnect).toHaveBeenCalledWith({ kind: "personal", profileId: "l-1" }, "prod-api-01 · deploy"),
    );

    unmount();
    show(sampleInventory(sampleHosts(), { failRecentSessions: true }));
    await screen.findByText("7 hosts");
    await userEvent.click(
      within(screen.getByRole("navigation", { name: "Hosts" })).getByRole("button", { name: "Recent" }),
    );
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("local session history is unavailable");
    expect(await screen.findByText("2 hosts")).toBeTruthy();
  });

  it("does not offer reconnect without a connection owner and keeps lookup failures local", async () => {
    const api = sampleInventory(sampleHosts());
    const { unmount } = show(api);
    await screen.findByText("7 hosts");
    await userEvent.click(
      within(screen.getByRole("navigation", { name: "Hosts" })).getByRole("button", { name: "Recent" }),
    );
    expect(screen.queryByRole("button", { name: "Reconnect prod-api-01" })).toBeNull();
    unmount();

    const onConnect = vi.fn();
    api.reconnectSession = vi.fn().mockResolvedValue({ status: "error", error: { kind: "profileNotFound" } });
    show(api, "en", onConnect);
    await screen.findByText("7 hosts");
    await userEvent.click(
      within(screen.getByRole("navigation", { name: "Hosts" })).getByRole("button", { name: "Recent" }),
    );
    await userEvent.click(screen.getByRole("button", { name: "Reconnect prod-api-01" }));
    expect(await screen.findByText("This session could not be reconnected.")).toBeTruthy();
    expect(onConnect).not.toHaveBeenCalled();
  });

  it("keeps a rejected reconnect lookup local and opens the session on explicit retry", async () => {
    const api = sampleInventory(sampleHosts());
    const lookup = vi.spyOn(api, "reconnectSession").mockRejectedValueOnce(new Error("internal IPC detail"));
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    await userEvent.click(await screen.findByRole("button", { name: "Recent" }));
    const reconnect = await screen.findByRole("button", { name: "Reconnect prod-api-01" });

    await userEvent.click(reconnect);
    expect(await screen.findByText("This session could not be reconnected.")).toBeTruthy();
    expect(screen.queryByText(/internal IPC detail/)).toBeNull();
    expect(lookup).toHaveBeenCalledExactlyOnceWith("s-api-1");
    expect(onConnect).not.toHaveBeenCalled();

    await userEvent.click(reconnect);
    await waitFor(() =>
      expect(onConnect).toHaveBeenCalledExactlyOnceWith({ kind: "personal", profileId: "l-1" }, "prod-api-01 · deploy"),
    );
    expect(lookup).toHaveBeenCalledTimes(2);
  });

  it("forgets only the confirmed ended session and refreshes Recent from the core", async () => {
    const api = sampleInventory(sampleHosts());
    const forget = vi.spyOn(api, "forgetSession");
    show(api);
    await userEvent.click(await screen.findByRole("button", { name: "Recent" }));
    const list = await screen.findByRole("list", { name: "Recent sessions" });
    const trigger = within(list).getByRole("button", { name: "Forget session for prod-api-01" });
    expect(within(list).queryByRole("button", { name: "Forget session for prod-db-01" })).toBeNull();
    await userEvent.click(trigger);
    let confirm = await screen.findByRole("alertdialog", { name: "Forget this session for prod-api-01?" });
    expect(within(confirm).getByText(/saved output from this device/)).toBeTruthy();
    await userEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));
    expect(forget).not.toHaveBeenCalled();
    await waitFor(() => expect(document.activeElement).toBe(trigger));
    await userEvent.click(trigger);
    confirm = await screen.findByRole("alertdialog");
    await userEvent.click(within(confirm).getByRole("button", { name: "Forget session" }));
    expect(forget).toHaveBeenCalledExactlyOnceWith("s-api-1");
    expect(await screen.findByText("Session removed from Recent.")).toBeTruthy();
    await waitFor(() => expect(within(list).queryByText("prod-api-01")).toBeNull());
    expect(within(list).getByText("prod-db-01")).toBeTruthy();
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("searchbox", { name: "Search hosts" })));
  });

  it("keeps the ended session available after a forget failure", async () => {
    const api = sampleInventory(sampleHosts());
    vi.spyOn(api, "forgetSession").mockResolvedValue({ status: "error", error: { kind: "activeSession" } });
    show(api);
    await userEvent.click(await screen.findByRole("button", { name: "Recent" }));
    await userEvent.click(await screen.findByRole("button", { name: "Forget session for prod-api-01" }));
    const confirm = await screen.findByRole("alertdialog");
    await userEvent.click(within(confirm).getByRole("button", { name: "Forget session" }));
    expect(await screen.findByText("Could not remove the session. Check Recent and try again.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Forget session for prod-api-01" })).toBeTruthy();
  });

  it("shows the team source and reconnects it without opening a Personal host with the same identifier", async () => {
    const api = sampleInventory(sampleHosts());
    const target: SessionTarget = {
      kind: "organization",
      profileId: "l-1",
      source: {
        origin: "https://teams.example.test",
        accountId: "account-one",
        organizationId: "team-one",
        deviceId: "device-one",
      },
    };
    const recent = api.recentSessions;
    api.recentSessions = async () => {
      const result = await recent();
      return result.status === "ok"
        ? { ...result, data: [{ ...result.data[0]!, target, hostName: "Team host" }] }
        : result;
    };
    api.reconnectSession = vi.fn().mockResolvedValue({
      status: "ok",
      data: { target, hostName: "Team host", loginName: "deploy" },
    });
    const host = vi.spyOn(api, "host");
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    await screen.findByText("7 hosts");
    await userEvent.click(
      within(screen.getByRole("navigation", { name: "Hosts" })).getByRole("button", { name: "Recent" }),
    );
    const rows = screen.getByRole("list", { name: "Recent sessions" });
    expect(within(rows).getByText(/team-one.*https:\/\/teams.example.test/)).toBeTruthy();
    expect(within(rows).queryByRole("button", { name: /Team host.*Terminal/i })).toBeNull();
    host.mockClear();
    await userEvent.click(within(rows).getByText("Team host"));
    expect(host).not.toHaveBeenCalled();
    await userEvent.click(within(rows).getByRole("button", { name: "Reconnect Team host" }));
    expect(api.reconnectSession).toHaveBeenCalledWith("s-api-1");
    expect(onConnect).toHaveBeenCalledWith(target, "Team host · deploy");
  });

  it("stars and unstars a host", async () => {
    show(sampleInventory(sampleHosts()));
    await screen.findByText("7 hosts");
    await userEvent.click(screen.getByRole("button", { name: "Add nas to favorites" }));
    const star = await screen.findByRole("button", { name: "Remove nas from favorites" });
    expect(star.getAttribute("aria-pressed")).toBe("true");
  });

  it("moves the selection with the arrow keys and shows details", async () => {
    show(sampleInventory(sampleHosts()));
    await screen.findByText("7 hosts");
    await userEvent.click(within(list()).getByText("prod-api-01"));
    expect(await screen.findByRole("heading", { level: 2, name: "prod-api-01" })).toBeTruthy();
    expect(screen.getByText("Break glass")).toBeTruthy();
    await userEvent.keyboard("{ArrowDown}");
    expect(await screen.findByRole("heading", { level: 2, name: "prod-db-01" })).toBeTruthy();
    expect(screen.getByText("Key laptop · Through prod-jump")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Copy public key" })).toBeTruthy();
  });

  it("offers a connection entry for each saved login", async () => {
    const onConnect = vi.fn();
    show(sampleInventory(sampleHosts()), "en", onConnect);
    await screen.findByText("7 hosts");
    await userEvent.click(within(list()).getByText("prod-api-01"));
    const connect = await screen.findAllByRole("button", { name: "Connect" });
    expect(connect).toHaveLength(2);
    await userEvent.click(connect[0]!);
    expect(onConnect).toHaveBeenCalledWith({ kind: "personal", profileId: "l-1" }, "prod-api-01 · deploy");
  });

  it("explains an empty inventory and a failure to load", async () => {
    const { container, unmount } = show(sampleInventory([]));
    expect(await screen.findByRole("heading", { name: "Connect to your first host" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Add host" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Import OpenSSH config" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Export OpenSSH" })).toBeNull();
    expect(await violations(container)).toEqual([]);
    unmount();

    show(sampleInventory(sampleHosts(), { failHosts: true }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Nothing was changed.");
    expect(alert.textContent).toContain("database is locked");
  });

  it("uses a native edit-menu paste and validates multiline addresses before insertion", async () => {
    vi.stubGlobal("isTauri", true);
    // jsdom has no clipboard event constructors or editing commands.
    vi.stubGlobal(
      "DataTransfer",
      class {
        text = "";
        setData(_type: string, text: string) {
          this.text = text;
        }
        getData() {
          return this.text;
        }
      },
    );
    vi.stubGlobal(
      "ClipboardEvent",
      class extends Event {
        clipboardData: DataTransfer | null | undefined;
        constructor(type: string, init: ClipboardEventInit) {
          super(type, init);
          this.clipboardData = init.clipboardData;
        }
      },
    );
    const insert = vi.fn();
    Object.defineProperty(document, "execCommand", { configurable: true, value: insert });
    const read = vi.fn().mockResolvedValueOnce("example.org\nwhoami").mockResolvedValueOnce("example.org");
    mockIPC((cmd) => (cmd === "paste_text" ? read() : null));
    try {
      const user = userEvent.setup();
      const browserRead = vi.spyOn(navigator.clipboard, "readText");
      show(sampleInventory([]));
      const field = await screen.findByRole("textbox", { name: "SSH address or command" });
      await user.click(field);
      fireEvent.contextMenu(field);
      expect(read).not.toHaveBeenCalled();
      await user.click(await screen.findByRole("menuitem", { name: /Paste/ }));
      expect(await screen.findByText(/Paste a single line/)).toBeTruthy();
      expect(insert).not.toHaveBeenCalled();
      fireEvent.contextMenu(field);
      await user.click(await screen.findByRole("menuitem", { name: /Paste/ }));
      expect(insert).toHaveBeenCalledExactlyOnceWith("insertText", false, "example.org");
      expect(read).toHaveBeenCalledTimes(2);
      expect(browserRead).not.toHaveBeenCalled();
    } finally {
      Reflect.deleteProperty(document, "execCommand");
      clearMocks();
      vi.unstubAllGlobals();
    }
  });

  it("reviews a pasted target before saving and opens only the newly saved login", async () => {
    const api = sampleInventory([]);
    const save = vi.spyOn(api, "addHost");
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    const user = userEvent.setup();
    const entry = await screen.findByRole("textbox", { name: "SSH address or command" });
    await user.click(entry);
    await user.paste("ssh -p 2222 deploy@first.example\nwhoami");
    expect(screen.getByText(/Paste a single line/)).toBeTruthy();
    expect(save).not.toHaveBeenCalled();
    await user.type(entry, "ssh -p 2222 deploy@first.example");
    await user.click(screen.getByRole("button", { name: "Review connection" }));
    const dialog = await screen.findByRole("dialog", { name: "Add host" });
    expect(within(dialog).getByDisplayValue("first.example")).toBeTruthy();
    expect(within(dialog).getByDisplayValue("2222")).toBeTruthy();
    expect(within(dialog).getByDisplayValue("deploy")).toBeTruthy();
    expect(onConnect).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
    await user.type(within(dialog).getByLabelText("Password", { selector: 'input[type="password"]' }), "fixture-only");
    await user.click(within(dialog).getByRole("button", { name: "Save and connect" }));
    await waitFor(() => expect(onConnect).toHaveBeenCalledOnce());
    expect(save).toHaveBeenCalledOnce();
    expect(onConnect).toHaveBeenCalledWith(
      { kind: "personal", profileId: expect.any(String) },
      "first.example · deploy",
      true,
    );
  });
});

describe("importing an OpenSSH config", () => {
  const source = "/Users/mia/.ssh/config";
  const done = "Import complete: 1 created, 0 updated, 0 unchanged. 1 trust record; 1 host skipped.";
  function show(api: InventoryApi) {
    return render(
      <I18nProvider locale="en">
        <InventoryContext.Provider value={api}>
          <SettingsView section="data" status={{ state: "open", protection: "keystore" }} onStatus={() => {}} />
        </InventoryContext.Provider>
      </I18nProvider>,
    );
  }
  async function open(api: InventoryApi) {
    show(api);
    await userEvent.click(screen.getByRole("button", { name: "Import OpenSSH config" }));
    return screen.findByRole("dialog", { name: "Review OpenSSH import" });
  }

  it("shows source locations, identity, planned actions, trust and the full unsupported report", async () => {
    const api = sampleInventory([]);
    const preview = vi.spyOn(api, "previewOpenSshConfig");
    const { container } = show(api);
    await userEvent.click(screen.getByRole("button", { name: "Import OpenSSH config" }));
    const dialog = await screen.findByRole("dialog", { name: "Review OpenSSH import" });
    expect(preview).toHaveBeenCalledWith(source);
    expect(within(dialog).getByText(`Source: ${source}`)).toBeTruthy();
    expect(within(dialog).getByText("Create 1 · Update 0 · Unchanged 0")).toBeTruthy();
    expect(within(dialog).getByText("prod-api")).toBeTruthy();
    expect(within(dialog).getByText("deploy@prod.example.com")).toBeTruthy();
    expect(within(dialog).getByText(`${source} · line 2`)).toBeTruthy();
    expect(within(dialog).getByText("Imported trust records: 1")).toBeTruthy();
    expect(within(dialog).getByText("/Users/mia/.ssh/id_ed25519", { selector: "p" })).toBeTruthy();
    expect(within(dialog).getByRole("combobox", { name: "Identity for prod-api" }).textContent).toContain(
      "/Users/mia/.ssh/id_ed25519",
    );
    expect(within(dialog).getByText(/Uses unsupported ForwardAgent/)).toBeTruthy();
    expect(within(dialog).getByText("line 7: ForwardAgent")).toBeTruthy();
    expect(document.activeElement?.textContent).toBe("Cancel");
    expect(await violations(container)).toEqual([]);
  });

  it("cancels without importing", async () => {
    const api = sampleInventory([]);
    const importHosts = vi.spyOn(api, "importOpenSshConfig");
    const dialog = await open(api);
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(importHosts).not.toHaveBeenCalled();
    expect(await api.hosts({ kind: "all" }, "")).toMatchObject({ status: "ok", data: [] });
  });

  it("imports into an existing inventory and reimports without duplicate hosts", async () => {
    const api = sampleInventory(sampleHosts());
    const importHosts = vi.spyOn(api, "importOpenSshConfig");
    let dialog = await open(api);
    await userEvent.click(within(dialog).getByRole("button", { name: "Import hosts" }));
    expect(await screen.findByText(done)).toBeTruthy();
    expect(await api.hosts({ kind: "all" }, "")).toMatchObject({
      status: "ok",
      data: expect.objectContaining({ length: 8 }),
    });
    expect(importHosts).toHaveBeenCalledWith(
      expect.objectContaining({
        path: source,
        sourceRevision: "sample-source",
        inventoryRevision: "7",
        files: 2,
        entries: [expect.objectContaining({ alias: "prod-api", action: "create", trustRecords: 1 })],
      }),
    );
    await userEvent.click(screen.getByRole("button", { name: "Import OpenSSH config" }));
    dialog = await screen.findByRole("dialog", { name: "Review OpenSSH import" });
    expect(within(dialog).getByText("Create 0 · Update 0 · Unchanged 1")).toBeTruthy();
    await userEvent.click(within(dialog).getByRole("button", { name: "Import hosts" }));
    expect(
      await screen.findByText("Import complete: 0 created, 0 updated, 1 unchanged. 1 trust record; 1 host skipped."),
    ).toBeTruthy();
    expect(await api.hosts({ kind: "all" }, "")).toMatchObject({
      status: "ok",
      data: expect.objectContaining({ length: 8 }),
    });
  });

  it("requires an explicit identity choice and confirms the recomputed native preview", async () => {
    const api = sampleInventory([]);
    const original = api.previewOpenSshConfig;
    const preview = vi.spyOn(api, "previewOpenSshConfig").mockImplementation(async (path, choices = []) => {
      const result = await original(path, choices);
      if (result.status === "ok")
        result.data.entries[0] = {
          ...result.data.entries[0]!,
          identityFiles: ["/keys/first", "/keys/second"],
          identityFile: choices[0]?.identityFile ?? null,
          credentialId: choices[0]?.credentialId ?? null,
          needsCredential: choices.length === 0,
        };
      return result;
    });
    const importHosts = vi.spyOn(api, "importOpenSshConfig");
    const dialog = await open(api);
    const confirm = within(dialog).getByRole("button", { name: "Import hosts" });
    expect(confirm.hasAttribute("disabled")).toBe(true);
    expect(within(dialog).getByText(/Choose an identity for 1 host/)).toBeTruthy();
    await selectOption(within(dialog).getByRole("combobox", { name: "Identity for prod-api" }), "laptop");
    await waitFor(() => expect(confirm.hasAttribute("disabled")).toBe(false));
    const choices = [{ alias: "prod-api", identityFile: null, credentialId: "c-laptop" }];
    expect(preview).toHaveBeenLastCalledWith(source, choices);
    await userEvent.click(confirm);
    expect(importHosts).toHaveBeenCalledWith(
      expect.objectContaining({
        choices,
        entries: [expect.objectContaining({ credentialId: "c-laptop", needsCredential: false })],
      }),
    );
    expect(await screen.findByText(done)).toBeTruthy();
  });

  it("keeps a failed choice visible and prevents confirming an older preview", async () => {
    const api = sampleInventory([]);
    const original = api.previewOpenSshConfig;
    vi.spyOn(api, "previewOpenSshConfig").mockImplementation(async (path, choices) =>
      choices?.length
        ? { status: "error", error: { kind: "credentialUnavailable", alias: "prod-api" } }
        : original(path),
    );
    const importHosts = vi.spyOn(api, "importOpenSshConfig");
    const dialog = await open(api);
    const select = within(dialog).getByRole("combobox", { name: "Identity for prod-api" });
    await selectOption(select, "laptop");
    expect(await within(dialog).findByRole("alert")).toHaveProperty(
      "textContent",
      expect.stringContaining("selected credential for prod-api is unavailable"),
    );
    expect(select.textContent).toContain("laptop");
    expect(within(dialog).getByRole("button", { name: "Import hosts" }).hasAttribute("disabled")).toBe(true);
    expect(importHosts).not.toHaveBeenCalled();
    await selectOption(select, "Use configured identity");
    await waitFor(() =>
      expect(within(dialog).getByRole("button", { name: "Import hosts" }).hasAttribute("disabled")).toBe(false),
    );
  });

  it.each(["sourceChanged", "inventoryChanged"] as const)(
    "requires refreshing %s before another import",
    async (kind) => {
      const api = sampleInventory([]);
      const original = api.importOpenSshConfig;
      const importHosts = vi
        .spyOn(api, "importOpenSshConfig")
        .mockResolvedValueOnce({ status: "error", error: { kind } })
        .mockImplementation(original);
      const dialog = await open(api);
      const confirm = within(dialog).getByRole("button", { name: "Import hosts" });
      await userEvent.click(confirm);
      expect(await within(dialog).findByRole("alert")).toHaveProperty(
        "textContent",
        expect.stringContaining("Refresh and review the changes."),
      );
      expect(confirm.hasAttribute("disabled")).toBe(true);
      await userEvent.click(within(dialog).getByRole("button", { name: "Refresh preview" }));
      await waitFor(() => expect(confirm.hasAttribute("disabled")).toBe(false));
      await userEvent.click(confirm);
      expect(await screen.findByText(done)).toBeTruthy();
      expect(importHosts).toHaveBeenCalledTimes(2);
    },
  );

  it("explains an unresolved identity with no available credentials", async () => {
    const api = sampleInventory([]);
    const original = api.previewOpenSshConfig;
    vi.spyOn(api, "previewOpenSshConfig").mockImplementation(async (path) => {
      const result = await original(path);
      if (result.status === "ok") {
        result.data.eligibleCredentials = [];
        Object.assign(result.data.entries[0]!, { identityFile: null, identityFiles: [], needsCredential: true });
      }
      return result;
    });
    const dialog = await open(api);
    expect(within(dialog).getByText(/Add a credential in Keys, then refresh/)).toBeTruthy();
    expect(within(dialog).getByRole("button", { name: "Import hosts" }).hasAttribute("disabled")).toBe(true);
  });

  it("shows route settings, updates and source-bound skipped dependencies", async () => {
    const api = sampleInventory([]);
    const original = api.previewOpenSshConfig;
    vi.spyOn(api, "previewOpenSshConfig").mockImplementation(async (path) => {
      const result = await original(path);
      if (result.status === "ok") {
        const first = result.data.entries[0]!;
        result.data.entries = [
          { ...first, action: "update", route: { kind: "jump", hops: ["edge", "bastion"] } },
          { ...first, alias: "command-host", route: { kind: "command", command: 'helper --host "%h"' } },
        ];
        result.data.skippedHosts = [
          {
            alias: "missing-hop",
            sourceFile: "/config/extra.conf",
            line: 9,
            reason: { kind: "routeDependency", alias: "unknown-edge" },
          },
        ];
      }
      return result;
    });
    const dialog = await open(api);
    expect(within(dialog).getByText("Create 1 · Update 1 · Unchanged 0")).toBeTruthy();
    expect(within(dialog).getByText(/Updating these hosts replaces imported settings/)).toBeTruthy();
    expect(within(dialog).getByText("Jump: edge → bastion")).toBeTruthy();
    expect(within(dialog).getByText('Local command: helper --host "%h"')).toBeTruthy();
    expect(within(dialog).getByText(/Jump host unknown-edge is unavailable/)).toBeTruthy();
    expect(within(dialog).getByText("/config/extra.conf · line 9")).toBeTruthy();
  });

  it("shows a complete report even with no importable hosts", async () => {
    const api = sampleInventory([]);
    const original = api.previewOpenSshConfig;
    vi.spyOn(api, "previewOpenSshConfig").mockImplementation(async (path) => {
      const result = await original(path);
      if (result.status === "ok") result.data.entries = [];
      return result;
    });
    const dialog = await open(api);
    expect(within(dialog).getByText(/No hosts can be imported/)).toBeTruthy();
    expect(within(dialog).getByRole("heading", { name: "Skipped hosts (1)" })).toBeTruthy();
    expect(within(dialog).getByRole("button", { name: "Import hosts" }).hasAttribute("disabled")).toBe(true);
  });

  it("reports preview errors and leaves canceled file selection alone", async () => {
    const api = sampleInventory([]);
    api.previewOpenSshConfig = vi.fn(async () => ({ status: "error" as const, error: { kind: "tooLarge" as const } }));
    const importHosts = vi.spyOn(api, "importOpenSshConfig");
    show(api);
    await userEvent.click(screen.getByRole("button", { name: "Import OpenSSH config" }));
    expect(await screen.findByText(/The preview could not be prepared.*exceed the import size limit/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    api.chooseOpenSshConfig = vi.fn(async () => null);
    await userEvent.click(screen.getByRole("button", { name: "Import OpenSSH config" }));
    await waitFor(() => expect(api.chooseOpenSshConfig).toHaveBeenCalledTimes(1));
    expect(api.previewOpenSshConfig).toHaveBeenCalledTimes(1);
    expect(importHosts).not.toHaveBeenCalled();
  });
});

describe("deleting a host", () => {
  it("asks first, then offers undo", async () => {
    show(sampleInventory(sampleHosts()));
    await screen.findByText("7 hosts");
    await userEvent.click(within(list()).getByText("nas"));
    const remove = await screen.findByRole("button", { name: "Delete host" });
    expect(remove.title).toBe("Delete host");
    expect(remove.textContent).toBe("");
    await userEvent.click(remove);
    const dialog = await screen.findByRole("alertdialog", { name: "Delete nas?" });
    expect(document.activeElement?.textContent).toBe("Cancel");
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete host" }));
    expect(await screen.findByText("Deleted nas.")).toBeTruthy();
    expect(await screen.findByText("6 hosts")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Undo" }));
    expect(await screen.findByText("7 hosts")).toBeTruthy();
  });
});

describe("adding a host", () => {
  it("sends only a generation intent, copies the returned public key and can retry a failed copy", async () => {
    const user = userEvent.setup();
    const copy = vi.spyOn(navigator.clipboard, "writeText");
    const api = sampleInventory(sampleHosts());
    const add = vi.spyOn(api, "addHost");
    const onConnect = vi.fn();
    show(api, "en", onConnect);
    await screen.findByText("7 hosts");
    await user.click(screen.getByRole("button", { name: "Add host" }));
    const dialog = await screen.findByRole("dialog", { name: "Add host" });
    await user.type(within(dialog).getByLabelText("Address"), "new-key.example");
    await user.type(within(dialog).getByLabelText("Username"), "ops");
    await user.click(within(dialog).getByRole("radio", { name: "Key" }));
    await user.click(within(dialog).getByRole("radio", { name: /Create a new key/ }));
    expect(within(dialog).getByText(/Scoplen creates an Ed25519 key/)).toBeTruthy();
    expect(add).not.toHaveBeenCalled();
    expect(within(dialog).queryByLabelText("Private key")).toBeNull();
    expect(await violations(dialog)).toEqual([]);
    await user.click(within(dialog).getByRole("button", { name: "Save only" }));
    expect(add).toHaveBeenCalledExactlyOnceWith({
      name: null,
      address: "new-key.example",
      port: null,
      username: "ops",
      signIn: { kind: "generateKey" },
    });
    await screen.findByRole("heading", { level: 2, name: "new-key.example" });
    const added = await add.mock.results[0]!.value;
    expect(added.status).toBe("ok");
    if (added.status !== "ok") throw new Error("Host creation failed");
    const publicKey = added.data.logins[0]!.credential!.publicKey;
    expect(publicKey).toMatch(/^ssh-ed25519 /);
    expect(copy).not.toHaveBeenCalled();
    expect(onConnect).not.toHaveBeenCalled();
    copy.mockRejectedValueOnce(new Error("Clipboard unavailable"));
    await user.click(screen.getByRole("button", { name: "Copy public key" }));
    expect(await screen.findByText("Could not copy the public key. Try again.")).toBeTruthy();
    expect(screen.queryByText("Copied")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Copy public key" }));
    expect(await screen.findByText("Copied")).toBeTruthy();
    expect(copy).toHaveBeenCalledTimes(2);
    expect(copy).toHaveBeenNthCalledWith(1, publicKey);
    expect(copy).toHaveBeenNthCalledWith(2, publicKey);
    expect(screen.queryByText("Could not copy the public key. Try again.")).toBeNull();
    expect(add).toHaveBeenCalledTimes(1);
    expect(onConnect).not.toHaveBeenCalled();
  });

  it("does not request a new key when adding a host is cancelled", async () => {
    const api = sampleInventory(sampleHosts());
    const add = vi.spyOn(api, "addHost");
    show(api);
    await screen.findByText("7 hosts");
    await userEvent.click(screen.getByRole("button", { name: "Add host" }));
    const dialog = await screen.findByRole("dialog", { name: "Add host" });
    await userEvent.click(within(dialog).getByRole("radio", { name: "Key" }));
    await userEvent.click(within(dialog).getByRole("radio", { name: /Create a new key/ }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Add host" })).toBeNull());
    expect(add).not.toHaveBeenCalled();
    expect(screen.getByText("7 hosts")).toBeTruthy();
  });

  it("saves an explicit Interactive login without requiring a password or key", async () => {
    const api = sampleInventory(sampleHosts());
    const add = vi.spyOn(api, "addHost");
    show(api);
    await screen.findByText("7 hosts");
    await userEvent.click(screen.getByRole("button", { name: "Add host" }));
    const dialog = await screen.findByRole("dialog", { name: "Add host" });
    await userEvent.type(within(dialog).getByLabelText("Address"), "interactive.example");
    await userEvent.type(within(dialog).getByLabelText("Username"), "ops");
    await userEvent.click(within(dialog).getByRole("radio", { name: "Interactive" }));
    expect(within(dialog).queryByLabelText("Password", { selector: "input[type=password]" })).toBeNull();
    await userEvent.click(within(dialog).getByRole("button", { name: "Add host" }));
    expect(add).toHaveBeenCalledWith(expect.objectContaining({ signIn: { kind: "keyboardInteractive" } }));
    expect(await screen.findByText(/Interactive \(OTP\/PAM\)/)).toBeTruthy();
  });
  async function open() {
    show(sampleInventory(sampleHosts()));
    await screen.findByText("7 hosts");
    await userEvent.click(screen.getByRole("button", { name: "Add host" }));
    return screen.findByRole("dialog", { name: "Add host" });
  }

  it("asks only for the address, username, and how to sign in", async () => {
    const dialog = await open();
    expect(
      within(dialog)
        .getAllByRole("textbox")
        .map((f) => f.getAttribute("type") ?? "text"),
    ).toHaveLength(2);
    expect(within(dialog).getByLabelText("Password", { selector: "input[type=password]" })).toBeTruthy();
    expect(within(dialog).queryByLabelText("Name")).toBeNull();
    expect(await violations(dialog)).toEqual([]);
  });

  it("reveals extra fields without moving focus or scrolling on every edit", async () => {
    const dialog = await open();
    const toggle = within(dialog).getByRole("button", { name: "More options" });
    const reveal = vi.fn();
    toggle.parentElement!.scrollIntoView = reveal;
    await userEvent.click(toggle);
    expect(document.activeElement).toBe(toggle);
    expect(reveal).toHaveBeenCalledWith({ block: "nearest", behavior: "auto" });
    await userEvent.tab();
    expect(document.activeElement).toBe(within(dialog).getByLabelText("Name"));
    await userEvent.keyboard("build");
    await userEvent.click(toggle);
    expect(within(dialog).queryByLabelText("Name")).toBeNull();
    expect(reveal).toHaveBeenCalledTimes(1);
    await userEvent.click(toggle);
    expect(within(dialog).getByLabelText("Name")).toHaveProperty("value", "build");
    expect(reveal).toHaveBeenCalledTimes(2);
  });

  it("explains missing answers next to their fields", async () => {
    const dialog = await open();
    await userEvent.click(within(dialog).getByRole("button", { name: "Add host" }));
    expect(within(dialog).getByLabelText("Address").getAttribute("aria-invalid")).toBe("true");
    expect(within(dialog).getByText("Enter a DNS name or an IP address.")).toBeTruthy();
    await userEvent.type(within(dialog).getByLabelText("Address"), "10.0.9.9");
    await userEvent.type(within(dialog).getByLabelText("Username"), "ops");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add host" }));
    expect(within(dialog).getByText("Enter the password, or choose another way to sign in.")).toBeTruthy();
  });

  it("explains a public key pasted where the private key belongs", async () => {
    const dialog = await open();
    await userEvent.type(within(dialog).getByLabelText("Address"), "10.0.9.9");
    await userEvent.type(within(dialog).getByLabelText("Username"), "ops");
    await userEvent.click(within(dialog).getByRole("radio", { name: "Key" }));
    await userEvent.click(within(dialog).getByRole("radio", { name: /Paste a key/ }));
    await userEvent.type(within(dialog).getByLabelText("Private key"), "ssh-ed25519 AAAA");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add host" }));
    expect(await within(dialog).findByText(/This is a public key/)).toBeTruthy();
  });

  it("adds a host with a key file and selects it", async () => {
    const dialog = await open();
    await userEvent.type(within(dialog).getByLabelText("Address"), "build.example.com");
    await userEvent.type(within(dialog).getByLabelText("Username"), "ci");
    await userEvent.click(within(dialog).getByRole("radio", { name: "Key" }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Choose key file" }));
    expect(await within(dialog).findByText("/Users/mia/.ssh/id_ed25519")).toBeTruthy();
    await userEvent.click(within(dialog).getByRole("button", { name: /More options/ }));
    await userEvent.type(within(dialog).getByLabelText("Port"), "70000");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add host" }));
    expect(within(dialog).getByText("Enter a port from 1 to 65535.")).toBeTruthy();
    await userEvent.clear(within(dialog).getByLabelText("Port"));
    await userEvent.type(within(dialog).getByLabelText("Port"), "2200");
    await userEvent.click(within(dialog).getByRole("button", { name: "Add host" }));
    expect(await screen.findByText("Added build.example.com.")).toBeTruthy();
    expect(await screen.findByRole("heading", { level: 2, name: "build.example.com" })).toBeTruthy();
    expect(screen.getByText("build.example.com:2200")).toBeTruthy();
  });
});

describe("editing a host", () => {
  async function open() {
    show(sampleInventory(sampleHosts()));
    await screen.findByText("7 hosts");
    await userEvent.click(within(list()).getByText("nas"));
    const edit = await screen.findByRole("button", { name: "Edit host" });
    expect(edit.title).toBe("Edit host");
    expect(edit.textContent).toBe("");
    await userEvent.click(edit);
    return screen.findByRole("dialog", { name: "Edit host" });
  }

  it("saves an explicit Interactive choice and can select a saved credential again", async () => {
    const dialog = await open();
    const select = within(dialog).getByLabelText("Sign in as admin");
    await selectOption(select, "Interactive (OTP/PAM)");
    expect(within(dialog).queryByLabelText("Password")).toBeNull();
    expect(await violations(dialog)).toEqual([]);
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Edit host" })).toBeNull());
    expect(await screen.findByText(/Interactive.*Direct/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Edit host" }));
    const reopened = await screen.findByRole("dialog", { name: "Edit host" });
    expect(within(reopened).getByLabelText("Sign in as admin").textContent).toContain("Interactive (OTP/PAM)");
    await selectOption(within(reopened).getByLabelText("Sign in as admin"), "Password");
    await userEvent.click(within(reopened).getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Edit host" })).toBeNull());
    expect(await screen.findByText(/Password.*Direct/)).toBeTruthy();
  });

  it("restores focus to Edit host after cancelling credential changes", async () => {
    const dialog = await open();
    await selectOption(within(dialog).getByLabelText("Sign in as admin"), "Interactive (OTP/PAM)");
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Edit host" })).toBeNull());
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Edit host" }));
  });

  it("updates metadata, tags, and group membership", async () => {
    const dialog = await open();
    await userEvent.clear(within(dialog).getByLabelText("Name"));
    await userEvent.type(within(dialog).getByLabelText("Name"), "home-nas");
    await userEvent.clear(within(dialog).getByLabelText("Address"));
    await userEvent.type(within(dialog).getByLabelText("Address"), "nas.home.example");
    await userEvent.clear(within(dialog).getByLabelText("Port"));
    await userEvent.type(within(dialog).getByLabelText("Port"), "2200");
    await userEvent.type(within(dialog).getByLabelText("Notes"), " updated");
    await userEvent.clear(within(dialog).getByLabelText("Tags"));
    await userEvent.type(within(dialog).getByLabelText("Tags"), "env=home\nowner=mia");
    await userEvent.click(within(dialog).getByRole("checkbox", { name: "Home lab" }));
    await userEvent.click(within(dialog).getByRole("button", { name: "Create group" }));
    const groupDialog = await screen.findByRole("dialog", { name: "Create group" });
    await userEvent.type(within(groupDialog).getByLabelText("Group name"), "Personal");
    await userEvent.click(within(groupDialog).getByRole("button", { name: "Save changes" }));
    expect(await screen.findByRole("checkbox", { name: "Personal" })).toBeTruthy();
    await userEvent.click(within(dialog).getByRole("button", { name: "Edit Personal" }));
    const editGroupDialog = await screen.findByRole("dialog", { name: "Edit group" });
    await userEvent.clear(within(editGroupDialog).getByLabelText("Group name"));
    await userEvent.type(within(editGroupDialog).getByLabelText("Group name"), "Personal work");
    await userEvent.click(within(editGroupDialog).getByRole("button", { name: "Save changes" }));
    expect(await screen.findByRole("checkbox", { name: "Personal work" })).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByRole("heading", { level: 2, name: "home-nas" })).toBeTruthy();
    expect(screen.getByText("nas.home.example:2200")).toBeTruthy();
    expect(screen.getAllByText("env: home").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Personal work").length).toBeGreaterThan(0);
  });

  it("keeps the form open and reports invalid metadata", async () => {
    const dialog = await open();
    await userEvent.clear(within(dialog).getByLabelText("Address"));
    await userEvent.type(within(dialog).getByLabelText("Address"), "bad address");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    expect(within(dialog).getByText("Enter a DNS name or an IP address without spaces.")).toBeTruthy();
    expect(screen.getByRole("dialog", { name: "Edit host" })).toBeTruthy();
  });
});

describe("in Chinese", () => {
  it("uses the Chinese vocabulary", async () => {
    show(sampleInventory(sampleHosts()), "zh-Hans");
    expect(await screen.findByText("7 台主机")).toBeTruthy();
    expect(screen.getByRole("heading", { level: 1, name: "我的主机" })).toBeTruthy();
    expect(screen.getByText("经由堡垒机（staging-net）")).toBeTruthy();
  });
});
