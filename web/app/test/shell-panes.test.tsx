// SPDX-License-Identifier: Apache-2.0
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import type { Channel } from "@tauri-apps/api/core";
import { emit } from "@tauri-apps/api/event";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useContext } from "react";
import { AppearanceProvider } from "@scoplen/ui";
import type { ScoplenTerminalElement } from "@scoplen/terminal";
import { I18nProvider } from "../src/i18n";
import { Menus } from "../src/menus";
import { Shell } from "../src/shell";
import type { ActiveTerminal } from "../src/inventory/home";
import { TerminalColorsProvider } from "../src/terminal-colors";
import { AccountProfilesBoundary } from "../src/account-profiles";
import { ForwardOwnersContext } from "../src/use-forwards";
import type {
  PreparationContext,
  PreparationEvent,
  SavedTerminalOutput,
  SessionEvent,
  SessionTarget,
} from "../src/ipc/bindings";

vi.mock("../src/inventory/home", () => ({
  HostsHome: ({
    onConnect,
    onViewOutput,
    activeTerminals,
  }: {
    onConnect: (target: SessionTarget, label: string) => void;
    onViewOutput: (output: SavedTerminalOutput) => void;
    activeTerminals: ReadonlyMap<string, ActiveTerminal>;
  }) => (
    <>
      <TunnelOwners />
      {Array.from(activeTerminals, ([id, terminal]) => (
        <button key={id} onClick={terminal.focus} title={`${terminal.tab}/${terminal.pane}`}>
          Recent {id}
        </button>
      ))}
      <button onClick={() => onConnect({ kind: "personal", profileId: "login-first" }, "First host")}>
        Start first
      </button>
      <button onClick={() => onConnect({ kind: "personal", profileId: "login-second" }, "Second host")}>
        Start second
      </button>
      {(["organization", "organizationAccessRequest"] as const).map((kind) => (
        <button
          key={kind}
          onClick={() => {
            const source = {
              origin: "https://team.example.test",
              accountId: "account-one",
              organizationId: "team-one",
              deviceId: "device-one",
            };
            const target: SessionTarget =
              kind === "organization"
                ? { kind, profileId: "login-first", source }
                : { kind, profileId: "login-first", source, hostId: "approved-host", remoteUser: "Exact.User" };
            onConnect(target, "Team host");
          }}
        >
          {kind === "organization" ? "Start team" : "Start approved team"}
        </button>
      ))}
      <button
        onClick={() =>
          onViewOutput({
            target: {
              target: { kind: "personal", profileId: "login-first" },
              hostName: "Saved host",
              terminalProfile: null,
              loginName: "ops",
            },
            snapshot: { version: 1, columns: 80, rows: 24, data: "offline output" },
          })
        }
      >
        View saved output
      </button>
    </>
  ),
}));

function TunnelOwners() {
  const owners = useContext(ForwardOwnersContext);
  return <div data-testid="tunnel-owners">{JSON.stringify(owners)}</div>;
}

beforeEach(() => {
  vi.stubGlobal("matchMedia", () => ({
    matches: false,
    addListener() {},
    removeListener() {},
    addEventListener() {},
    removeEventListener() {},
  }));
});

afterEach(async () => {
  await act(async () => cleanup());
  clearMocks();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((yes) => {
    resolve = yes;
  });
  return { promise, resolve };
}

function fixture(visualBell = false) {
  const calls: Array<{ command: string; args: Record<string, unknown> }> = [];
  const handlers = new Map<string, (args: Record<string, unknown>) => unknown>();
  const connections: Array<{
    profileId: string;
    sessionId: string;
    messages: Channel<SessionEvent | ArrayBuffer>;
    finish: ReturnType<typeof deferred<null>>;
  }> = [];
  const saveFailures = new Map<string, number>();
  const saved = { id: "saved-workspace", name: "Operations", tabCount: 2, forwardCount: 0, issue: null };
  let workspaces: Array<typeof saved> = [];
  let opened: unknown;
  mockIPC(
    (command, args) => {
      const payload = (args ?? {}) as Record<string, unknown>;
      calls.push({ command, args: payload });
      if (handlers.has(command)) return handlers.get(command)!(payload);
      if (command === "account_profiles_snapshot")
        return { generation: "1", selected: null, accounts: [], retainedProfile: false };
      if (command === "terminal_profiles_list")
        return {
          defaultProfile: {
            fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace",
            fontSize: 14,
            cursorStyle: "block",
            cursorBlink: true,
            scrollback: 2000,
            colors: null,
            visualBell,
          },
          named: [],
        };
      if (command === "session_connect") {
        const finish = deferred<null>();
        connections.push({
          ...(payload as unknown as (typeof connections)[number]),
          profileId: (payload.target as SessionTarget).profileId,
          finish,
        });
        return finish.promise;
      }
      if (command === "session_stop_reconnecting") {
        const connection = connections.find((entry) => entry.sessionId === payload.sessionId)!;
        connection.messages.onmessage({ kind: "closed" });
        connection.finish.resolve(null);
      }
      if (command === "session_save_output") {
        const id = payload.sessionId as string;
        const remaining = saveFailures.get(id) ?? 0;
        if (remaining) {
          saveFailures.set(id, remaining - 1);
          return Promise.reject("storage");
        }
      }
      if (command === "session_transfer_queue")
        return {
          sessionId: payload.sessionId,
          queueId: `queue-${payload.sessionId}`,
          revision: "1",
          capacity: 16,
          outstanding: 0,
          pickerBusy: false,
          blocksFileOperations: false,
          items: [],
          recent: [],
        };
      if (command === "forward_list") return [];
      if (command === "session_forward_list") return [];
      if (command === "inventory_forwards" || command === "inventory_access_profiles") return [];
      if (command === "workspaces_list") return workspaces;
      if (command === "workspaces_create") {
        workspaces = [saved];
        return saved;
      }
      if (command === "workspaces_open") return opened;
      if (command === "snippets_list")
        return [
          {
            id: "snippet-marker",
            name: "Pane marker",
            template: "printf pane-marker",
            variables: [],
            tags: [],
            folder: null,
            readOnly: false,
            issue: null,
          },
        ];
      if (command === "snippets_prepare") return { snippetId: "snippet-marker", command: "printf pane-marker" };
      return null;
    },
    { shouldMockEvents: true },
  );
  return {
    calls,
    handlers,
    connections,
    saveFailures,
    matching: (command: string) => calls.filter((call) => call.command === command),
    openWith: (value: unknown) => {
      opened = value;
    },
  };
}

function shell(locale: "en" | "zh-Hans" = "en", profiles = false) {
  const content = (
    <Shell
      info={{ version: "0.1.0", platform: "windows", locale }}
      status={{ state: "open", protection: "keystore" }}
      onStatus={vi.fn()}
    />
  );
  return render(
    <AppearanceProvider>
      <TerminalColorsProvider>
        <I18nProvider locale={locale}>
          <Menus>{profiles ? <AccountProfilesBoundary>{content}</AccountProfilesBoundary> : content}</Menus>
        </I18nProvider>
      </TerminalColorsProvider>
    </AppearanceProvider>,
  );
}

it.each(["en", "zh-Hans"] as const)("opens Enable Sync locally every time (%s)", async (locale) => {
  const f = fixture();
  f.handlers.set("personal_server_status", () => ({ phase: "not_configured" }));
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  f.handlers.set("start_hosted_sync", () => "0A23BCDF");
  shell(locale, true);
  const zh = locale === "zh-Hans";
  const openSync = async () => {
    await userEvent.click(await screen.findByRole("combobox", { name: zh ? "打开配置" : "Open profile" }));
    await userEvent.click(await screen.findByRole("option", { name: zh ? "开启同步" : "Enable Sync" }));
    await userEvent.click(await screen.findByLabelText(zh ? "服务器地址" : "Server URL"));
    expect(f.matching("start_hosted_sync")).toHaveLength(0);
    expect(f.matching("open_hosted_personal")).toHaveLength(0);
    expect(f.matching("select_account_profile")).toHaveLength(0);
    expect(screen.getByRole("radio", { name: zh ? "自托管" : "Self-hosted", checked: true })).toBeTruthy();
  };
  await openSync();
  await userEvent.click(screen.getByRole("tab", { name: zh ? "外观" : "Appearance" }));
  await openSync();
  await userEvent.click(screen.getByRole("radio", { name: "airily.io" }));
  expect(f.matching("start_hosted_sync")).toHaveLength(0);
  expect(f.matching("open_hosted_personal")).toHaveLength(0);
  await userEvent.click(screen.getByRole("button", { name: zh ? "通过 airily.io 继续" : "Continue with airily.io" }));
  expect(await screen.findByText(/0A23BCDF/)).toBeTruthy();
  expect(f.matching("start_hosted_sync")).toHaveLength(1);
  expect(f.matching("start_hosted_sync")[0]!.args).toEqual({ ticket: expect.any(String), chinese: zh });
});

function panes(container: HTMLElement) {
  return Array.from(container.querySelectorAll<HTMLDivElement>("[data-pane-id]")).map((pane) => ({
    pane,
    terminal: pane.querySelector<ScoplenTerminalElement>("scoplen-terminal")!,
  }));
}

function outputFrame(transportId: string, text: string) {
  const data = new TextEncoder().encode(text);
  const frame = new Uint8Array(16 + data.length);
  const uuid = transportId.replaceAll("-", "");
  for (let index = 0; index < 16; index++) frame[index] = Number.parseInt(uuid.slice(index * 2, index * 2 + 2), 16);
  frame.set(data, 16);
  return frame.buffer;
}

async function connect(f: ReturnType<typeof fixture>, index: number, ready = true) {
  await waitFor(() => expect(f.connections.length).toBeGreaterThan(index));
  const connection = f.connections[index]!;
  const transportId = crypto.randomUUID();
  const emit = (event: SessionEvent | ArrayBuffer) => act(() => connection.messages.onmessage(event));
  await emit({ kind: "starting", transportId, automatic: false });
  const historyId = crypto.randomUUID();
  if (ready) await emit({ kind: "ready", transportId, historyId });
  return {
    ...connection,
    historyId,
    transportId,
    emit,
    exit: () => emit({ kind: "closed", exitedTransportId: transportId }),
    ready: () => emit({ kind: "ready", transportId, historyId }),
    output: (text: string) => emit(outputFrame(transportId, text)),
    prepare: (event: PreparationEvent) => emit({ kind: "preparation", transportId, event }),
  };
}

async function focusPane(button: "Previous pane" | "Next pane", terminal: ScoplenTerminalElement) {
  const control = screen.getByRole("button", { name: button });
  control.focus();
  await userEvent.keyboard("{Enter}");
  await waitFor(() => expect(document.activeElement).toBe(terminal));
}

it("saves the final output before dismissing a successful shell exit and returning to Hosts", async () => {
  const f = fixture();
  const view = shell();
  const save = deferred<null>();
  f.handlers.set("session_save_output", () => save.promise);
  await userEvent.click(screen.getByText("Start first"));
  const first = await connect(f, 0);
  await first.output("last line\r\n");
  await first.exit();
  await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(1));
  expect(f.matching("session_save_output")[0]!.args).toMatchObject({
    sessionId: first.sessionId,
    transportId: first.transportId,
    snapshot: { data: expect.stringContaining("last line") },
  });
  expect(panes(view.container)).toHaveLength(1);
  expect(f.matching("session_close_transport")).toHaveLength(0);
  await act(async () => save.resolve(null));
  await waitFor(() => expect(panes(view.container)).toHaveLength(0));
  expect(screen.getByRole("tab", { name: "Hosts" }).getAttribute("aria-selected")).toBe("true");
  expect(f.matching("session_stop_reconnecting")).toHaveLength(0);
  expect(f.matching("session_close_transport").map((call) => call.args.sessionId)).toEqual([first.sessionId]);
});

it("dismisses only the exited split and focuses its live neighbor", async () => {
  const f = fixture();
  const view = shell();
  await userEvent.click(screen.getByText("Start first"));
  const first = await connect(f, 0);
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  const left = panes(view.container)[0]!.terminal;
  await second.exit();
  await waitFor(() => expect(document.activeElement).toBe(left));
  expect(panes(view.container).map(({ terminal }) => terminal)).toEqual([left]);
  expect(f.matching("session_close_transport").map((call) => call.args.sessionId)).toEqual([second.sessionId]);
  await first.output("still connected\r\n");
  await waitFor(() => expect(left.findNext("still connected")).toBe(true));
});

it("serializes simultaneous successful exits and leaves an unsaved pane available for recovery", async () => {
  const f = fixture();
  const view = shell();
  const save = deferred<null>();
  await userEvent.click(screen.getByText("Start first"));
  const first = await connect(f, 0);
  await first.output("first saved output\r\n");
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  await second.output("second retained output\r\n");
  f.handlers.set("session_save_output", ({ sessionId }) =>
    sessionId === first.sessionId ? save.promise : Promise.reject("storage"),
  );
  await first.exit();
  await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(1));
  await second.exit();
  expect(f.matching("session_save_output")).toHaveLength(1);
  await act(async () => save.resolve(null));
  await waitFor(() => expect(screen.getByRole("button", { name: "Close without saving" })).toBeTruthy());
  expect(f.matching("session_save_output").map((call) => call.args.sessionId)).toEqual([
    first.sessionId,
    second.sessionId,
  ]);
  expect(f.matching("session_close_transport").map((call) => call.args.sessionId)).toEqual([first.sessionId]);
  expect(panes(view.container)).toHaveLength(1);
  expect(panes(view.container)[0]!.terminal.findNext("second retained output")).toBe(true);
});

it("maximizes a split in place and reveals the same siblings with their background output", async () => {
  const f = fixture();
  const view = shell();
  const user = userEvent.setup();
  await user.click(screen.getByText("Start first"));
  const first = await connect(f, 0);
  await user.click(screen.getByRole("button", { name: "Split right" }));
  await connect(f, 1);
  const [left, right] = panes(view.container);
  const keys = { key: "M", code: "KeyM", ctrlKey: true, shiftKey: true };
  fireEvent.keyDown(window, { ...keys, isComposing: true });
  expect(left!.pane.hidden).toBe(false);
  fireEvent.keyDown(right!.terminal, keys);
  expect(left!.pane.hidden).toBe(true);
  expect(right!.pane.style.width).toBe("100%");
  await first.output("running in background\\r\\n");
  expect(screen.getByRole("tab", { name: /New output/ })).toBeTruthy();
  await focusPane("Previous pane", left!.terminal);
  expect(left!.pane.hidden).toBe(false);
  expect(right!.pane.hidden).toBe(true);
  expect(screen.queryByRole("tab", { name: /New output/ })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Restore split view" }));
  expect(right!.pane.hidden).toBe(false);
  expect(left!.pane.style.width).toBe("50%");
  expect(panes(view.container)[0]!.terminal).toBe(left!.terminal);
  expect(panes(view.container)[1]!.terminal).toBe(right!.terminal);
  await waitFor(() => expect(left!.terminal.findNext("running in background")).toBe(true));
  expect(f.matching("session_input")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
  expect(f.connections).toHaveLength(2);
});

it("cycles and selects numbered session tabs without consuming ordinary input or acting on stale frames", async () => {
  const f = fixture();
  const view = shell();
  const user = userEvent.setup();
  await user.click(screen.getByText("Start first"));
  const first = await connect(f, 0);
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  await user.click(screen.getByText("Start second"));
  await connect(f, 1);
  const [left, right] = panes(view.container);
  await first.emit(outputFrame(crypto.randomUUID(), "stale"));
  expect(screen.queryByRole("tab", { name: /New output/ })).toBeNull();
  await first.output("actual output");
  expect(screen.getByRole("tab", { name: /First host.*New output/ })).toBeTruthy();
  fireEvent.keyDown(window, { key: "Tab", ctrlKey: true, isComposing: true });
  fireEvent.keyDown(window, { key: "1", altKey: true, ctrlKey: true });
  fireEvent.keyDown(window, { key: "1", code: "Numpad1", altKey: true });
  fireEvent.keyDown(window, { key: "¡", code: "Digit1", altKey: true, isComposing: true });
  fireEvent.keyDown(window, { key: "9", altKey: true });
  expect(right!.pane.hidden).toBe(false);
  fireEvent.keyDown(right!.terminal, { key: "Tab", ctrlKey: true });
  expect(left!.pane.hidden).toBe(false);
  expect(screen.queryByRole("tab", { name: /New output/ })).toBeNull();
  fireEvent.keyDown(left!.terminal, { key: "Tab", ctrlKey: true, shiftKey: true });
  expect(right!.pane.hidden).toBe(false);
  fireEvent.keyDown(right!.terminal, { key: "1", altKey: true });
  expect(left!.pane.hidden).toBe(false);
  fireEvent.keyDown(left!.terminal, { key: "™", code: "Digit2", altKey: true });
  expect(right!.pane.hidden).toBe(false);
  fireEvent.keyDown(right!.terminal, { key: "¡", code: "Digit1", altKey: true });
  expect(left!.pane.hidden).toBe(false);
  expect(f.matching("session_input")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
  expect(f.connections).toHaveLength(2);
});

it("renames and pins the tab without renaming its host, moving the terminal or allowing bulk-close", async () => {
  const f = fixture();
  const view = shell();
  const user = userEvent.setup();
  await user.click(screen.getByText("Start first"));
  await connect(f, 0);
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  await user.click(screen.getByText("Start second"));
  await connect(f, 1);
  const original = panes(view.container)[1]!;
  const tab = screen.getByRole("tab", { name: /Second host/ });
  fireEvent.keyDown(tab, { key: "F2" });
  const input = await screen.findByRole("textbox", { name: "Tab name" });
  await user.clear(input);
  await user.type(input, "Build logs");
  fireEvent.keyDown(input, { key: "Tab", ctrlKey: true });
  expect(original.pane.hidden).toBe(false);
  await user.click(screen.getByRole("button", { name: "Rename" }));
  expect(tab.title).toContain("Second host");
  expect(tab.textContent).toContain("Build logs");
  fireEvent.contextMenu(tab);
  await user.click(await screen.findByRole("menuitem", { name: "Pin tab" }));
  expect(screen.getAllByRole("tab")[1]).toBe(tab);
  expect(screen.queryByRole("button", { name: "Close Build logs" })).toBeNull();
  const other = screen.getByRole("tab", { name: /First host/ });
  fireEvent.contextMenu(other);
  expect((await screen.findByRole("menuitem", { name: "Close other tabs" })).getAttribute("aria-disabled")).toBe(
    "true",
  );
  await user.keyboard("{Escape}");
  expect(panes(view.container)[1]!.terminal).toBe(original.terminal);
  expect(f.matching("session_close_transport")).toHaveLength(0);
  expect(f.connections).toHaveLength(2);
});

it("returns from Recent to the exact split and forgets the old transport on reconnect", async () => {
  const f = fixture();
  const view = shell();
  const user = userEvent.setup();
  await user.click(screen.getByText("Start first"));
  const first = await connect(f, 0);
  await user.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  expect(second.profileId).toBe(first.profileId);
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  const revealTab = vi.fn();
  screen.getByRole("tab", { name: /^First host/ }).parentElement!.scrollIntoView = revealTab;
  const oldEntry = await screen.findByText(`Recent ${first.historyId}`);
  expect(oldEntry.title).toBe("1/1");
  expect(screen.getByText(`Recent ${second.historyId}`).title).toBe("1/2");
  oldEntry.focus();
  await user.keyboard("{Enter}");
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[0]!.terminal));
  expect(revealTab).toHaveBeenCalledWith({ block: "nearest", inline: "nearest" });
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  const transportId = crypto.randomUUID();
  await first.emit({ kind: "starting", transportId, automatic: true });
  await first.ready();
  expect(screen.queryByText(`Recent ${first.historyId}`)).toBeNull();
  const historyId = crypto.randomUUID();
  await first.emit({ kind: "ready", transportId, historyId });
  await first.exit();
  expect(screen.getByText(`Recent ${historyId}`)).toBeTruthy();
  await first.emit({ kind: "closed" });
  expect(screen.queryByText(`Recent ${historyId}`)).toBeNull();
  await user.click(screen.getByText(`Recent ${second.historyId}`));
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[1]!.terminal));
  expect(f.matching("session_reserve_transport")).toHaveLength(2);
  expect(f.matching("session_connect")).toHaveLength(2);
  expect(f.matching("session_input")).toHaveLength(0);
  expect(f.matching("session_retry_transport")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
});

it.each([true, false])("keeps parser bells local to a live pane and its tab with visual bell %s", async (enabled) => {
  const f = fixture(enabled);
  const view = shell("en", true);
  await userEvent.click(await screen.findByText("Start first"));
  const first = await connect(f, 0);
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  await connect(f, 1);
  const [left, right] = panes(view.container);
  await waitFor(() => expect(document.activeElement).toBe(right!.terminal));
  await first.output("ready\x07\x07");
  await act(async () => {
    await left!.terminal.serialize();
  });
  expect(!!within(left!.pane).queryByText("Terminal bell")).toBe(enabled);
  expect(within(right!.pane).queryByText("Terminal bell")).toBeNull();
  expect(!!screen.queryByRole("tab", { name: /Terminal bell/ })).toBe(enabled);
  expect(document.activeElement).toBe(right!.terminal);
  await first.emit({ kind: "starting", transportId: crypto.randomUUID(), automatic: true });
  await first.output("stale\x07");
  expect(screen.queryByText("Terminal bell")).toBeNull();
  expect(f.matching("session_input")).toHaveLength(0);
  expect(f.matching("session_connect")).toHaveLength(2);
});

it("removes Recent destinations on an account change even if the old channel replies late", async () => {
  const f = fixture();
  const view = shell("en", true);
  await userEvent.click(await screen.findByText("Start first"));
  const first = await connect(f, 0);
  await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
  const entry = await screen.findByText(`Recent ${first.historyId}`);
  await act(async () => {
    await emit("profile-changed", {
      snapshot: { generation: "2", selected: "another-account", accounts: [], retainedProfile: false },
    });
  });
  await waitFor(() => expect(panes(view.container)).toHaveLength(0));
  await first.ready();
  entry.click();
  expect(screen.queryByText(`Recent ${first.historyId}`)).toBeNull();
  expect(f.matching("session_connect")).toHaveLength(1);
  expect(f.matching("session_input")).toHaveLength(0);
});

it("reuses the exact search result pane and reserves a new terminal only by explicit choice", async () => {
  const f = fixture();
  const host = {
    id: "host-first",
    name: "First host",
    address: "first.example",
    port: 22,
    username: "ops",
    route: { kind: "direct" },
    connectionLogins: [{ id: "login-first", name: null, username: "ops", routeId: null, route: { kind: "direct" } }],
    loginMatch: false,
    loginCount: 1,
    favorite: false,
    restored: false,
    groups: [],
    tags: {},
    notes: null,
    logins: [
      { id: "login-first", name: null, username: "ops", route: { kind: "direct" }, isDefault: true, credential: null },
    ],
  };
  f.handlers.set("inventory_hosts", ({ query }) =>
    !query || String(query).toLowerCase().includes("first") ? [host] : [],
  );
  f.handlers.set("inventory_host", () => host);
  const view = shell();
  const user = userEvent.setup();
  await user.click(screen.getByText("Start first"));
  const first = await connect(f, 0);
  await first.output("first-screen\r\n");
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  await user.click(screen.getByText("Start second"));
  await connect(f, 1);
  const [home, current] = panes(view.container);
  current!.terminal.focusInput();

  fireEvent.keyDown(current!.terminal, { key: "P", code: "KeyP", ctrlKey: true, shiftKey: true, isComposing: true });
  expect(screen.queryByRole("dialog", { name: "Find or connect" })).toBeNull();
  fireEvent.keyDown(current!.terminal, { key: "P", code: "KeyP", ctrlKey: true, shiftKey: true });
  const query = await screen.findByRole("searchbox", { name: "Search terminals and hosts" });
  fireEvent.change(query, { target: { value: "first" } });
  await user.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(current!.terminal));
  expect(f.connections).toHaveLength(2);

  fireEvent.keyDown(current!.terminal, { key: "P", code: "KeyP", ctrlKey: true, shiftKey: true });
  fireEvent.change(await screen.findByRole("searchbox", { name: "Search terminals and hosts" }), {
    target: { value: "first" },
  });
  await screen.findByRole("button", { name: /Open another terminal/ });
  await user.keyboard("{Enter}");
  await waitFor(() => expect(document.activeElement).toBe(home!.terminal));
  expect(f.connections).toHaveLength(2);

  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  fireEvent.change(await screen.findByRole("searchbox", { name: "Search terminals and hosts" }), {
    target: { value: "first" },
  });
  await user.click(await screen.findByRole("button", { name: /Open another terminal/ }));
  await waitFor(() => expect(f.connections).toHaveLength(3));
  expect(f.connections.at(-1)?.profileId).toBe("login-first");
  await connect(f, 2);
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  fireEvent.change(await screen.findByRole("searchbox", { name: "Search terminals and hosts" }), {
    target: { value: "first" },
  });
  const choices = await screen.findAllByRole("button", { name: /Switch to terminal.*First host/i });
  expect(choices).toHaveLength(2);
  await user.keyboard("{Enter}");
  expect(screen.getByRole("dialog", { name: "Find or connect" })).toBeTruthy();
  await user.click(choices.find((choice) => choice.textContent?.includes("Tab 3"))!);
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[2]!.terminal));
  expect(f.connections).toHaveLength(3);
});

it("waits for possible route matches before defaulting to an exact terminal endpoint", async () => {
  const f = fixture();
  const heldSearch = deferred<object[]>();
  const endpoint = "ops@first.example:2222";
  f.handlers.set("inventory_hosts", ({ query }) => (query === endpoint ? heldSearch.promise : []));
  const view = shell();
  const user = userEvent.setup();
  await user.click(screen.getByText("Start first"));
  const first = await connect(f, 0, false);
  await first.prepare({
    kind: "progress",
    phase: "authenticating",
    context: {
      source: null,
      terminalProfile: null,
      profileId: first.profileId,
      hostId: "first-host",
      host: "First host",
      login: "ops",
      username: "ops",
      address: "first.example",
      port: 2222,
      position: 1,
      total: 1,
      target: true,
    },
  });
  await first.ready();
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  await user.click(screen.getByText("Start second"));
  await connect(f, 1);
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  const field = await screen.findByRole("searchbox", { name: "Search terminals and hosts" });
  fireEvent.change(field, { target: { value: endpoint } });
  const result = await screen.findByRole("button", { name: /Switch to terminal.*first\.example/ });
  expect(result.getAttribute("aria-current")).toBeNull();
  await user.keyboard("{Enter}");
  expect(document.activeElement).toBe(field);
  await act(() => heldSearch.resolve([]));
  expect(result.getAttribute("aria-current")).toBe("true");
  await user.keyboard("{Enter}");
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[0]!.terminal));
  expect(f.connections).toHaveLength(2);
});

function paletteHost(id: string, port: number) {
  const login = {
    id: `login-${id}`,
    username: "qa",
    name: null,
    route: { kind: "direct" },
    routeId: null,
    revision: id,
  };
  return {
    id: `host-${id}`,
    name: id,
    address: "a.test",
    port,
    connectionLogins: [login],
    logins: [login],
    loginMatch: false,
  };
}

async function preparePalettePane(session: Awaited<ReturnType<typeof connect>>, port: number, address: string) {
  await session.prepare({
    kind: "progress",
    phase: "authenticating",
    context: {
      source: null,
      terminalProfile: null,
      profileId: session.profileId,
      hostId: "host-first",
      host: "first",
      login: "qa",
      username: "qa",
      address,
      port,
      position: 1,
      total: 1,
      target: true,
      revision: "first",
    },
  });
  await session.ready();
}

async function openPaletteFixture(port: number, address = "a.test") {
  const f = fixture();
  const view = shell();
  const user = userEvent.setup();
  await user.click(screen.getByText("Start first"));
  const first = await connect(f, 0, false);
  await preparePalettePane(first, port, address);
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  return { f, view, first, user };
}

it.each([
  ["a.test:22", 2222, 22, null, "a.test"],
  ["192.0.2.10:22", 2222, 22, null, "192.0.2.10"],
  ["[2001:db8::1]:22", 2222, 22, null, "2001:db8::1"],
  ["a.test:2222", 22, 2222, null, "a.test"],
  ["ssh -p 22 qa@a.test", 2222, 22, "qa", "a.test"],
  ["ssh -p 2222 a.test", 22, 2222, null, "a.test"],
  ["ssh qa@a.test", 2222, null, "qa", "a.test"],
  ["ssh -p 2222 qa@a.test", 22, 2222, "qa", "a.test"],
] as const)("keeps the exact target for %s through focus and input", async (command, open, port, username, address) => {
  const { f, view, user } = await openPaletteFixture(open, address);
  const wrong = { ...paletteHost("first", open), address, name: command };
  const wanted = { ...paletteHost("second", port ?? 22), address };
  const other = { ...paletteHost("third", port ?? 22), address: `not-${address}`, tags: { alias: command } };
  const review = command.startsWith("ssh ");
  f.handlers.set("inventory_hosts", ({ query }) =>
    query === (review ? address : `@${command}`) ? [wrong, other, wanted] : [],
  );
  f.handlers.set("inventory_host", ({ id }) => (id === wanted.id ? wanted : wrong));
  f.handlers.set("inventory_parse_quick_connect", () => ({ address, port, username }));
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  const field = await screen.findByRole("searchbox");
  fireEvent.change(field, { target: { value: command } });
  if (review) await user.click(await screen.findByRole("button", { name: /Review connection/ }));
  const choice = await screen.findByRole("button", { name: /Connect.*second/ });
  expect(choice.getAttribute("aria-current")).toBe("true");
  expect(screen.queryByRole("button", { name: /Switch to terminal|Connect.*third/ })).toBeNull();
  field.focus();
  fireEvent.keyDown(field, { key: "Enter", isComposing: true });
  expect(f.matching("inventory_host")).toHaveLength(0);
  fireEvent.keyDown(field, { key: "Enter" });
  fireEvent.keyDown(field, { key: "Enter", repeat: true });
  const second = await connect(f, 1);
  expect(second.profileId).toEqual("login-second");
  expect(f.matching("session_reserve_transport").at(-1)?.args.reviewedRevision).toBe("second");
  expect(f.matching("inventory_host")).toHaveLength(1);
  expect(f.connections).toHaveLength(2);
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[1]!.terminal));
  await user.keyboard("x");
  await waitFor(() =>
    expect(f.matching("session_input").map((call) => call.args)).toEqual([
      { sessionId: second.sessionId, transportId: second.transportId, data: [120] },
    ]),
  );
});

it("ignores a late search and requires a new choice when the reviewed login changes", async () => {
  const { f, user } = await openPaletteFixture(2222);
  const old = deferred<object[]>();
  const current = paletteHost("second", 22);
  const edited = paletteHost("second", 22);
  edited.connectionLogins[0]!.revision = "edited";
  let reads = 0;
  f.handlers.set("inventory_hosts", ({ query }) => {
    if (query === "previous") return old.promise;
    if (query !== "a.test") return [];
    return [++reads === 1 ? current : edited];
  });
  f.handlers.set("inventory_parse_quick_connect", () => ({ address: "a.test", port: null, username: "qa" }));
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  const field = await screen.findByRole("searchbox");
  fireEvent.change(field, { target: { value: "previous" } });
  fireEvent.change(field, { target: { value: "ssh qa@a.test" } });
  await user.click(await screen.findByRole("button", { name: /Review connection/ }));
  const choice = await screen.findByRole("button", { name: /Connect.*second/ });
  await act(async () => old.resolve([paletteHost("first", 2222)]));
  expect(choice.getAttribute("aria-current")).toBeNull();
  expect(screen.queryByRole("button", { name: /Switch to terminal/ })).toBeNull();
  field.focus();
  await user.keyboard("{Enter}");
  expect(f.matching("inventory_host")).toHaveLength(0);
  expect(f.connections).toHaveLength(1);
});

it.each(["ssh qa@a.test", "a.test:22", "qa@a.test:22"])(
  "requires a choice for %s on different routes and reuses only the selected pane",
  async (query) => {
    const { f, user, first, view } = await openPaletteFixture(22);
    const direct = paletteHost("first", 22);
    const jump = paletteHost("second", 22);
    const login = { ...jump.connectionLogins[0], routeId: "jump", route: { kind: "jump", name: "Bastion" } };
    f.handlers.set("inventory_hosts", () => [direct, { ...jump, name: direct.name, connectionLogins: [login] }]);
    f.handlers.set("inventory_parse_quick_connect", () => ({ address: "a.test", port: null, username: "qa" }));
    await user.click(screen.getByRole("button", { name: "Find or connect" }));
    const field = await screen.findByRole("searchbox");
    fireEvent.change(field, { target: { value: query } });
    if (query.startsWith("ssh ")) await user.click(await screen.findByRole("button", { name: /Review connection/ }));
    const existing = await screen.findByRole("button", { name: /Switch to terminal.*qa@a.test/ });
    expect(await screen.findByRole("button", { name: /Connect.*Bastion/ })).toBeTruthy();
    expect(existing.getAttribute("aria-current")).toBeNull();
    field.focus();
    await user.keyboard("{Enter}");
    expect(screen.getByRole("dialog", { name: "Find or connect" })).toBeTruthy();
    await user.click(existing);
    await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[0]!.terminal));
    await user.keyboard("z");
    await waitFor(() =>
      expect(f.matching("session_input").map((call) => call.args.sessionId)).toEqual([first.sessionId]),
    );
    expect(f.connections).toHaveLength(1);
  },
);

it("does not let an open pane or an older query decide between two usernames", async () => {
  const { f, user, first, view } = await openPaletteFixture(22);
  const host = paletteHost("first", 22);
  const other = { ...host.connectionLogins[0]!, id: "login-other", username: "QA" };
  host.connectionLogins.push(other);
  const previous = deferred<object[]>();
  f.handlers.set("inventory_hosts", ({ query }) => (query === "@a.test:2222" ? previous.promise : [host]));
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  const field = await screen.findByRole("searchbox");
  fireEvent.change(field, { target: { value: "a.test:2222" } });
  await user.keyboard("{Enter}");
  expect(document.activeElement).toBe(field);
  fireEvent.change(field, { target: { value: "a.test:22" } });
  const existing = await screen.findByRole("button", { name: /Switch to terminal.*qa@a.test/ });
  expect(screen.getByRole("button", { name: /Connect.*QA/ })).toBeTruthy();
  expect(existing.getAttribute("aria-current")).toBeNull();
  await user.keyboard("{Enter}");
  expect(document.activeElement).toBe(field);
  fireEvent.change(field, { target: { value: "qa@a.test:22" } });
  await act(() => previous.resolve([paletteHost("second", 2222)]));
  await waitFor(() => expect(screen.queryByRole("button", { name: /Connect.*QA/ })).toBeNull());
  expect(
    (await screen.findByRole("button", { name: /Switch to terminal.*qa@a.test/ })).getAttribute("aria-current"),
  ).toBe("true");
  await user.keyboard("{Enter}");
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[0]!.terminal));
  expect(f.connections).toHaveLength(1);
  await user.keyboard("d");
  await waitFor(() =>
    expect(f.matching("session_input").map((call) => call.args.sessionId)).toEqual([first.sessionId]),
  );
});

it("requires an explicit choice between two open panes for the same endpoint", async () => {
  const { f, user, view, first } = await openPaletteFixture(22);
  await user.click(screen.getByText(`Recent ${first.historyId}`));
  await user.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1, false);
  await preparePalettePane(second, 22, "a.test");
  f.handlers.set("inventory_hosts", () => [paletteHost("first", 22)]);
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  const field = await screen.findByRole("searchbox");
  fireEvent.change(field, { target: { value: "a.test:22" } });
  const choices = await screen.findAllByRole("button", { name: /Switch to terminal/ });
  expect(choices).toHaveLength(2);
  for (const choice of choices) expect(choice.getAttribute("aria-current")).toBeNull();
  await user.keyboard("{Enter}");
  expect(document.activeElement).toBe(field);
  await user.click(choices[0]!);
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[0]!.terminal));
  await user.keyboard("w");
  await waitFor(() =>
    expect(f.matching("session_input").map((call) => call.args.sessionId)).toEqual([first.sessionId]),
  );
  expect(f.connections).toHaveLength(2);
});

it("passes an unknown bracketed IPv6 endpoint to the core for review with its port intact", async () => {
  const { f, user } = await openPaletteFixture(22);
  f.handlers.set("inventory_hosts", () => []);
  f.handlers.set("inventory_parse_quick_connect", () => ({ address: "2001:db8::2", port: 2222, username: null }));
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  fireEvent.change(await screen.findByRole("searchbox"), { target: { value: "[2001:db8::2]:2222" } });
  await user.click(await screen.findByRole("button", { name: /Review connection/ }));
  expect(f.matching("inventory_parse_quick_connect").map((call) => call.args.text)).toEqual([
    "ssh -p 2222 [2001:db8::2]",
  ]);
  expect(await screen.findByDisplayValue("2001:db8::2")).toBeTruthy();
  expect(screen.getByDisplayValue("2222")).toBeTruthy();
  expect(f.connections).toHaveLength(1);
});

it.each(["address", "route"])("does not reuse a login after its %s changed", async (change) => {
  const { f, user } = await openPaletteFixture(22);
  const host = paletteHost("first", 22);
  if (change === "address") host.address = "new.test";
  else host.connectionLogins[0]!.revision = "changed";
  f.handlers.set("inventory_hosts", () => [host]);
  f.handlers.set("inventory_parse_quick_connect", () => ({ address: host.address, port: 22, username: "qa" }));
  await user.click(screen.getByRole("button", { name: "Find or connect" }));
  fireEvent.change(await screen.findByRole("searchbox"), { target: { value: `ssh qa@${host.address}` } });
  await user.click(await screen.findByRole("button", { name: /Review connection/ }));
  expect((await screen.findByRole("button", { name: /Connect.*first/ })).getAttribute("aria-current")).toBe("true");
  expect(screen.queryByRole("button", { name: /Switch to terminal/ })).toBeNull();
  expect(f.connections).toHaveLength(1);
});

it("compares a terminal selection only after a peer is chosen, then discards a late result", async () => {
  const f = fixture();
  const pending = deferred<object>();
  f.handlers.set("session_compare_files", () => pending.promise);
  const view = shell();
  const user = userEvent.setup();
  const prepare = async (session: Awaited<ReturnType<typeof connect>>, name: string) => {
    await session.prepare({
      kind: "progress",
      phase: "authenticating",
      context: {
        source: null,
        terminalProfile: null,
        profileId: session.profileId,
        hostId: name,
        host: name,
        login: "ops",
        username: "ops",
        address: `${name}.test`,
        port: 22,
        position: 1,
        total: 1,
        target: true,
      },
    });
    await session.ready();
  };
  await user.click(screen.getByText("Start first"));
  const first = await connect(f, 0, false);
  await prepare(first, "primary");
  await user.click(screen.getByRole("tab", { name: "Hosts" }));
  await user.click(screen.getByText("Start second"));
  const second = await connect(f, 1, false);
  await prepare(second, "secondary");
  const source = panes(view.container)[1]!.terminal;
  const path = "/etc/gateway/upstream.toml";
  await act(() => source.dispatchEvent(new CustomEvent("terminal-selection", { detail: path })));
  expect(f.matching("session_compare_files")).toHaveLength(0);
  await user.click(screen.getByRole("button", { name: "Compare with another host" }));
  const chooser = screen.getByRole("dialog", { name: "Compare with another host" });
  expect(f.matching("session_compare_files")).toHaveLength(0);
  await user.click(within(chooser).getByRole("button", { name: /primary/ }));
  await waitFor(() => expect(f.matching("session_compare_files")).toHaveLength(1));
  expect(f.matching("session_compare_files")[0]!.args).toMatchObject({
    left: { sessionId: second.sessionId, transportId: second.transportId },
    right: { sessionId: first.sessionId, transportId: first.transportId },
    path: Array.from(new TextEncoder().encode(path)),
  });
  await first.emit({ kind: "closed" });
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "Compare with another host" })).toBeNull());
  await act(() =>
    pending.resolve({ identical: true, differences: 0, omittedRows: 0, alignmentLimited: false, blocks: [] }),
  );
  expect(screen.queryByText("The files are identical.")).toBeNull();
  expect(f.matching("session_cancel_file_operation")).toHaveLength(2);
  expect(f.connections).toHaveLength(2);
});

it("lists the restored directory on a ready unfocused pane without taking focus or sending input", async () => {
  const f = fixture();
  const directory = { path: [46, 47, 255, 110], label: "./restored" };
  const first = crypto.randomUUID();
  const second = crypto.randomUUID();
  f.handlers.set("workspaces_list", () => [
    { id: "saved-workspace", name: "Operations", tabCount: 1, forwardCount: 0, issue: null },
  ]);
  f.handlers.set("session_list_files", () => ({
    entries: [{ name: "restored.txt", path: [...directory.path, 47, 110], kind: "file", sizeBytes: 1 }],
  }));
  const leaf = (sessionId: string) => ({
    kind: "terminal",
    terminal: {
      sessionId,
      profileId: "login-first",
      label: "Operations",
      files: sessionId === first ? directory : null,
    },
  });
  f.openWith({
    tabs: [
      {
        tree: { kind: "split", direction: "horizontal", first: leaf(first), second: leaf(second) },
        focusedSessionId: second,
      },
    ],
    active: 0,
    forwards: [],
  });
  const app = shell();
  await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
  await userEvent.click(await screen.findByRole("button", { name: "Open workspace" }));
  const restored = await connect(f, 0, false);
  await connect(f, 1);
  expect(f.matching("session_list_files")).toHaveLength(0);
  await restored.ready();
  const [files, focused] = panes(app.container);
  await within(files!.pane).findByRole("button", { name: "Preview restored.txt" });
  expect(f.matching("session_list_files").map((call) => call.args)).toEqual([
    expect.objectContaining({ sessionId: first, transportId: restored.transportId, path: directory.path }),
  ]);
  expect(within(focused!.pane).getByRole("button", { name: "Snippets" })).toBeTruthy();
  expect(document.activeElement).toBe(focused!.terminal);
  expect(f.matching("session_input")).toHaveLength(0);
  expect(f.matching("session_connect")).toHaveLength(2);
});

it.each(["failed", "loading"])(
  "captures inactive Files with its %s opaque directory and restores only explicit panel intent",
  async (listingState) => {
    const f = fixture();
    const path = [46, 47, 255, 110];
    const pending = deferred<{ entries: [] }>();
    f.handlers.set("session_list_files", ({ path: selected }) =>
      JSON.stringify(selected) === "[46]"
        ? { entries: [{ name: "nested", path, kind: "directory", sizeBytes: null }] }
        : listingState === "loading"
          ? pending.promise
          : Promise.reject("Directory unavailable"),
    );
    const app = shell();
    await userEvent.click(screen.getByRole("button", { name: "Start first" }));
    await connect(f, 0);
    await userEvent.click(screen.getByRole("button", { name: "Open files" }));
    await userEvent.click(await screen.findByRole("button", { name: "nested" }));
    if (listingState === "failed") await screen.findByText("Directory unavailable");
    else await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(2));
    await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
    await userEvent.click(screen.getByRole("button", { name: "Start second" }));
    await connect(f, 1);
    const requests = f.matching("session_list_files").length;
    await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
    await screen.findByRole("textbox", { name: "Workspace name" });
    await userEvent.type(screen.getByRole("textbox", { name: "Workspace name" }), "Operations");
    await userEvent.click(screen.getByRole("button", { name: "Save workspace" }));
    await screen.findByText("Operations");
    expect(f.matching("workspaces_create")[0]?.args.input).toMatchObject({
      tabs: [
        { tree: { kind: "terminal", profileId: "login-first", files: { kind: "open", path } } },
        { tree: { kind: "terminal", profileId: "login-second", files: { kind: "closed" } } },
      ],
      active: 1,
    });
    expect(f.matching("session_list_files")).toHaveLength(requests);
    await act(async () => app.unmount());
    await act(async () => pending.resolve({ entries: [] }));
    f.handlers.set("session_list_files", () => Promise.reject("Directory unavailable"));
    const reopened = shell();
    const first = crypto.randomUUID();
    const second = crypto.randomUUID();
    f.openWith({
      tabs: [first, second].map((sessionId, index) => ({
        tree: {
          kind: "terminal",
          terminal: {
            sessionId,
            profileId: index === 0 ? "login-first" : "login-second",
            label: `Restored ${index}`,
            files: index === 0 ? { path, label: "./restored" } : null,
          },
        },
        focusedSessionId: sessionId,
      })),
      active: 0,
      forwards: [],
    });
    await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
    await screen.findByText("Operations");
    expect(f.connections).toHaveLength(2);
    await userEvent.click(screen.getByRole("button", { name: "Open workspace" }));
    const restored = await connect(f, 2, false);
    await connect(f, 3);
    expect(f.matching("session_list_files")).toHaveLength(requests);
    await restored.ready();
    await screen.findByText("Directory unavailable");
    expect(f.matching("session_list_files").at(-1)?.args).toMatchObject({
      sessionId: first,
      transportId: restored.transportId,
      path,
    });
    expect(panes(reopened.container)).toHaveLength(2);
    expect(screen.getByRole("tab", { name: /^Restored 0/ }).getAttribute("aria-selected")).toBe("true");
    expect(f.matching("session_input")).toHaveLength(0);
    expect(f.matching("session_connect")).toHaveLength(4);
  },
  15_000,
);

it.each(["organization", "organizationAccessRequest"] as const)(
  "preserves the complete %s source and exact target when splitting and opening another session",
  async (kind) => {
    const f = fixture();
    const view = shell();
    await userEvent.click(
      screen.getByRole("button", { name: kind === "organization" ? "Start team" : "Start approved team" }),
    );
    await connect(f, 0);
    await userEvent.click(screen.getByRole("button", { name: "Split right" }));
    await connect(f, 1);
    const original = screen.getByRole("tab", { name: /Team host/ });
    original.focus();
    fireEvent.contextMenu(original, { clientX: 10, clientY: 10 });
    await userEvent.click(await screen.findByRole("menuitem", { name: "Open another session" }));
    await connect(f, 2);
    await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[2]!.terminal));
    const targets = f.matching("session_connect").map((call) => call.args.target);
    expect(targets).toEqual(
      Array.from({ length: 3 }, () => ({
        kind,
        profileId: "login-first",
        source: {
          origin: "https://team.example.test",
          accountId: "account-one",
          organizationId: "team-one",
          deviceId: "device-one",
        },
        ...(kind === "organizationAccessRequest" ? { hostId: "approved-host", remoteUser: "Exact.User" } : {}),
      })),
    );
    expect(new Set(f.connections.map((connection) => connection.sessionId)).size).toBe(3);
  },
);

it("keeps an approved team session out of Personal saved workspaces", async () => {
  const f = fixture();
  shell();
  await userEvent.click(screen.getByRole("button", { name: "Start approved team" }));
  await connect(f, 0);
  await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
  expect(await screen.findByText(/Team terminals cannot be saved/)).toBeTruthy();
  expect((screen.getByRole("button", { name: "Save workspace" }) as HTMLButtonElement).disabled).toBe(true);
  expect(f.matching("workspaces_create")).toHaveLength(0);
});

it("maps attached runtime identities to each exact tab and pane without remounting terminals", async () => {
  const f = fixture();
  const view = shell();
  await userEvent.click(screen.getByRole("button", { name: "Start first" }));
  const first = await connect(f, 0);
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  const opened = panes(view.container);
  expect(first.sessionId).toBe(opened[0]!.pane.dataset.paneId);
  expect(second.sessionId).toBe(opened[1]!.pane.dataset.paneId);
  await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
  await userEvent.click(screen.getByRole("button", { name: "Start first" }));
  const third = await connect(f, 2);
  await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
  expect(JSON.parse(screen.getByTestId("tunnel-owners").textContent!)).toEqual({
    [first.sessionId]: { label: "First host", tab: 1, pane: 1 },
    [second.sessionId]: { label: "First host", tab: 1, pane: 2 },
    [third.sessionId]: { label: "First host", tab: 2, pane: 1 },
  });
  expect(panes(view.container)[0]!.terminal).toBe(opened[0]!.terminal);
  expect(panes(view.container)[1]!.terminal).toBe(opened[1]!.terminal);
  expect(f.connections).toHaveLength(3);
});

it("splits into independent ordinary sessions while preserving surviving terminals through focus, tabs and collapse", async () => {
  const f = fixture();
  const view = shell();
  await userEvent.click(screen.getByRole("button", { name: "Start first" }));
  const first = await connect(f, 0);
  const original = panes(view.container)[0]!;
  await first.output("first-pane-only\r\n");
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  const sibling = panes(view.container)[1]!;
  await second.output("second-pane-only\r\n");
  expect(panes(view.container)[0]!.terminal).toBe(original.terminal);
  expect(f.matching("session_reserve_transport")).toHaveLength(2);
  expect(f.matching("session_connect").map((call) => call.args)).toEqual([
    expect.objectContaining({
      target: { kind: "personal", profileId: "login-first" },
      sessionId: first.sessionId,
      command: null,
      pty: true,
    }),
    expect.objectContaining({
      target: { kind: "personal", profileId: "login-first" },
      sessionId: second.sessionId,
      command: null,
      pty: true,
    }),
  ]);
  expect(second.sessionId).not.toBe(first.sessionId);
  expect(first.transportId).not.toBe(second.transportId);
  await focusPane("Previous pane", original.terminal);
  await userEvent.keyboard("a");
  await waitFor(() => expect(f.matching("session_input")).toHaveLength(1));
  expect(f.matching("session_input")[0]!.args).toEqual({
    sessionId: first.sessionId,
    transportId: first.transportId,
    data: [97],
  });
  await focusPane("Next pane", sibling.terminal);
  await userEvent.keyboard("b");
  await waitFor(() => expect(f.matching("session_input")).toHaveLength(2));
  expect(f.matching("session_input")[1]!.args).toEqual({
    sessionId: second.sessionId,
    transportId: second.transportId,
    data: [98],
  });
  await first.output("background-first\r\n");
  expect(document.activeElement).toBe(sibling.terminal);
  await waitFor(() => expect(original.terminal.findNext("background-first")).toBe(true));
  expect(sibling.terminal.findNext("first-pane-only")).toBe(false);
  expect(original.terminal.findNext("second-pane-only")).toBe(false);
  await act(() => {
    original.terminal.dispatchEvent(new CustomEvent("terminal-resize", { detail: { columns: 91, rows: 31 } }));
    sibling.terminal.dispatchEvent(new CustomEvent("terminal-resize", { detail: { columns: 47, rows: 19 } }));
  });
  expect(
    f
      .matching("session_resize")
      .slice(-2)
      .map((call) => call.args),
  ).toEqual([
    { sessionId: first.sessionId, transportId: first.transportId, columns: 91, rows: 31 },
    { sessionId: second.sessionId, transportId: second.transportId, columns: 47, rows: 19 },
  ]);
  await userEvent.click(within(sibling.pane).getByRole("button", { name: "Split below" }));
  const third = await connect(f, 2);
  const nested = panes(view.container)[2]!;
  await third.output("third-pane-only\r\n");
  await focusPane("Previous pane", sibling.terminal);
  await userEvent.click(within(sibling.pane).getByRole("button", { name: "Close session" }));
  await waitFor(() => expect(panes(view.container)).toHaveLength(2));
  expect(panes(view.container).map((entry) => entry.terminal)).toEqual([original.terminal, nested.terminal]);
  expect(original.pane.style.width).toBe("50%");
  expect(nested.pane.style.height).toBe("100%");
  expect(f.matching("session_close_transport").map((call) => call.args.sessionId)).toEqual([second.sessionId]);
  await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
  await userEvent.click(screen.getByRole("button", { name: "Start second" }));
  await connect(f, 3);
  await userEvent.click(screen.getByRole("tab", { name: /^First host/ }));
  await waitFor(() => expect(document.activeElement).toBe(original.terminal));
  await focusPane("Previous pane", nested.terminal);
  await userEvent.click(screen.getByRole("tab", { name: /^Second host/ }));
  await userEvent.click(screen.getByRole("tab", { name: /^First host/ }));
  await waitFor(() => expect(document.activeElement).toBe(nested.terminal));
  expect(panes(view.container)[0]!.terminal).toBe(original.terminal);
  expect(panes(view.container)[1]!.terminal).toBe(nested.terminal);
  expect(original.terminal.findNext("first-pane-only")).toBe(true);
  expect(nested.terminal.findNext("third-pane-only")).toBe(true);
  expect(f.matching("session_reserve_transport")).toHaveLength(4);
  expect(f.connections).toHaveLength(4);
  expect(f.matching("session_stop_reconnecting").map((call) => call.args.sessionId)).toEqual([second.sessionId]);
  expect(f.matching("session_close_transport")).toHaveLength(1);
});

it("keeps several pending preparations separate and shows only the selected pane's dialog", async () => {
  const f = fixture();
  const view = shell();
  await userEvent.click(screen.getByRole("button", { name: "Start first" }));
  const first = await connect(f, 0, false);
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1, false);
  await userEvent.click(screen.getAllByRole("button", { name: "Split below" })[1]!);
  const third = await connect(f, 2, false);
  const context: PreparationContext = {
    source: null,
    terminalProfile: null,
    profileId: "login-first",
    hostId: "host-first",
    host: "First host",
    login: "ops",
    username: "ops",
    address: "first.example",
    port: 22,
    position: 1,
    total: 1,
    target: true,
  };
  await first.prepare({ kind: "passphrase", context, promptId: "first-key", incorrect: false });
  await second.prepare({
    kind: "keyboardInteractive",
    context,
    promptId: "second-challenge",
    name: "Pane two challenge",
    instruction: "Enter a fresh code",
    prompts: [{ text: "Pane two code", echo: false }],
  });
  expect(screen.queryByRole("dialog")).toBeNull();
  await third.prepare({
    kind: "trust",
    context,
    promptId: "third-trust",
    hostKey: {
      algorithm: "ssh-ed25519",
      key: "fixture-key",
      fingerprint: "SHA256:third",
      changed: false,
      review: null,
      previousSource: null,
    },
  });
  expect(screen.getAllByRole("dialog")).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
  expect(f.matching("session_respond").at(-1)!.args).toMatchObject({
    sessionId: third.sessionId,
    promptId: "third-trust",
  });
  await third.ready();
  await userEvent.click(screen.getByRole("button", { name: "Previous pane" }));
  expect(screen.getAllByRole("dialog")).toHaveLength(1);
  const code = screen.getByLabelText("Pane two code");
  await waitFor(() => expect(document.activeElement).toBe(code));
  await userEvent.type(code, "123456");
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(f.matching("session_respond").at(-1)!.args).toMatchObject({
    sessionId: second.sessionId,
    transportId: second.transportId,
    promptId: "second-challenge",
    intent: { kind: "keyboardInteractive", answers: ["123456"] },
  });
  await second.ready();
  expect(
    panes(view.container).map(
      ({ pane }) => (within(pane).getByRole("button", { name: "Split right" }) as HTMLButtonElement).disabled,
    ),
  ).toEqual([true, false, true]);
  await userEvent.click(screen.getByRole("button", { name: "Previous pane" }));
  await screen.findByRole("dialog", { name: "Unlock this SSH key" });
  expect(screen.getAllByRole("dialog")).toHaveLength(1);
  const key = screen.getByLabelText("Key passphrase") as HTMLInputElement;
  expect(key.value).toBe("");
  await waitFor(() => expect(document.activeElement).toBe(key));
  await userEvent.type(key, "fixture-unlock");
  await userEvent.click(screen.getByRole("button", { name: "Unlock and connect" }));
  expect(f.matching("session_respond").at(-1)!.args).toMatchObject({
    sessionId: first.sessionId,
    promptId: "first-key",
  });
  await first.ready();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(panes(view.container)).toHaveLength(3);
  expect(f.matching("session_reserve_transport")).toHaveLength(3);
  expect(f.matching("session_stop_reconnecting")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
});

it("closes a whole tab in depth-first order, retains and focuses checkpoint failures, then permits retry and discard", async () => {
  const f = fixture();
  const view = shell();
  await userEvent.click(screen.getByRole("button", { name: "Start first" }));
  const first = await connect(f, 0);
  await first.output("first retained output\r\n");
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  await second.output("second saved output\r\n");
  await userEvent.click(screen.getAllByRole("button", { name: "Split below" })[1]!);
  const third = await connect(f, 2);
  await third.output("third retained output\r\n");
  const before = panes(view.container);
  f.saveFailures.set(first.sessionId, 1);
  f.saveFailures.set(third.sessionId, 1);
  await userEvent.click(screen.getByRole("button", { name: "Close First host" }));
  await waitFor(() => expect(panes(view.container)).toHaveLength(2));
  await waitFor(() => expect(document.activeElement).toBe(before[0]!.terminal));
  expect(panes(view.container).map((entry) => entry.terminal)).toEqual([before[0]!.terminal, before[2]!.terminal]);
  expect(f.matching("session_stop_reconnecting").map((call) => call.args.sessionId)).toEqual([
    first.sessionId,
    second.sessionId,
    third.sessionId,
  ]);
  expect(f.matching("session_save_output").map((call) => call.args.sessionId)).toEqual([
    first.sessionId,
    second.sessionId,
    third.sessionId,
  ]);
  expect(f.matching("session_close_transport").map((call) => call.args.sessionId)).toEqual([second.sessionId]);
  expect(within(before[0]!.pane).getByRole("alert")).toBeTruthy();
  expect(within(before[2]!.pane).getByRole("alert")).toBeTruthy();
  expect(before[0]!.terminal.findNext("first retained output")).toBe(true);
  await userEvent.click(within(before[0]!.pane).getByRole("button", { name: "Close session" }));
  await waitFor(() => expect(panes(view.container)).toHaveLength(1));
  expect(panes(view.container)[0]!.terminal).toBe(before[2]!.terminal);
  expect(f.matching("session_save_output").at(-1)!.args.sessionId).toBe(first.sessionId);
  const saves = f.matching("session_save_output").length;
  await userEvent.click(within(before[2]!.pane).getByRole("button", { name: "Close without saving" }));
  await waitFor(() => expect(panes(view.container)).toHaveLength(0));
  expect(f.matching("session_save_output")).toHaveLength(saves);
  expect(screen.getByRole("tab", { name: "Hosts" }).getAttribute("aria-selected")).toBe("true");
  expect(f.matching("session_close_transport").map((call) => call.args.sessionId)).toEqual([
    second.sessionId,
    first.sessionId,
    third.sessionId,
  ]);
  expect(f.connections).toHaveLength(3);
});

it("targets snippets at the selected ordinary pane without broadcasting to its sibling", async () => {
  const f = fixture();
  const view = shell();
  await userEvent.click(screen.getByRole("button", { name: "Start first" }));
  const first = await connect(f, 0);
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  expect(screen.getAllByRole("button", { name: "Snippets" })).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
  await userEvent.click(await screen.findByRole("button", { name: "Use snippet" }));
  await userEvent.click(screen.getByRole("button", { name: "Review command" }));
  await userEvent.click(await screen.findByRole("button", { name: "Send command" }));
  expect(f.matching("session_input").at(-1)!.args).toEqual({
    sessionId: second.sessionId,
    transportId: second.transportId,
    data: Array.from(new TextEncoder().encode("printf pane-marker\r")),
  });
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: "Snippets" })));
  await focusPane("Previous pane", panes(view.container)[0]!.terminal);
  await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
  await userEvent.click(await screen.findByRole("button", { name: "Use snippet" }));
  await userEvent.click(screen.getByRole("button", { name: "Review command" }));
  await userEvent.click(await screen.findByRole("button", { name: "Send command" }));
  expect(f.matching("session_input")).toHaveLength(2);
  expect(f.matching("session_input").at(-1)!.args).toEqual({
    sessionId: first.sessionId,
    transportId: first.transportId,
    data: Array.from(new TextEncoder().encode("printf pane-marker\r")),
  });
  screen.getByRole("button", { name: "Return to terminal" }).focus();
  await userEvent.keyboard("{Enter}");
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[0]!.terminal));
  expect(f.matching("session_input")).toHaveLength(2);
});

async function snippetPanes(profiles = false) {
  const f = fixture();
  const view = shell("en", profiles);
  await userEvent.click(await screen.findByRole("button", { name: "Start first" }));
  const first = await connect(f, 0);
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  const second = await connect(f, 1);
  await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
  await userEvent.click(screen.getByRole("button", { name: "Start second" }));
  const third = await connect(f, 2);
  await userEvent.click(screen.getByRole("tab", { name: /^First host/ }));
  return { f, view, first, second, third };
}

async function selectAllSnippetTargets() {
  await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
  await userEvent.click(await screen.findByRole("button", { name: "Use snippet" }));
  for (const checkbox of screen.getAllByRole("checkbox")) {
    if (!(checkbox as HTMLInputElement).checked) await userEvent.click(checkbox);
  }
  await userEvent.click(screen.getByRole("button", { name: "Review command" }));
  return screen.findByRole("button", { name: "Send to selected terminals" });
}

it("selects ready same-Login sibling panes and another tab without opening connections or saved output", async () => {
  const { f, view, first, second, third } = await snippetPanes();
  for (const connection of [first, second, third]) {
    const host = connection.profileId === "login-first" ? "First host" : "Second host";
    await connection.prepare({
      kind: "progress",
      phase: "authenticating",
      context: {
        source: null,
        terminalProfile: null,
        profileId: connection.profileId,
        hostId: `host-${connection.profileId}`,
        host,
        login: "ops",
        username: "operator",
        address: "shell.example.test",
        port: 22,
        position: 1,
        total: 1,
        target: true,
      },
    });
    await connection.ready();
  }
  await userEvent.click(screen.getByRole("tab", { name: /^Second host/ }));
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  await connect(f, 3, false);
  await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
  await userEvent.click(screen.getByRole("button", { name: "View saved output" }));
  await userEvent.click(screen.getByRole("tab", { name: /^First host/ }));
  await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
  await userEvent.click(await screen.findByRole("button", { name: "Use snippet" }));
  const checkboxes = screen.getAllByRole("checkbox") as HTMLInputElement[];
  expect(checkboxes).toHaveLength(3);
  expect(checkboxes.map((checkbox) => checkbox.checked)).toEqual([false, true, false]);
  expect(checkboxes.map((checkbox) => checkbox.labels?.[0]?.textContent)).toEqual([
    "First host · opsTab 1 · Pane 1",
    "First host · opsTab 1 · Pane 2",
    "Second host · opsTab 2 · Pane 1",
  ]);
  await userEvent.click(checkboxes[0]!);
  await userEvent.click(checkboxes[2]!);
  await userEvent.click(screen.getByRole("button", { name: "Review command" }));
  const preview = screen.getByRole("list", { name: "Confirmed target terminals" });
  expect(
    within(preview)
      .getAllByRole("listitem")
      .map((row) => row.textContent),
  ).toEqual(["First host · opsTab 1 · Pane 1", "First host · opsTab 1 · Pane 2", "Second host · opsTab 2 · Pane 1"]);
  expect(screen.getByLabelText("Complete command to send").textContent).toBe("printf pane-marker");
  const send = screen.getByRole("button", { name: "Send to selected terminals" });
  await act(async () => {
    send.click();
    send.click();
  });
  await waitFor(() => expect(f.matching("session_input")).toHaveLength(3));
  expect(f.matching("session_input").map((call) => call.args)).toEqual(
    [first, second, third].map(({ sessionId, transportId }) => ({
      sessionId,
      transportId,
      data: Array.from(new TextEncoder().encode("printf pane-marker\r")),
    })),
  );
  expect(screen.getAllByText("Sent to terminal")).toHaveLength(3);
  expect(f.matching("session_reserve_transport")).toHaveLength(4);
  expect(f.matching("session_connect")).toHaveLength(4);
  expect(f.matching("session_stop_reconnecting")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
  expect(f.matching("workspaces_open")).toHaveLength(0);
  await userEvent.click(screen.getByRole("button", { name: "Return to terminal" }));
  await waitFor(() => expect(document.activeElement).toBe(panes(view.container)[1]!.terminal));
  expect(f.matching("session_input")).toHaveLength(3);
});

it("does not redirect a reviewed pane to its replacement transport and continues confirmed peers", async () => {
  const { f, first, second, third } = await snippetPanes();
  const send = await selectAllSnippetTargets();
  const replacement = crypto.randomUUID();
  await first.emit({ kind: "starting", transportId: replacement, automatic: true });
  await first.emit({ kind: "ready", transportId: replacement, historyId: crypto.randomUUID() });
  await userEvent.click(send);
  await waitFor(() => expect(f.matching("session_input")).toHaveLength(2));
  expect(f.matching("session_input").map((call) => [call.args.sessionId, call.args.transportId])).toEqual([
    [second.sessionId, second.transportId],
    [third.sessionId, third.transportId],
  ]);
  const rows = within(screen.getByRole("list", { name: "Per-terminal send results" })).getAllByRole("listitem");
  expect(within(rows[0]!).getByText("Not sent. This connection is no longer ready.")).toBeTruthy();
  expect(within(rows[1]!).getByText("Sent to terminal")).toBeTruthy();
  expect(within(rows[2]!).getByText("Sent to terminal")).toBeTruthy();
  expect(f.matching("session_reserve_transport")).toHaveLength(3);
  expect(f.matching("session_stop_reconnecting")).toHaveLength(0);
});

it.each(["tab", "source-transport", "source-pane", "dialog-close", "account"] as const)(
  "stops later sends and ignores late results after %s context changes",
  async (change) => {
    const { f, view, second } = await snippetPanes(true);
    const send = await selectAllSnippetTargets();
    const pending = deferred<null>();
    f.handlers.set("session_input", () => pending.promise);
    await userEvent.click(send);
    expect(f.matching("session_input")).toHaveLength(1);
    if (change === "tab") {
      fireEvent.click(screen.getByRole("tab", { name: "Hosts", hidden: true }));
    } else if (change === "source-transport") {
      const replacement = crypto.randomUUID();
      await second.emit({ kind: "starting", transportId: replacement, automatic: true });
      await second.emit({ kind: "ready", transportId: replacement, historyId: crypto.randomUUID() });
    } else if (change === "dialog-close") {
      await userEvent.click(screen.getByRole("button", { name: "Close snippets" }));
    } else if (change === "source-pane") {
      fireEvent.click(
        within(panes(view.container)[1]!.pane).getByRole("button", { name: "Close session", hidden: true }),
      );
    } else {
      await act(async () => {
        await emit("profile-changed", {
          snapshot: { generation: "2", selected: "another-account", accounts: [], retainedProfile: false },
        });
      });
    }
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    if (change === "tab") await userEvent.click(screen.getByRole("tab", { name: /^First host/ }));
    if (change !== "account") {
      await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
      await screen.findByRole("button", { name: "Use snippet" });
    }
    await act(async () => pending.resolve(null));
    expect(f.matching("session_input")).toHaveLength(1);
    expect(screen.queryByRole("list", { name: "Per-terminal send results" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Send to selected terminals" })).toBeNull();
  },
);

it("offers the connection palette from empty Workspaces without opening a connection", async () => {
  const f = fixture();
  f.handlers.set("inventory_hosts", () => []);
  shell();
  const opener = screen.getByRole("button", { name: "Workspaces" });
  await userEvent.click(opener);
  const dialog = await screen.findByRole("dialog", { name: "Workspaces" });
  await userEvent.click(await within(dialog).findByRole("button", { name: "Find or connect" }));
  const search = await screen.findByRole("searchbox", { name: "Search terminals and hosts" });
  await waitFor(() => expect(document.activeElement).toBe(search));
  expect(screen.queryByRole("dialog", { name: "Workspaces" })).toBeNull();
  expect(f.connections).toHaveLength(0);
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(opener));
});

it("updates the open workspace list in place when another window saves a layout", async () => {
  const f = fixture();
  shell();
  await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
  await screen.findByText("No saved workspaces");
  f.handlers.set("workspaces_list", () => [
    { id: "deployment", name: "Deployment", tabCount: 1, forwardCount: 0, issue: null },
  ]);
  await act(async () => {
    await emit("store-changed", { recordType: "workspace", ids: ["deployment"] });
  });
  await screen.findByText("Deployment");
  expect(screen.queryByText("No saved workspaces")).toBeNull();
  expect(screen.queryByRole("button", { name: "Refresh workspaces" })).toBeNull();
  expect(f.connections).toHaveLength(0);
});

it("saves complete active and inactive trees and focus, then explicitly opens them into fresh ordinary sessions", async () => {
  const f = fixture();
  const app = shell();
  await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
  await screen.findByText(/No saved workspaces/);
  expect(f.connections).toHaveLength(0);
  await userEvent.keyboard("{Escape}");
  await userEvent.click(screen.getByRole("button", { name: "Start first" }));
  await connect(f, 0);
  await userEvent.click(screen.getByRole("button", { name: "Split right" }));
  await connect(f, 1);
  await userEvent.click(screen.getAllByRole("button", { name: "Split below" })[1]!);
  await connect(f, 2);
  await focusPane("Previous pane", panes(app.container)[1]!.terminal);
  await userEvent.click(screen.getByRole("tab", { name: "Hosts" }));
  await userEvent.click(screen.getByRole("button", { name: "Start second" }));
  await connect(f, 3);
  await userEvent.click(screen.getByRole("button", { name: "Split below" }));
  await connect(f, 4);
  await focusPane("Previous pane", panes(app.container)[3]!.terminal);
  await userEvent.click(screen.getByRole("tab", { name: /^First host/ }));
  await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
  await screen.findByRole("textbox", { name: "Workspace name" });
  await userEvent.type(screen.getByRole("textbox", { name: "Workspace name" }), "Operations");
  await userEvent.click(screen.getByRole("button", { name: "Save workspace" }));
  await screen.findByText("Operations");
  const firstLeaf = { kind: "terminal", profileId: "login-first", files: { kind: "closed" } };
  const secondLeaf = { kind: "terminal", profileId: "login-second", files: { kind: "closed" } };
  expect(f.matching("workspaces_create")[0]!.args.input).toEqual({
    name: "Operations",
    forwards: [],
    tabs: [
      {
        tree: {
          kind: "split",
          direction: "horizontal",
          first: firstLeaf,
          second: { kind: "split", direction: "vertical", first: firstLeaf, second: firstLeaf },
        },
        focused: 1,
      },
      { tree: { kind: "split", direction: "vertical", first: secondLeaf, second: secondLeaf }, focused: 0 },
    ],
    active: 0,
  });
  expect(f.matching("workspaces_open")).toHaveLength(0);
  await act(async () => app.unmount());
  const reopened = shell();
  await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
  await screen.findByText("Operations");
  expect(f.connections).toHaveLength(5);
  expect(panes(reopened.container)).toHaveLength(0);
  await userEvent.keyboard("{Escape}");
  await userEvent.click(screen.getByRole("button", { name: "Start second" }));
  const existing = await connect(f, 5);
  const original = panes(reopened.container)[0]!.terminal;
  await existing.output("existing retained output\r\n");
  const ids = Array.from({ length: 5 }, () => crypto.randomUUID());
  const restored = (index: number, profileId: string, label: string) => ({
    kind: "terminal",
    terminal: { sessionId: ids[index]!, profileId, label, files: null },
  });
  f.openWith({
    forwards: [],
    tabs: [
      {
        tree: {
          kind: "split",
          direction: "horizontal",
          first: restored(0, "login-first", "Restored first"),
          second: {
            kind: "split",
            direction: "vertical",
            first: restored(1, "login-first", "Restored second"),
            second: restored(2, "login-first", "Restored third"),
          },
        },
        focusedSessionId: ids[1],
      },
      {
        tree: {
          kind: "split",
          direction: "vertical",
          first: restored(3, "login-second", "Restored fourth"),
          second: restored(4, "login-second", "Restored fifth"),
        },
        focusedSessionId: ids[3],
      },
    ],
    active: 0,
  });
  await userEvent.click(screen.getByRole("button", { name: "Workspaces" }));
  await userEvent.click(await screen.findByRole("button", { name: "Open workspace" }));
  await waitFor(() => expect(f.connections).toHaveLength(11));
  for (let index = 6; index < 11; index++) await connect(f, index);
  expect(f.connections.slice(6).map((connection) => connection.sessionId)).toEqual(ids);
  expect(
    f
      .matching("session_connect")
      .slice(6)
      .map((call) => call.args),
  ).toEqual(
    ids.map((sessionId, index) =>
      expect.objectContaining({
        sessionId,
        target: { kind: "personal", profileId: index < 3 ? "login-first" : "login-second" },
        pty: true,
        command: null,
      }),
    ),
  );
  expect(panes(reopened.container)[0]!.terminal).toBe(original);
  expect(original.findNext("existing retained output")).toBe(true);
  expect(screen.getByRole("tab", { name: /^Restored first/ }).getAttribute("aria-selected")).toBe("true");
  const restoredPanes = panes(reopened.container).slice(1);
  expect(restoredPanes[0]!.pane.style.width).toBe("50%");
  expect(restoredPanes[1]!.pane.style.height).toBe("50%");
  expect(restoredPanes[2]!.pane.style.top).toBe("50%");
  expect(within(restoredPanes[1]!.pane).getByRole("button", { name: "Snippets" })).toBeTruthy();
  await userEvent.click(screen.getByRole("tab", { name: /^Restored fourth/ }));
  await waitFor(() => expect(document.activeElement).toBe(restoredPanes[3]!.terminal));
  await userEvent.click(screen.getByRole("tab", { name: /^Restored first/ }));
  await waitFor(() => expect(document.activeElement).toBe(restoredPanes[1]!.terminal));
  expect(f.matching("session_input")).toHaveLength(0);
  expect(f.matching("session_stop_reconnecting")).toHaveLength(0);
  expect(
    f.matching("session_close_transport").filter((call) => call.args.sessionId === existing.sessionId),
  ).toHaveLength(0);
}, 15_000);

it.each(["en", "zh-Hans"] as const)(
  "refuses splitting offline output and saving the whole tab set in %s",
  async (locale) => {
    const f = fixture();
    const view = shell(locale);
    await userEvent.click(screen.getByRole("button", { name: "Start first" }));
    await connect(f, 0);
    await userEvent.click(screen.getByRole("tab", { name: locale === "en" ? "Hosts" : "主机" }));
    await userEvent.click(screen.getByRole("button", { name: "View saved output" }));
    const offline = panes(view.container)[1]!.terminal;
    await waitFor(() => expect(offline.findNext("offline output")).toBe(true));
    const right = screen.getByRole("button", { name: locale === "en" ? "Split right" : "向右分屏" });
    const below = screen.getByRole("button", { name: locale === "en" ? "Split below" : "向下分屏" });
    expect((right as HTMLButtonElement).disabled).toBe(true);
    expect((below as HTMLButtonElement).disabled).toBe(true);
    await userEvent.click(right);
    await userEvent.click(below);
    expect(f.connections).toHaveLength(1);
    expect(f.matching("session_reserve_transport")).toHaveLength(1);
    await userEvent.click(screen.getByRole("button", { name: locale === "en" ? "Workspaces" : "工作区" }));
    const save = await screen.findByRole("button", { name: locale === "en" ? "Save workspace" : "保存工作区" });
    expect((save as HTMLButtonElement).disabled).toBe(true);
    await userEvent.click(save);
    expect(f.matching("workspaces_create")).toHaveLength(0);
    expect(f.matching("workspaces_open")).toHaveLength(0);
    expect(panes(view.container)[1]!.terminal).toBe(offline);
  },
);
