// SPDX-License-Identifier: Apache-2.0
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { emit } from "@tauri-apps/api/event";
import type { Channel } from "@tauri-apps/api/core";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode, type ComponentProps } from "react";
import { AppearanceProvider, ContextMenuProvider } from "@scoplen/ui";
import { I18nProvider } from "../src/i18n";
import { TerminalColorsProvider } from "../src/terminal-colors";
import { SessionTerminal } from "../src/session";
import type {
  PreparationEvent,
  PreparationContext,
  SessionEvent,
  SessionTransferQueueSnapshot,
  SessionTransferItem,
  SessionTarget,
  SessionForwardSnapshot,
  ForwardSnapshot,
} from "../src/ipc/bindings";
import { ForwardsContext, type ForwardController } from "../src/use-forwards";
import type { ScoplenTerminalElement } from "@scoplen/terminal";
import { TerminalBackpressureError, TerminalSnapshotSizeError } from "@scoplen/terminal";
import { en } from "../src/messages/en";
import { zhHans } from "../src/messages/zh-Hans";
import { AccountProfilesBoundary } from "../src/account-profiles";

afterEach(() => {
  cleanup();
  clearMocks();
  vi.unstubAllGlobals();
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

function fixture() {
  const calls: Array<{ command: string; args: Record<string, unknown> }> = [];
  let transferState: Partial<SessionTransferQueueSnapshot> = {};
  const connections: Array<{
    sessionId: string;
    messages: Channel<SessionEvent | ArrayBuffer>;
    finish: ReturnType<typeof deferred<null>>;
  }> = [];
  const pending = new Map<string, Array<ReturnType<typeof deferred<unknown>>>>();
  const delay = (command: string) => {
    const reply = deferred<unknown>();
    pending.set(command, [...(pending.get(command) ?? []), reply]);
    return reply;
  };
  mockIPC(
    (command, args) => {
      const payload = (args ?? {}) as Record<string, unknown>;
      calls.push({ command, args: payload });
      if (command === "session_connect") {
        const finish = deferred<null>();
        connections.push({ ...(payload as unknown as (typeof connections)[number]), finish });
        return finish.promise;
      }
      if (command === "session_transfer_queue")
        return (
          pending.get(command)?.shift()?.promise ?? {
            sessionId: payload.sessionId,
            queueId: "queue-1",
            revision: "1",
            capacity: 16,
            outstanding: 0,
            pickerBusy: false,
            blocksFileOperations: false,
            items: [],
            recent: [],
            ...transferState,
          }
        );
      if (command === "terminal_profiles_list")
        return (
          pending.get(command)?.shift()?.promise ?? {
            defaultProfile: {
              fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace",
              fontSize: 14,
              cursorStyle: "block",
              cursorBlink: true,
              scrollback: 2000,
              colors: null,
              visualBell: false,
            },
            named: [],
          }
        );
      if (command === "session_forward_list") return pending.get(command)?.shift()?.promise ?? [];
      return pending.get(command)?.shift()?.promise ?? null;
    },
    { shouldMockEvents: true },
  );
  return {
    connections,
    delay,
    setQueue: (state: Partial<SessionTransferQueueSnapshot>) => {
      transferState = state;
    },
    matching: (command: string) => calls.filter((c) => c.command === command),
  };
}

function sessionView(
  locale: "en" | "zh-Hans" = "en",
  active = true,
  onClose = vi.fn(),
  onStateChange = vi.fn(),
  options: Partial<ComponentProps<typeof SessionTerminal>> = {},
) {
  return (
    <AppearanceProvider>
      <TerminalColorsProvider>
        <I18nProvider locale={locale}>
          <SessionTerminal
            target={{ kind: "personal", profileId: "profile-1" }}
            label="Silent server"
            active={active}
            onClose={onClose}
            onStateChange={onStateChange}
            {...options}
          />
        </I18nProvider>
      </TerminalColorsProvider>
    </AppearanceProvider>
  );
}

async function connect(f: ReturnType<typeof fixture>, index = 0) {
  await waitFor(() => expect(f.connections).toHaveLength(index + 1));
  const connection = f.connections[index]!;
  const channel = connection.messages;
  const start = async (automatic = false) => {
    const transportId = crypto.randomUUID();
    await act(() => channel.onmessage({ kind: "starting", transportId, automatic }));
    return {
      transportId,
      ready: () => act(() => channel.onmessage({ kind: "ready", transportId, historyId: crypto.randomUUID() })),
      prepare: (event: PreparationEvent) => act(() => channel.onmessage({ kind: "preparation", transportId, event })),
      output: (text: string) => act(() => channel.onmessage(outputFrame(transportId, text))),
    };
  };
  return {
    ...connection,
    start,
    emit: (event: SessionEvent) => act(() => channel.onmessage(event)),
    ...(await start()),
  };
}

it("keeps the same transport across blur, a hidden window and background output", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.ready();
  const visibility = vi.spyOn(document, "visibilityState", "get");
  const hidden = vi.spyOn(document, "hidden", "get");
  try {
    fireEvent(window, new Event("blur"));
    visibility.mockReturnValue("hidden");
    hidden.mockReturnValue(true);
    fireEvent(document, new Event("visibilitychange"));
    view.rerender(sessionView("en", false));
    await c.output("still running\r\n");
    view.rerender(sessionView());
    visibility.mockReturnValue("visible");
    hidden.mockReturnValue(false);
    fireEvent(document, new Event("visibilitychange"));
    fireEvent(window, new Event("focus"));
    const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
    await terminal.send(new TextEncoder().encode("uptime\r"));
    expect(f.connections).toHaveLength(1);
    expect(f.matching("session_close_transport")).toHaveLength(0);
    expect(f.matching("session_fail_transport")).toHaveLength(0);
    expect(f.matching("session_input").at(-1)?.args.transportId).toBe(c.transportId);
  } finally {
    visibility.mockRestore();
    hidden.mockRestore();
  }
});

function withMenu(options: Partial<ComponentProps<typeof SessionTerminal>> = {}) {
  return (
    <ContextMenuProvider editLabels={{ cut: "Cut", copy: "Copy", paste: "Paste", selectAll: "Select all" }}>
      {sessionView("en", true, vi.fn(), vi.fn(), options)}
    </ContextMenuProvider>
  );
}

it("only samples the selected transport on request and stops on replacement, including after a failure", async () => {
  const f = fixture();
  const user = userEvent.setup();
  render(withMenu());
  const c = await connect(f);
  await c.ready();
  await user.click(screen.getByRole("button", { name: en["session.actions"] }));
  expect(f.matching("session_host_sample")).toHaveLength(0);
  const failed = f.delay("session_host_sample");
  await user.click(await screen.findByRole("menuitem", { name: en["session.monitor.title"] }));
  await waitFor(() => expect(f.matching("session_host_sample")).toHaveLength(1));
  expect(f.matching("session_host_sample")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
  });
  await act(() => failed.resolve({ cpuTotal: null }));
  expect(await screen.findByText(en["session.monitor.failed"])).toBeTruthy();
  expect(f.matching("session_close_transport")).toHaveLength(0);
  expect(f.matching("session_input")).toHaveLength(0);
  const pending = f.delay("session_host_sample");
  await user.click(screen.getByRole("button", { name: en["session.monitor.retry"] }));
  await waitFor(() => expect(f.matching("session_host_sample")).toHaveLength(2));
  const next = await c.start(true);
  await next.ready();
  await act(() => pending.resolve(null));
  expect(screen.queryByRole("dialog", { name: en["session.monitor.title"] })).toBeNull();
  expect(f.matching("session_host_sample")).toHaveLength(2);
});

it("signals new output just once per hidden period, including after a visible unfocused split", async () => {
  const f = fixture();
  const notify = vi.fn();
  const hidden = () => sessionView("en", false, vi.fn(), vi.fn(), { onBackgroundOutput: notify });
  const view = render(hidden());
  const c = await connect(f);
  await c.ready();
  await c.output("first");
  await c.output("second");
  expect(notify).toHaveBeenCalledTimes(1);
  view.rerender(sessionView("en", false));
  await c.output("visible");
  expect(notify).toHaveBeenCalledTimes(1);
  view.rerender(hidden());
  await c.output("third");
  expect(notify).toHaveBeenCalledTimes(2);
});

it("keeps only explicitly queued commands in this transport's history and reviews before replay", async () => {
  const f = fixture();
  const user = userEvent.setup();
  const view = render(sessionView());
  const c = await connect(f);
  await c.ready();
  const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
  await terminal.send(new TextEncoder().encode("private input with spaces\r"));
  const history = () => screen.queryByRole("button", { name: en["session.history.title"] });
  expect(history()).toBeNull();
  await user.click(screen.getByRole("button", { name: en["session.batch.title"] }));
  const command = screen.getByRole("textbox", { name: en["session.batch.command"] });
  await user.type(command, "uptime");
  await user.click(screen.getByRole("button", { name: en["session.batch.run"] }));
  expect(await screen.findByText(en["session.batch.status.sent"])).toBeTruthy();
  expect(f.matching("session_input").at(-1)?.args).toMatchObject({
    transportId: c.transportId,
    data: Array.from(new TextEncoder().encode("uptime\r")),
  });
  await user.click(screen.getByRole("button", { name: en["session.batch.cancel"] }));
  await user.click(history()!);
  expect(screen.getByText("uptime")).toBeTruthy();
  expect(screen.queryByText(/private input/)).toBeNull();
  await user.click(screen.getByRole("button", { name: en["session.history.run"] }));
  expect(screen.getByDisplayValue("uptime")).toBeTruthy();
  expect(f.matching("session_input")).toHaveLength(2);
  const next = await c.start(true);
  await next.ready();
  expect(history()).toBeNull();
  expect(screen.queryByDisplayValue("uptime")).toBeNull();
});

function outputFrame(transportId: string, text: string): ArrayBuffer {
  const data = new TextEncoder().encode(text);
  const bytes = new Uint8Array(16 + data.length);
  const uuid = transportId.replaceAll("-", "");
  for (let index = 0; index < 16; index++) bytes[index] = Number.parseInt(uuid.slice(index * 2, index * 2 + 2), 16);
  bytes.set(data, 16);
  return bytes.buffer;
}

function attachedEntry(transportId: string, overrides: Partial<SessionForwardSnapshot> = {}): SessionForwardSnapshot {
  return {
    forwardId: "forward-db",
    name: "Database tunnel",
    stopped: false,
    issue: null,
    run: {
      runId: "attached-db",
      attachment: { sessionId: "logical-terminal", transportId },
      configuration: {
        kind: "local",
        source: { kind: "saved", forwardId: "forward-db" },
        name: "Database tunnel",
        profileId: "profile-1",
        bindAddress: "127.0.0.1",
        bindPort: 5433,
        targetHost: "database.internal",
        targetPort: 5432,
        login: context(1),
      },
      phase: "listening",
      preparation: null,
      boundAddress: "127.0.0.1:5433",
      activeConnections: 0,
      uploadedBytes: "0",
      downloadedBytes: "0",
      rejectedConnections: "0",
      lastIssue: null,
      revision: "1",
    },
    ...overrides,
  };
}

it.each(["en", "zh-Hans"] as const)(
  "shows per-entry attachment results and stops a missing entry without changing the terminal in %s",
  async (locale) => {
    const f = fixture();
    const catalog = locale === "en" ? en : zhHans;
    const view = render(sessionView(locale, true, undefined, undefined, { sessionId: "logical-terminal" }));
    const c = await connect(f);
    const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    await c.ready();
    const entries = [
      attachedEntry(c.transportId),
      attachedEntry(c.transportId, { forwardId: "missing", name: null, run: null, issue: "notFound" }),
      attachedEntry(c.transportId, {
        forwardId: "invalid-remote",
        name: "Invalid remote tunnel",
        run: null,
        issue: "invalidConfiguration",
      }),
      attachedEntry(c.transportId, { forwardId: "occupied", name: "Occupied port", run: null, issue: "listenFailed" }),
      attachedEntry(c.transportId, {
        forwardId: "capacity",
        name: "Capacity tunnel",
        run: null,
        issue: "capacityReached",
      }),
    ];
    await c.emit({ kind: "forwards", transportId: c.transportId, entries });
    const list = screen.getByRole("list", { name: catalog["tunnels.attached.title"] });
    expect(within(list).getAllByRole("listitem")).toHaveLength(5);
    expect(within(list).getByText(catalog["tunnels.attached.issue.invalidConfiguration"])).toBeTruthy();
    expect(within(list).getByText(catalog["tunnels.attached.issue.listenFailed"])).toBeTruthy();
    expect(within(list).getByText(catalog["tunnels.attached.issue.capacityReached"])).toBeTruthy();
    const missing = within(list).getAllByRole("listitem")[1]!;
    expect(missing.textContent).toContain("missing");
    const stopped = f.delay("session_forward_list");
    await userEvent.click(within(missing).getByRole("button", { name: catalog["tunnels.stop"] }));
    expect(f.matching("session_forward_stop").at(-1)?.args).toMatchObject({
      sessionId: c.sessionId,
      transportId: c.transportId,
      forwardId: "missing",
    });
    await act(() =>
      stopped.resolve(entries.map((entry) => (entry.forwardId === "missing" ? { ...entry, stopped: true } : entry))),
    );
    expect(within(missing).getByText(catalog["tunnels.attached.stopped"])).toBeTruthy();
    expect(within(missing).getByRole("button").hasAttribute("disabled")).toBe(true);
    expect(view.container.querySelector("scoplen-terminal")).toBe(terminal);
    expect(f.connections).toHaveLength(1);
    expect(f.matching("session_close_transport")).toHaveLength(0);
    expect(f.matching("forward_stop")).toHaveLength(0);
    await terminal.send(new Uint8Array([112, 119, 100, 13]));
    expect(f.matching("session_input").at(-1)?.args.transportId).toBe(c.transportId);
  },
);

it.each(["en", "zh-Hans"] as const)(
  "shows the requested Remote listener and local target before and after Stop in %s",
  async (locale) => {
    const f = fixture();
    const catalog = locale === "en" ? en : zhHans;
    const view = render(sessionView(locale, true, undefined, undefined, { sessionId: "logical-terminal" }));
    const c = await connect(f);
    await c.ready();
    const entry = attachedEntry(c.transportId);
    const run = entry.run!;
    if (run.configuration.kind !== "local") throw new Error("expected TCP fixture");
    const remote = {
      ...run,
      configuration: { ...run.configuration, kind: "remote" as const, bindAddress: "::1", bindPort: 2345 },
    };
    await c.emit({ kind: "forwards", transportId: c.transportId, entries: [{ ...entry, run: remote }] });
    const list = screen.getByRole("list", { name: catalog["tunnels.attached.title"] });
    expect(within(list).getByText(catalog["tunnels.remoteListener"])).toBeTruthy();
    expect(within(list).getByText("[::1]:2345")).toBeTruthy();
    expect(within(list).queryByText(run.boundAddress!)).toBeNull();
    expect(within(list).getByText(catalog["tunnels.localTarget"])).toBeTruthy();
    expect(within(list).getByText("database.internal:5432")).toBeTruthy();
    expect(within(list).getByText(catalog["tunnels.remoteScope"])).toBeTruthy();
    expect(within(list).queryByText(catalog["tunnels.remoteNonLoopback"])).toBeNull();
    await c.emit({
      kind: "forwards",
      transportId: c.transportId,
      entries: [
        {
          ...entry,
          stopped: true,
          run: {
            ...remote,
            phase: "failed",
            lastIssue: "shutdownFailed",
          },
        },
      ],
    });
    expect(within(list).getByText("[::1]:2345")).toBeTruthy();
    expect(within(list).getByText(catalog["tunnels.attached.issue.remoteShutdownFailed"])).toBeTruthy();
    expect(within(list).getByText(catalog["tunnels.attached.stopped"])).toBeTruthy();
    expect(within(list).getByRole("button").hasAttribute("disabled")).toBe(true);
    expect(f.matching("session_close_transport")).toHaveLength(0);
    const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    await terminal.send(new Uint8Array([112, 119, 100, 13]));
    expect(f.matching("session_input").at(-1)?.args.transportId).toBe(c.transportId);
  },
);

it.each(["success", "failure"] as const)(
  "fences old attachment events, initial lists and Stop %s across replacement transports",
  async (result) => {
    const f = fixture();
    const view = render(sessionView());
    const c = await connect(f);
    const terminal = view.container.querySelector("scoplen-terminal");
    const initial = f.delay("session_forward_list");
    await c.ready();
    await c.emit({ kind: "forwards", transportId: c.transportId, entries: [attachedEntry(c.transportId)] });
    await act(() => initial.resolve([attachedEntry(c.transportId, { name: "Late initial list" })]));
    expect(screen.queryByText("Late initial list")).toBeNull();
    const stop = f.delay("session_forward_stop");
    await userEvent.click(
      within(screen.getByRole("list", { name: "Login tunnels" })).getByRole("button", { name: "Stop" }),
    );
    const replacement = await c.start(true);
    expect(screen.queryByRole("list", { name: "Login tunnels" })).toBeNull();
    const replacementList = f.delay("session_forward_list");
    await replacement.ready();
    await c.emit({
      kind: "forwards",
      transportId: replacement.transportId,
      entries: [attachedEntry(replacement.transportId, { name: "Replacement tunnel", stopped: true, run: null })],
    });
    await act(() =>
      replacementList.resolve([attachedEntry(replacement.transportId, { name: "Late replacement list" })]),
    );
    await c.emit({
      kind: "forwards",
      transportId: c.transportId,
      entries: [attachedEntry(c.transportId, { name: "Old event" })],
    });
    await act(() => (result === "success" ? stop.resolve(null) : stop.reject("unavailable")));
    expect(screen.getByText("Replacement tunnel")).toBeTruthy();
    expect(screen.getByText("Stopped for this terminal")).toBeTruthy();
    expect(screen.queryByText("Old event")).toBeNull();
    expect(screen.queryByText("Late replacement list")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(f.matching("session_forward_list")).toHaveLength(2);
    expect(view.container.querySelector("scoplen-terminal")).toBe(terminal);
    expect(f.connections).toHaveLength(1);
  },
);

it("uses newer global run revisions without replacing session entry ownership", async () => {
  const f = fixture();
  const entry = attachedEntry("transport-one");
  const run = {
    ...entry.run!,
    phase: "failed",
    lastIssue: "targetRejected",
    revision: "9007199254740993",
  } satisfies ForwardSnapshot;
  const runtime: ForwardController = {
    snapshots: [run],
    loading: false,
    issue: null,
    refresh: vi.fn(),
    start: vi.fn(),
    stop: vi.fn(),
    respond: vi.fn(),
  };
  render(<ForwardsContext.Provider value={runtime}>{sessionView()}</ForwardsContext.Provider>);
  const c = await connect(f);
  await c.ready();
  await c.emit({ kind: "forwards", transportId: c.transportId, entries: [entry] });
  const list = screen.getByRole("list", { name: "Login tunnels" });
  expect(within(list).getByText("Failed")).toBeTruthy();
  expect(within(list).getByText(en["tunnels.issue.targetRejected"])).toBeTruthy();
  expect(runtime.stop).not.toHaveBeenCalled();
});

it("discards an old transport's unresolved attachment list after reconnect", async () => {
  const f = fixture();
  render(sessionView());
  const c = await connect(f);
  const oldList = f.delay("session_forward_list");
  await c.ready();
  const replacement = await c.start(true);
  await replacement.ready();
  await c.emit({
    kind: "forwards",
    transportId: replacement.transportId,
    entries: [attachedEntry(replacement.transportId, { name: "Current connection tunnel" })],
  });
  await act(() => oldList.resolve([attachedEntry(c.transportId, { name: "Obsolete connection tunnel" })]));
  expect(screen.getByText("Current connection tunnel")).toBeTruthy();
  expect(screen.queryByText("Obsolete connection tunnel")).toBeNull();
  expect(f.connections).toHaveLength(1);
});

it("reports an attachment Stop refusal per entry and permits another explicit Stop without changing shell state", async () => {
  const f = fixture();
  render(sessionView());
  const c = await connect(f);
  await c.ready();
  await c.emit({
    kind: "forwards",
    transportId: c.transportId,
    entries: [attachedEntry(c.transportId, { run: null, issue: "listenFailed" })],
  });
  const refused = f.delay("session_forward_stop");
  const stop = within(screen.getByRole("list", { name: "Login tunnels" })).getByRole("button", { name: "Stop" });
  await userEvent.click(stop);
  await act(() => refused.reject("unavailable"));
  expect(screen.getByRole("alert").textContent).toBe(en["tunnels.attached.issue.unavailable"]);
  expect(stop.hasAttribute("disabled")).toBe(false);
  expect(screen.getByRole("status").textContent).toContain("Connected");
  const listed = f.delay("session_forward_list");
  await userEvent.click(stop);
  await act(() => listed.resolve([attachedEntry(c.transportId, { run: null, stopped: true })]));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(f.matching("session_forward_stop")).toHaveLength(2);
  expect(f.matching("session_retry_transport")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
});

it.each([
  ["en", "certificateRevoked", "teams.ssh.revoked"],
  ["en", "certificateQuotaExceeded", "teams.ssh.quotaExceeded"],
  ["zh-Hans", "certificateRevoked", "teams.ssh.revoked"],
  ["zh-Hans", "certificateQuotaExceeded", "teams.ssh.quotaExceeded"],
] as const)("localizes %s terminal refusal %s and waits for an explicit reconnect", async (locale, failure, key) => {
  const f = fixture();
  const catalog = locale === "en" ? en : zhHans;
  render(sessionView(locale));
  const c = await connect(f);
  await c.emit({
    kind: "failed",
    error: "backend fallback",
    exhausted: false,
    teamSshFailure: failure,
    teamSshPolicyDenial: null,
  });
  expect(screen.getByRole("alert").textContent).toContain(catalog[key]);
  expect(screen.queryByText("backend fallback")).toBeNull();
  expect(f.matching("session_retry_transport")).toHaveLength(0);
  expect(f.connections).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: catalog["session.reconnect"] }));
  expect(f.matching("session_retry_transport")).toHaveLength(1);
});

it("does not infer a definite certificate refusal from an untyped message", async () => {
  const f = fixture();
  render(sessionView());
  const c = await connect(f);
  await c.emit({
    kind: "failed",
    error: "certificate.revoked",
    exhausted: false,
    teamSshFailure: null,
    teamSshPolicyDenial: null,
  });
  expect(screen.getByRole("alert").textContent).toContain("certificate.revoked");
  expect(screen.queryByText(en["teams.ssh.revoked"])).toBeNull();
  expect(screen.queryByRole("button", { name: en["teams.requests.reviewAccess"] })).toBeNull();
  expect(f.matching("session_retry_transport")).toHaveLength(0);
});

it.each(["en", "zh-Hans"] as const)("localizes %s typed team policy denial without reconnecting", async (locale) => {
  const f = fixture();
  const catalog = locale === "en" ? en : zhHans;
  render(sessionView(locale));
  const c = await connect(f);
  await c.emit({
    kind: "failed",
    error: "backend fallback",
    exhausted: false,
    teamSshFailure: null,
    teamSshPolicyDenial: {
      source: { origin: "https://sync.example", accountId: "account", organizationId: "team", deviceId: "device" },
      hostId: "host",
      remoteUser: "deploy",
    },
  });
  expect(screen.getByRole("alert").textContent).toContain(catalog["teams.error.accessDenied"]);
  expect(screen.queryByText("backend fallback")).toBeNull();
  expect(f.matching("session_retry_transport")).toHaveLength(0);
  expect(f.connections).toHaveLength(1);
  expect(screen.getByRole("button", { name: catalog["teams.requests.reviewAccess"] })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: catalog["session.reconnect"] }));
  expect(screen.queryByRole("button", { name: catalog["teams.requests.reviewAccess"] })).toBeNull();
});

function interactive(
  promptId = "challenge-1",
  position = 2,
): Extract<PreparationEvent, { kind: "keyboardInteractive" }> {
  return {
    kind: "keyboardInteractive",
    context: context(position),
    promptId,
    name: "<script>server text</script>",
    instruction: "Server instructions",
    prompts: [
      { text: "Account", echo: true },
      { text: "Code", echo: false },
    ],
  };
}

it("uses an explicit Workspace runtime identity with the ordinary interactive shell and preparation path", async () => {
  const f = fixture();
  const identity = "0199a653-8392-7355-8b91-70ab85182e3a";
  render(sessionView("en", true, undefined, undefined, { sessionId: identity }));
  const c = await connect(f);
  expect(c.sessionId).toBe(identity);
  expect(f.matching("session_reserve_transport")[0]?.args.sessionId).toBe(identity);
  expect(f.matching("session_connect")[0]?.args).toMatchObject({
    sessionId: identity,
    target: { kind: "personal", profileId: "profile-1" },
    command: null,
    pty: true,
  });
  await c.prepare(interactive());
  expect(screen.getByRole("dialog", { name: "Answer this server's request" })).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(f.matching("session_respond").at(-1)?.args.sessionId).toBe(identity);
});

it("keeps the complete team source across IPC and requires a separate exact command approval", async () => {
  const f = fixture();
  const target: SessionTarget = {
    kind: "organization",
    profileId: "team-login",
    source: {
      origin: "https://team.example.test",
      accountId: "account-one",
      organizationId: "team-one",
      deviceId: "device-one",
    },
  };
  const view = render(sessionView("en", true, undefined, undefined, { target }));
  const connection = await connect(f);
  expect(f.matching("session_connect")[0]?.args.target).toEqual(target);
  await connection.prepare({
    kind: "commandExecution",
    context: { ...context(), source: target.source },
    promptId: "command-one",
    program: "<script>local-helper</script>",
    arguments: ["--host=team.example.test", ""],
  });
  const dialog = screen.getByRole("dialog", { name: "Run this local connection command?" });
  expect(within(dialog).getByText("https://team.example.test", { exact: false })).toBeTruthy();
  expect(within(dialog).getByText("<script>local-helper</script>")).toBeTruthy();
  expect(dialog.querySelector("script")).toBeNull();
  expect(f.matching("session_respond")).toHaveLength(0);
  view.rerender(
    sessionView("en", false, undefined, undefined, { target: { ...target, source: { ...target.source } } }),
  );
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(f.connections).toHaveLength(1);
  view.rerender(sessionView("en", true, undefined, undefined, { target }));
  await userEvent.click(screen.getByRole("button", { name: "Run and continue" }));
  expect(f.matching("session_respond").at(-1)?.args).toEqual({
    sessionId: connection.sessionId,
    transportId: connection.transportId,
    promptId: "command-one",
    intent: { kind: "acceptCommand" },
  });
});

it("reports the current target Login label without replacing its ordinary session for a label update", async () => {
  const f = fixture();
  const onLabelChange = vi.fn();
  const view = render(sessionView("en", true, undefined, undefined, { onLabelChange }));
  const c = await connect(f);
  await c.prepare(verified(1));
  expect(onLabelChange).not.toHaveBeenCalled();
  await c.prepare({ ...verified(3), context: { ...context(3), revision: "current-route" } });
  expect(onLabelChange).toHaveBeenLastCalledWith(
    "Host 3 · Login 3",
    "ops@jump3.example:2222",
    context(3).hostId,
    "current-route",
  );
  view.rerender(sessionView("en", true, undefined, undefined, { onLabelChange, label: "Host 3 · Login 3" }));
  expect(screen.getByRole("heading", { name: "Host 3 · Login 3" })).toBeTruthy();
  expect(f.matching("session_reserve_transport")).toHaveLength(1);
  expect(f.connections).toHaveLength(1);
  expect(f.matching("session_close_transport")).toHaveLength(0);
});

it("binds literal mixed-echo responses to the exact attempt and clears them before submission", async () => {
  const f = fixture();
  const pending = f.delay("session_respond");
  render(sessionView());
  const c = await connect(f);
  await c.prepare(interactive());
  const dialog = screen.getByRole("dialog", { name: "Answer this server's request" });
  expect(within(dialog).getByText("<script>server text</script>")).toBeTruthy();
  expect(dialog.querySelector("script")).toBeNull();
  expect(within(dialog).getByText("Host 2 · Login 2")).toBeTruthy();
  const account = within(dialog).getByLabelText("Account") as HTMLInputElement;
  const code = within(dialog).getByLabelText("Code") as HTMLInputElement;
  expect(account.type).toBe("text");
  expect(code.type).toBe("password");
  await waitFor(() => expect(document.activeElement).toBe(account));
  await userEvent.type(account, "visible-answer");
  await userEvent.click(within(dialog).getByRole("button", { name: "Continue" }));
  expect(account.value).toBe("");
  expect(code.value).toBe("");
  expect(f.matching("session_respond").at(-1)?.args).toEqual({
    sessionId: c.sessionId,
    transportId: c.transportId,
    promptId: "challenge-1",
    intent: { kind: "keyboardInteractive", answers: ["visible-answer", ""] },
  });
  await c.prepare({ ...interactive("challenge-2"), prompts: [] });
  await act(() => pending.resolve(null));
  expect(screen.getByRole("dialog")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Continue" }));
  expect(f.matching("session_respond").at(-1)?.args.intent).toEqual({ kind: "keyboardInteractive", answers: [] });
});

it("preserves both answers across unrelated renders and repeated transfer queue refreshes", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.prepare(interactive());
  const account = screen.getByLabelText("Account") as HTMLInputElement;
  const code = screen.getByLabelText("Code") as HTMLInputElement;
  await userEvent.type(account, "visible-answer");
  await userEvent.type(code, "one-time-answer");
  const expectAnswers = () => {
    expect(account.value).toBe("visible-answer");
    expect(code.value).toBe("one-time-answer");
  };
  for (const revision of ["2", "3", "4"]) {
    view.rerender(sessionView("en", true, undefined, undefined, { label: `Updated ${revision}` }));
    expectAnswers();
    const previousPolls = f.matching("session_transfer_queue").length;
    f.setQueue({ revision });
    await waitFor(() => expect(f.matching("session_transfer_queue").length).toBeGreaterThan(previousPolls));
    expectAnswers();
  }
  expect(f.matching("session_respond")).toHaveLength(0);
  view.unmount();
  expect(account.value).toBe("");
  expect(code.value).toBe("");
});

it("clears both echo policies on hide, replacement and cancellation, including Chinese controls", async () => {
  const f = fixture();
  const view = render(sessionView("zh-Hans"));
  const c = await connect(f);
  await c.prepare(interactive());
  const hiddenAccount = screen.getByLabelText("Account") as HTMLInputElement;
  const hiddenCode = screen.getByLabelText("Code") as HTMLInputElement;
  await userEvent.type(hiddenAccount, "discard-visible");
  await userEvent.type(hiddenCode, "discard-hidden");
  view.rerender(sessionView("zh-Hans", false));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(hiddenAccount.value).toBe("");
  expect(hiddenCode.value).toBe("");
  view.rerender(sessionView("zh-Hans"));
  const replacedAccount = screen.getByLabelText("Account") as HTMLInputElement;
  const replacedCode = screen.getByLabelText("Code") as HTMLInputElement;
  expect(replacedAccount.value).toBe("");
  expect(replacedCode.value).toBe("");
  await userEvent.type(replacedAccount, "replace-visible");
  await userEvent.type(replacedCode, "replace-hidden");
  await c.prepare({ ...interactive("new-round"), prompts: [] });
  expect(replacedAccount.value).toBe("");
  expect(replacedCode.value).toBe("");
  expect(screen.getByRole("dialog", { name: "回答服务器的请求" })).toBeTruthy();
  expect(screen.queryByLabelText("Code")).toBeNull();
  await c.prepare(interactive("cancel-round"));
  const cancelledAccount = screen.getByLabelText("Account") as HTMLInputElement;
  const cancelledCode = screen.getByLabelText("Code") as HTMLInputElement;
  await userEvent.type(cancelledAccount, "cancel-visible");
  await userEvent.type(cancelledCode, "cancel-hidden");
  await userEvent.click(within(screen.getByRole("dialog")).getByText("取消", { exact: true }));
  expect(cancelledAccount.value).toBe("");
  expect(cancelledCode.value).toBe("");
  expect(f.matching("session_stop_reconnecting")).toHaveLength(1);
  await c.prepare(interactive("late"));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(f.matching("session_respond")).toHaveLength(0);
});

function context(position = 1): PreparationContext {
  return {
    source: null,
    terminalProfile: null,
    profileId: `profile-${position}`,
    hostId: `host-${position}`,
    login: `Login ${position}`,
    host: `Host ${position}`,
    username: "ops",
    address: `jump${position}.example`,
    port: 2222,
    position,
    total: 3,
    target: position === 3,
  };
}
function trust(position = 1, changed = false): Extract<PreparationEvent, { kind: "trust" }> {
  return {
    kind: "trust",
    context: context(position),
    promptId: `trust-${position}`,
    hostKey: {
      algorithm: "ssh-ed25519",
      key: `public-${position}`,
      fingerprint: `SHA256:hop-${position}`,
      changed,
      review: null,
      previousSource: null,
    },
  };
}

function verified(position = 1, imported = false): Extract<PreparationEvent, { kind: "verified" }> {
  return {
    kind: "verified",
    context: context(position),
    algorithm: "ssh-ed25519",
    fingerprint: `SHA256:hop-${position}`,
    source: {
      deviceId: "other-device",
      deviceName: "Office Mac",
      acceptedAt: "1792800000000",
      imported,
      current: false,
    },
  };
}
function passphrase(position = 1, incorrect = false): PreparationEvent {
  return { kind: "passphrase", context: context(position), promptId: `pass-${position}-${incorrect}`, incorrect };
}

it("reserves once in StrictMode, routes input/resize to the exact attempt, and closes", async () => {
  const f = fixture();
  const close = vi.fn();
  const view = render(<StrictMode>{sessionView("en", true, close)}</StrictMode>);
  const c = await connect(f);
  const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
  await act(() => terminal.dispatchEvent(new CustomEvent("terminal-resize", { detail: { columns: 120, rows: 40 } })));
  expect(f.matching("session_resize")).toHaveLength(0);
  await c.ready();
  expect(screen.getByRole("status").textContent).toContain("Connected");
  await waitFor(() =>
    expect(f.matching("session_resize").at(-1)?.args).toMatchObject({
      sessionId: c.sessionId,
      transportId: c.transportId,
      columns: 120,
      rows: 40,
    }),
  );
  await terminal.send(new Uint8Array([108, 115, 13]));
  expect(f.matching("session_input").at(-1)?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    data: [108, 115, 13],
  });
  expect(f.connections).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Close session" }));
  expect(close).not.toHaveBeenCalled();
  expect(f.matching("session_stop_reconnecting")).toHaveLength(1);
  await c.emit({ kind: "closed" });
  await waitFor(() => expect(close).toHaveBeenCalledOnce());
  expect(f.matching("session_close_transport").at(-1)?.args.sessionId).toBe(c.sessionId);
});

it("opens Files only while connected and restores focus after closing its panel", async () => {
  const f = fixture();
  const listing = f.delay("session_list_files");
  render(sessionView());
  const c = await connect(f);
  expect(screen.queryByRole("button", { name: "Open files" })).toBeNull();
  await c.ready();
  const toggle = screen.getByRole("button", { name: "Open files" });
  await userEvent.click(toggle);
  expect(toggle.getAttribute("aria-pressed")).toBe("true");
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  expect(f.matching("session_list_files")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    path: [46],
  });
  await userEvent.click(
    within(screen.getByRole("region", { name: "Files" })).getByRole("button", { name: "Close files" }),
  );
  expect(document.activeElement).toBe(toggle);
  expect(toggle.getAttribute("aria-pressed")).toBe("false");
  expect(f.matching("session_cancel_file_operation")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    operationId: f.matching("session_list_files")[0]?.args.operationId,
  });
  await act(() => listing.resolve(null));
});

it("inserts one quoted home-relative SFTP word without submitting, remembering or redirecting it", async () => {
  const f = fixture();
  const listing = f.delay("session_list_files");
  render(withMenu());
  const c = await connect(f);
  await c.ready();
  await userEvent.click(screen.getByRole("button", { name: en["session.files.open"] }));
  const names = ["a b'$(date).txt", "line\nbreak"];
  await act(() =>
    listing.resolve({
      entries: names.map((name) => ({
        name,
        kind: "file",
        sizeBytes: "12",
        path: [...new TextEncoder().encode("./" + name)],
      })),
    }),
  );
  const actions = await screen.findAllByRole("button", { name: /^Path actions for/ });
  expect(actions).toHaveLength(1);
  await userEvent.click(actions[0]!);
  await userEvent.click(await screen.findByRole("menuitem", { name: en["session.files.insertHomePath"] }));
  expect(f.matching("session_input")).toHaveLength(1);
  expect(f.matching("session_input")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    data: [...new TextEncoder().encode("\"$HOME\"/'a b'\"'\"'$(date).txt'")],
  });
  expect(screen.queryByRole("button", { name: en["session.history.title"] })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: en["session.details.open"] }));
  const activity = within(screen.getByRole("region", { name: en["session.diagnostics.title"] }));
  const bytes = f.matching("session_input")[0]!.args.data as number[];
  expect(
    activity.getByText(
      new Intl.NumberFormat("en", { style: "unit", unit: "byte", unitDisplay: "narrow" }).format(bytes.length),
    ),
  ).toBeTruthy();
});

it("downloads the original selected path from the terminal preview through the same queue", async () => {
  const f = fixture();
  const preview = f.delay("session_preview_file");
  const download = f.delay("session_enqueue_download");
  const view = render(withMenu());
  const c = await connect(f);
  await c.ready();
  const terminal = view.container.querySelector("scoplen-terminal")!;
  const selected = "/tmp/qa/a.txt";
  act(() => terminal.dispatchEvent(new CustomEvent("terminal-selection", { detail: selected })));
  fireEvent.contextMenu(terminal);
  await userEvent.click(screen.getByRole("menuitem", { name: en["compare.previewSelection"] }));
  await act(() => preview.resolve({ text: "hello", sizeBytes: 5, comparisonPath: null }));
  await userEvent.click(await screen.findByRole("button", { name: "Download a.txt" }));
  expect(f.matching("session_enqueue_download")).toHaveLength(1);
  expect(f.matching("session_enqueue_download")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    remotePath: [...new TextEncoder().encode(selected)],
  });
  await act(() => download.resolve({ status: "cancelled" }));
});

it("only resolves a selected output path after an explicit action on its terminal", async () => {
  const f = fixture();
  const listing = f.delay("session_list_files");
  const view = render(
    <ContextMenuProvider editLabels={{ cut: "Cut", copy: "Copy", paste: "Paste", selectAll: "Select all" }}>
      {sessionView()}
    </ContextMenuProvider>,
  );
  const connection = await connect(f);
  await connection.ready();
  const terminal = view.container.querySelector("scoplen-terminal")!;
  const selected = "/tmp/qa/a.txt";
  await connection.output(selected);
  expect(f.matching("session_list_files")).toHaveLength(0);
  act(() => terminal.dispatchEvent(new CustomEvent("terminal-selection", { detail: selected })));
  expect(f.matching("session_list_files")).toHaveLength(0);
  fireEvent.contextMenu(terminal);
  await userEvent.click(screen.getByRole("menuitem", { name: en["session.path.locate"] }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  const bytes = (text: string) => [...new TextEncoder().encode(text)];
  expect(f.matching("session_list_files")[0]?.args).toMatchObject({
    sessionId: connection.sessionId,
    transportId: connection.transportId,
    path: bytes("/tmp/qa"),
  });
  await act(() =>
    listing.resolve({ entries: [{ name: "a.txt", kind: "file", path: bytes(selected), sizeBytes: "1" }] }),
  );
  const row = screen.getByText("a.txt").closest("li");
  expect(row?.getAttribute("aria-current")).toBe("true");
  expect(f.matching("session_connect")).toHaveLength(1);
  expect(f.matching("session_input")).toHaveLength(0);
});

it("restores Files only after the first transport is ready and does not replay it on reconnect", async () => {
  const f = fixture();
  const path = [46, 47, 255, 110];
  const changed = vi.fn();
  const listing = f.delay("session_list_files");
  render(
    sessionView("en", true, vi.fn(), vi.fn(), {
      initialFiles: { path, label: "./restored" },
      onFilesChange: changed,
    }),
  );
  const c = await connect(f);
  expect(f.matching("session_list_files")).toHaveLength(0);
  await c.ready();
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  expect(f.matching("session_list_files")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    path,
  });
  expect(changed).toHaveBeenCalledWith({ kind: "open", path });
  expect(f.matching("session_connect")).toHaveLength(1);
  expect(f.matching("session_input")).toHaveLength(0);
  await act(() => listing.resolve({ entries: [] }));
  await c.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Connection lost" });
  const next = await c.start(true);
  await next.ready();
  expect(screen.getByRole("button", { name: "Open files" }).getAttribute("aria-pressed")).toBe("false");
  expect(changed).toHaveBeenLastCalledWith({ kind: "closed" });
  expect(f.matching("session_list_files")).toHaveLength(1);
  const home = f.delay("session_list_files");
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(2));
  expect(f.matching("session_list_files")[1]?.args).toMatchObject({ transportId: next.transportId, path: [46] });
  await act(() => home.resolve({ entries: [] }));
});

it("starts Files at home on a replacement transport and ignores old directory results", async () => {
  const f = fixture();
  const home = f.delay("session_list_files");
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  const logs = [46, 47, 108, 111, 103, 115];
  await act(() => home.resolve({ entries: [{ name: "logs", path: logs, kind: "directory", sizeBytes: null }] }));

  const oldDirectory = f.delay("session_list_files");
  await userEvent.click(await screen.findByRole("button", { name: "logs" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(2));
  expect(f.matching("session_list_files")[1]?.args.path).toEqual(logs);
  await connection.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  const replacement = await connection.start(true);
  await replacement.ready();
  expect(screen.getByRole("button", { name: "Open files" }).getAttribute("aria-pressed")).toBe("false");

  const newHome = f.delay("session_list_files");
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(3));
  expect(f.matching("session_list_files")[2]?.args).toMatchObject({ transportId: replacement.transportId, path: [46] });
  await act(() =>
    newHome.resolve({ entries: [{ name: "fresh.bin", path: [46, 47, 102], kind: "file", sizeBytes: "1" }] }),
  );
  await act(() =>
    oldDirectory.resolve({ entries: [{ name: "old.bin", path: [46, 47, 111], kind: "file", sizeBytes: "1" }] }),
  );
  expect(screen.getByRole("button", { name: "Download fresh.bin" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Download old.bin" })).toBeNull();
});

it("shows a boundary between the old output and a replacement shell", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.ready();
  await c.output("original output");
  await c.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  expect(screen.getByText(/Last output received/)).toBeTruthy();
  const next = await c.start(true);
  await next.ready();
  await c.output("stale output");
  await next.output("new prompt");
  const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
  const output = new TextDecoder().decode(terminal.getOutput());
  expect(output).toMatch(/original output[\s\S]*── New remote shell ──\r\nnew prompt$/);
  expect(output).not.toContain("stale output");
  expect(f.matching("session_input")).toHaveLength(0);
});

it("retains a Rust-owned transfer when Files hides and a transport is replaced", async () => {
  const f = fixture();
  const oldHome = f.delay("session_list_files");
  const upload = f.delay("session_enqueue_upload");
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  await act(() => oldHome.resolve({ entries: [] }));
  await userEvent.click(screen.getByRole("button", { name: "Upload file" }));
  expect(f.matching("session_enqueue_upload")[0]?.args).toMatchObject({
    transportId: connection.transportId,
    directoryPath: [46],
    locale: "en",
  });
  await act(() =>
    upload.resolve({ status: "queued", queueId: "queue-1", itemId: "item-1", executionId: "execution-1" }),
  );
  await userEvent.click(
    within(screen.getByRole("region", { name: "Files" })).getByRole("button", { name: "Close files" }),
  );
  expect(f.matching("session_cancel_transfer")).toHaveLength(0);
  f.setQueue({ revision: "2", outstanding: 1, items: [unknownTransfer(connection.transportId)] });
  expect((await screen.findByRole("alert")).textContent).toContain("A transfer result is unknown");
  await connection.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  const replacement = await connection.start(true);
  await replacement.ready();
  const home = f.delay("session_list_files");
  await userEvent.click(screen.getByRole("button", { name: "Review transfers" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(2));
  await act(() => home.resolve({ entries: [] }));
  expect(screen.getByText("Save result unknown")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Dismiss unknown-result reminder for backup.bin" }));
  expect(f.matching("session_acknowledge_transfer")[0]?.args).toMatchObject({
    sessionId: connection.sessionId,
    queueId: "queue-1",
    itemId: "item-1",
    executionId: "execution-1",
  });
  expect(screen.queryByText("Saved")).toBeNull();
  expect(f.matching("session_enqueue_upload")).toHaveLength(1);
  expect(f.matching("session_cancel_transfer")).toHaveLength(0);
});

it("keeps an uncertain remote deletion visible after Files closes without replaying it", async () => {
  const f = fixture();
  const listing = f.delay("session_list_files");
  const deletion = f.delay("session_delete_remote_entry");
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  const remotePath = [46, 47, 255, 46, 98, 105, 110];
  await act(() => listing.resolve({ entries: [{ name: "raw.bin", path: remotePath, kind: "file", sizeBytes: "4" }] }));
  await userEvent.click(screen.getByRole("button", { name: "Delete raw.bin" }));
  await waitFor(() => expect(f.matching("session_delete_remote_entry")).toHaveLength(1));
  expect(f.matching("session_delete_remote_entry")[0]?.args).toMatchObject({
    sessionId: connection.sessionId,
    transportId: connection.transportId,
    directoryPath: [46],
    entryPath: remotePath,
    locale: "en",
  });
  await userEvent.click(
    within(screen.getByRole("region", { name: "Files" })).getByRole("button", { name: "Close files" }),
  );
  await act(() => deletion.resolve({ status: "unknown", message: null }));
  expect(screen.getByRole("alert").textContent).toContain("remote file operations have an unknown result");
  expect(f.matching("session_delete_remote_entry")).toHaveLength(1);
  await userEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByRole("alert")).toBeNull();
});

it("allows retained unknown download results to be reviewed after the connection ends", async () => {
  const f = fixture();
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  f.setQueue({ revision: "2", outstanding: 1, items: [unknownTransfer(connection.transportId, "download")] });
  await screen.findByRole("button", { name: "Review transfers" });
  await connection.emit({ kind: "closed" });
  await userEvent.click(screen.getByRole("button", { name: "Review transfers" }));
  expect(screen.getByText("Save result unknown")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Upload file" }).hasAttribute("disabled")).toBe(true);
  expect(f.matching("session_list_files")).toHaveLength(0);
  expect(f.matching("session_enqueue_download")).toHaveLength(0);
});

it("keeps logical transfer identity when manually reconnecting an ended run", async () => {
  const f = fixture();
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  f.setQueue({ revision: "2", outstanding: 1, items: [unknownTransfer(connection.transportId)] });
  await screen.findByRole("button", { name: "Review transfers" });
  await act(() => connection.finish.resolve(null));
  const closes = f.matching("session_close_transport").length;
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  const replacement = await connect(f, 1);
  expect(replacement.sessionId).toBe(connection.sessionId);
  await replacement.ready();
  expect(f.matching("session_close_transport")).toHaveLength(closes);
  expect(screen.getByRole("alert").textContent).toContain("A transfer result is unknown");
});

it("closes the logical session when a fallback reconnect and unmount share one batch", async () => {
  const f = fixture();
  const view = render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  await act(() => connection.finish.resolve(null));
  const closes = f.matching("session_close_transport").length;
  const reconnect = screen.getByRole("button", { name: "Reconnect" });
  act(() => {
    reconnect.click();
    view.unmount();
  });
  expect(f.matching("session_close_transport")).toHaveLength(closes + 1);
  expect(f.matching("session_close_transport").at(-1)?.args.sessionId).toBe(connection.sessionId);
  expect(f.matching("session_reserve_transport")).toHaveLength(1);
});

it("retains cleanup warnings after a known terminal result leaves the outstanding queue", async () => {
  const f = fixture();
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  f.setQueue({
    revision: "2",
    recent: [
      { ...unknownTransfer(connection.transportId), state: "failed", canAcknowledge: false, stagingMayRemain: true },
    ],
  });
  expect((await screen.findByRole("alert")).textContent).toContain("Temporary file cleanup could not be confirmed");
  expect(screen.getByRole("button", { name: "Review transfers" })).toBeTruthy();
  expect(f.matching("session_enqueue_upload")).toHaveLength(0);
});

it("reports a native selection refused after Files unmounts during reconnect", async () => {
  const f = fixture();
  const home = f.delay("session_list_files");
  const picker = f.delay("session_enqueue_upload");
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  await act(() => home.resolve({ entries: [] }));
  await userEvent.click(screen.getByRole("button", { name: "Upload file" }));
  await connection.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  const replacement = await connection.start(true);
  await replacement.ready();
  await act(() => picker.reject("transportEnded"));
  expect(screen.getByRole("alert").textContent).toContain("SSH connection ended");
  expect(f.matching("session_enqueue_upload")).toHaveLength(1);
  expect(f.matching("session_cancel_transfer")).toHaveLength(0);
  expect(screen.getByRole("button", { name: "Review transfers" })).toBeTruthy();
});

it("fences a delayed picker error after a newer transport has added a transfer", async () => {
  const f = fixture();
  const oldHome = f.delay("session_list_files");
  const oldPicker = f.delay("session_enqueue_upload");
  render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(1));
  await act(() => oldHome.resolve({ entries: [] }));
  await userEvent.click(screen.getByRole("button", { name: "Upload file" }));
  await connection.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  const replacement = await connection.start(true);
  await replacement.ready();
  const home = f.delay("session_list_files");
  const picker = f.delay("session_enqueue_upload");
  await userEvent.click(screen.getByRole("button", { name: "Open files" }));
  await waitFor(() => expect(f.matching("session_list_files")).toHaveLength(2));
  await act(() => home.resolve({ entries: [] }));
  await userEvent.click(screen.getByRole("button", { name: "Upload file" }));
  await act(() => picker.resolve({ status: "queued", queueId: "queue-1", itemId: "new", executionId: "new" }));
  await act(() => oldPicker.reject("transportEnded"));
  await userEvent.click(
    within(screen.getByRole("region", { name: "Files" })).getByRole("button", { name: "Close files" }),
  );
  expect(screen.queryByRole("alert")).toBeNull();
  expect(f.matching("session_enqueue_upload")).toHaveLength(2);
  expect(f.matching("session_enqueue_upload")[1]?.args.transportId).toBe(replacement.transportId);
  expect(f.matching("session_cancel_transfer")).toHaveLength(0);
});

function unknownTransfer(transportId: string, direction: "upload" | "download" = "upload"): SessionTransferItem {
  return {
    itemId: "item-1",
    executionId: "execution-1",
    transportId,
    name: "backup.bin",
    direction,
    state: "unknown",
    transferredBytes: "4",
    totalBytes: "4",
    canCancel: false,
    canPause: false,
    canResume: false,
    canAcknowledge: true,
    issue: "publicationUnknown",
    stagingMayRemain: false,
    directoryCopy: null,
    directorySync: null,
  };
}

describe("saved terminal output", () => {
  beforeEach(() => {
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
    }));
  });
  afterEach(() => vi.unstubAllGlobals());
  afterEach(() => vi.restoreAllMocks());

  function checkpointTimer() {
    const interval = vi.spyOn(globalThis, "setInterval");
    return () =>
      act(() => {
        const tick = interval.mock.calls.filter(([, delay]) => delay === 5_000).at(-1)?.[0];
        expect(tick).toBeTypeOf("function");
        (tick as () => void)();
      });
  }

  it("keeps saved output read-only and dismisses a denied clipboard write", async () => {
    const f = fixture();
    const view = render(
      sessionView("en", true, undefined, undefined, {
        savedOutput: { version: 1, columns: 80, rows: 24, data: "retained line" },
      }),
    );
    const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    await waitFor(() => expect(new TextDecoder().decode(terminal.getOutput())).toBe("retained line"));
    terminal.clipboard = {
      readText: vi.fn(),
      writeText: vi.fn().mockRejectedValue(new Error("private clipboard detail")),
    };
    await act(async () => expect(await terminal.copyAll()).toBe(false));
    expect(screen.getByRole("alert").textContent).toBe(en["session.clipboardUnavailable"]);
    await userEvent.click(screen.getByRole("button", { name: en["session.files.upload.dismiss"] }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(terminal.readOnly).toBe(true);
    expect(screen.getByRole("status").textContent).toContain(en["session.output.readOnly"]);
    expect(f.matching("session_reserve_transport")).toHaveLength(0);
    expect(f.matching("session_fail_transport")).toHaveLength(0);
    expect(f.matching("session_input")).toHaveLength(0);
  });

  it("opens read-only offline even in StrictMode and connects only after explicit Reconnect", async () => {
    const f = fixture();
    const view = render(
      <StrictMode>
        {sessionView("en", true, vi.fn(), vi.fn(), {
          savedOutput: { version: 1, columns: 90, rows: 30, data: "retained output\x1b[6n" },
        })}
      </StrictMode>,
    );
    const element = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
    await waitFor(() => expect(element.findNext("retained output")).toBe(true));
    expect(screen.getByRole("status").textContent).toContain("Offline, read-only");
    expect(screen.getByTitle(en["session.output.offline"]).textContent).toContain(en["session.output.readOnly"]);
    await element.send(new TextEncoder().encode("must not send"));
    expect(f.matching("session_input")).toHaveLength(0);
    expect(f.matching("session_reserve_transport")).toHaveLength(0);
    expect(f.connections).toHaveLength(0);
    await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
    const c = await connect(f);
    await c.prepare(trust());
    expect(screen.getByRole("dialog")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
    await c.ready();
    expect(element.findNext("retained output")).toBe(true);
    expect(screen.queryByTitle(en["session.output.offline"])).toBeNull();
    expect(f.matching("session_input")).toHaveLength(0);
  });

  it("awaits final processed output after Stop before permitting a close", async () => {
    const f = fixture();
    let close!: (discard?: boolean) => Promise<boolean>;
    render(
      sessionView("en", true, vi.fn(), vi.fn(), {
        registerClose: (controller) => {
          close = controller;
          return () => undefined;
        },
      }),
    );
    const c = await connect(f);
    await c.ready();
    await c.output("saved before stop\r\n");
    let completion!: Promise<boolean>;
    await act(() => {
      completion = close();
    });
    expect(f.matching("session_save_output")).toHaveLength(0);
    await c.output("final tail\r\n");
    await c.emit({ kind: "closed" });
    expect(await completion).toBe(true);
    const checkpoint = f.matching("session_save_output")[0]!;
    expect(checkpoint.args).toMatchObject({ sessionId: c.sessionId, transportId: c.transportId, sequence: 1 });
    expect((checkpoint.args.snapshot as { data: string }).data).toContain("final tail");
    expect(f.matching("session_close_transport")).toHaveLength(0);
  });

  it("does not offer discard on a background failure and translates the warning when the locale changes", async () => {
    const tick = checkpointTimer();
    const f = fixture();
    const view = render(sessionView());
    const first = await connect(f);
    await first.ready();
    await first.output("still connected");
    const pending = f.delay("session_save_output");
    await tick();
    await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(1));
    await act(() => pending.reject("storage"));
    expect(screen.getByRole("alert").textContent).toContain("automatically");
    expect(screen.getByRole("alert").textContent).not.toContain("close without saving");
    expect(screen.queryByRole("button", { name: "Close without saving" })).toBeNull();
    view.rerender(sessionView("zh-Hans"));
    expect(screen.getByRole("alert").textContent).toContain("自动保存");
    await tick();
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
    expect(f.matching("session_save_output")).toHaveLength(2);
    expect(f.matching("session_stop_reconnecting")).toHaveLength(0);
  });

  it("explains oversized output before close and offers discard only when closing fails", async () => {
    const tick = checkpointTimer();
    const f = fixture();
    let close!: () => Promise<boolean>;
    const view = render(
      sessionView("en", true, undefined, undefined, {
        registerClose: (controller) => {
          close = controller;
          return () => undefined;
        },
      }),
    );
    const first = await connect(f);
    await first.ready();
    await first.output("large screen");
    const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    vi.spyOn(terminal, "serialize").mockRejectedValue(new TerminalSnapshotSizeError());
    await tick();
    expect((await screen.findByRole("alert")).textContent).toContain("1 MiB");
    expect(screen.queryByRole("button", { name: "Close without saving" })).toBeNull();
    await act(() => first.finish.resolve(null));
    await act(async () => expect(await close()).toBe(false));
    expect(screen.getByRole("alert").textContent).toContain("1 MiB");
    expect(screen.getByRole("button", { name: "Close without saving" })).toBeTruthy();
    expect(f.matching("session_save_output")).toHaveLength(0);
  });

  it("removes discard when a replacement SSH session starts after a failed close", async () => {
    const f = fixture();
    let close!: () => Promise<boolean>;
    render(
      sessionView("en", true, undefined, undefined, {
        registerClose: (controller) => {
          close = controller;
          return () => undefined;
        },
      }),
    );
    const first = await connect(f);
    await first.ready();
    await first.output("old terminal");
    await act(() => first.finish.resolve(null));
    const failure = f.delay("session_save_output");
    void failure.promise.catch(() => undefined);
    failure.reject("storage");
    await act(async () => expect(await close()).toBe(false));
    expect(screen.getByRole("button", { name: "Close without saving" })).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
    expect(screen.queryByRole("button", { name: "Close without saving" })).toBeNull();
    const next = await connect(f, 1);
    await next.ready();
    await next.output("replacement session");
    expect(screen.queryByRole("button", { name: "Close without saving" })).toBeNull();
    expect(screen.getByRole("status").textContent).toContain("Connected");
  });

  it("keeps the tab on a save failure and offers explicit close without saving", async () => {
    const f = fixture();
    let close!: (discard?: boolean) => Promise<boolean>;
    const onClose = vi.fn();
    render(
      sessionView("zh-Hans", true, onClose, vi.fn(), {
        registerClose: (controller) => {
          close = controller;
          return () => undefined;
        },
      }),
    );
    const c = await connect(f);
    await c.ready();
    await c.output("still visible");
    await c.emit({ kind: "closed" });
    const failure = f.delay("session_save_output");
    void failure.promise.catch(() => undefined);
    failure.reject("storage");
    let result = true;
    await act(async () => {
      result = await close();
    });
    expect(result).toBe(false);
    expect(screen.getByRole("alert").textContent).toContain("之前保存的内容仍会保留");
    expect(onClose).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "不保存并关闭" }));
    expect(onClose).toHaveBeenCalledWith(true);
    await act(async () => {
      expect(await close(true)).toBe(true);
    });
    expect(f.matching("session_save_output")).toHaveLength(1);
  });

  it.each(["stop failure", "drain timeout"])("can explicitly discard and close after a %s", async (failure) => {
    const f = fixture();
    const stop = failure === "stop failure" ? f.delay("session_stop_reconnecting") : null;
    const timers = vi.spyOn(globalThis, "setTimeout");
    let close!: (discard?: boolean) => Promise<boolean>;
    const onClose = vi.fn(async (discard?: boolean) => {
      if (await close(discard)) view.unmount();
    });
    const view = render(
      sessionView("en", true, onClose, vi.fn(), {
        registerClose: (controller) => {
          close = controller;
          return () => undefined;
        },
      }),
    );
    const c = await connect(f);
    await c.ready();
    await c.output("output retained after a failed close");
    let completion!: Promise<boolean>;
    await act(() => {
      completion = close();
    });
    await act(async () => {
      if (stop) stop.reject("stop failed");
      else {
        const timeout = timers.mock.calls.find(([, delay]) => delay === 10_000)?.[0];
        expect(timeout).toBeTypeOf("function");
        (timeout as () => void)();
      }
      expect(await completion).toBe(false);
    });
    expect(screen.getByRole("alert").textContent).toContain("close without saving");
    await userEvent.click(screen.getByRole("button", { name: "Close without saving" }));
    await waitFor(() => expect(view.container.querySelector("scoplen-terminal")).toBeNull());
    expect(onClose).toHaveBeenCalledWith(true);
    expect(f.matching("session_stop_reconnecting")).toHaveLength(1);
    expect(f.matching("session_save_output")).toHaveLength(0);
    expect(f.matching("session_close_transport").at(-1)?.args.sessionId).toBe(c.sessionId);
  });

  it("ignores a delayed checkpoint failure after replacing an ended run", async () => {
    const tick = checkpointTimer();
    const f = fixture();
    const pending = f.delay("session_save_output");
    const view = render(sessionView());
    const first = await connect(f);
    await first.ready();
    await first.output("first logical session");
    await tick();
    await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(1));
    await tick();
    await act(() => first.finish.resolve(null));
    await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
    const second = await connect(f, 1);
    expect(second.sessionId).toBe(first.sessionId);
    expect(second.transportId).not.toBe(first.transportId);
    await second.ready();
    await second.output("new logical session");
    await act(() => pending.reject("staleCheckpoint"));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("status").textContent).toContain("Connected");
    expect(f.matching("session_save_output")).toHaveLength(1);
    await tick();
    await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(2));
    expect(f.matching("session_save_output").at(-1)?.args).toMatchObject({
      sessionId: second.sessionId,
      transportId: second.transportId,
    });
    const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
    await terminal.send(new Uint8Array([13]));
    expect(f.matching("session_input").at(-1)?.args.transportId).toBe(second.transportId);
  });

  it.each(["logical session", "automatic transport"])(
    "ignores an old renderer failure in a new %s",
    async (replacement) => {
      const tick = checkpointTimer();
      const f = fixture();
      const view = render(sessionView());
      const first = await connect(f);
      await first.ready();
      await first.output("old renderer output");
      const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
      const pending = deferred<Awaited<ReturnType<typeof terminal.serialize>>>();
      vi.spyOn(terminal, "serialize").mockImplementationOnce(() => pending.promise);
      await tick();
      let second: Awaited<ReturnType<typeof first.start>>;
      if (replacement === "logical session") {
        await act(() => first.finish.resolve(null));
        await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
        second = await connect(f, 1);
      } else {
        await first.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
        second = await first.start(true);
      }
      await second.ready();
      await second.output("new renderer output");
      await act(() => pending.reject(new Error("old renderer disconnected")));
      expect(screen.queryByRole("alert")).toBeNull();
      expect(screen.getByRole("status").textContent).toContain("Connected");
      expect(f.matching("session_save_output")).toHaveLength(0);
      await tick();
      await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(1));
      expect(f.matching("session_save_output")[0]?.args.transportId).toBe(second.transportId);
    },
  );

  it("ignores an old checkpoint rejection after an automatic transport replacement", async () => {
    const tick = checkpointTimer();
    const f = fixture();
    const pending = f.delay("session_save_output");
    render(sessionView());
    const first = await connect(f);
    await first.ready();
    await first.output("first transport");
    await tick();
    await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(1));
    await first.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
    const second = await first.start(true);
    await second.ready();
    await second.output("second transport");
    await act(() => pending.reject("staleCheckpoint"));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("status").textContent).toContain("Connected");
    await tick();
    await waitFor(() => expect(f.matching("session_save_output")).toHaveLength(2));
    expect(f.matching("session_save_output").at(-1)?.args.transportId).toBe(second.transportId);
  });
});

it.each(["completion", "failure"])("ignores old source %s while a replacement is active", async (ending) => {
  const f = fixture();
  const view = render(sessionView());
  const first = await connect(f);
  await first.ready();
  const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
  const source = terminal.source;
  act(() => {
    terminal.source = source;
  });
  const second = await connect(f, 1);
  await second.ready();
  await act(() => (ending === "completion" ? first.finish.resolve(null) : first.finish.reject("old failure")));
  await second.output("current output");
  expect(new TextDecoder().decode(terminal.getOutput())).toBe("current output");
  expect(screen.getByRole("status").textContent).toContain("Connected");
  expect(screen.queryByRole("alert")).toBeNull();
});

it.each(["connecting", "connected"])("keeps the transport when locale changes while %s", async (state) => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  if (state === "connected") await c.ready();
  view.rerender(sessionView("zh-Hans"));
  expect(screen.getByRole("status").textContent).toContain(state === "connected" ? "已连接" : "正在连接");
  expect(f.connections).toHaveLength(1);
  expect(f.matching("session_close_transport")).toHaveLength(0);
});

it.each(["closed", "failed"] as const)(
  "reconnects a %s attempt with retained output and no stale input/output",
  async (ending) => {
    const f = fixture();
    const view = render(sessionView());
    const c = await connect(f);
    const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
    await c.ready();
    await c.output("first session\r\n");
    await c.emit(
      ending === "closed"
        ? { kind: "closed" }
        : { kind: "failed", error: "disconnected", exhausted: false, teamSshFailure: null, teamSshPolicyDenial: null },
    );
    await c.ready();
    await c.output("stale");
    expect(screen.getByRole("status").textContent).toContain(ending);
    const button = screen.getByRole("button", { name: "Reconnect" });
    act(() => {
      button.click();
      button.click();
    });
    expect(f.matching("session_retry_transport")).toHaveLength(1);
    const second = await c.start();
    expect(second.transportId).not.toBe(c.transportId);
    expect(f.connections).toHaveLength(1);
    expect(view.container.querySelector("scoplen-terminal")).toBe(terminal);
    await c.prepare(trust());
    await c.output("stale");
    expect(screen.queryByRole("dialog")).toBeNull();
    await second.prepare(trust(2, true));
    expect(screen.getByRole("heading", { name: "Host key changed" })).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
    await second.ready();
    await second.output("second");
    expect(new TextDecoder().decode(terminal.getOutput())).toMatch(
      /^first session\r\n[\s\S]*── New remote shell ──\r\nsecond$/,
    );
    await terminal.send(new Uint8Array([13]));
    expect(f.matching("session_input").at(-1)?.args).toMatchObject({
      sessionId: c.sessionId,
      transportId: second.transportId,
    });
  },
);

it("keeps the first frame delivered immediately after starting on the same channel", async () => {
  const f = fixture();
  const view = render(sessionView());
  await waitFor(() => expect(f.connections).toHaveLength(1));
  const channel = f.connections[0]!.messages;
  const transportId = crypto.randomUUID();
  await act(() => {
    channel.onmessage({ kind: "starting", transportId, automatic: false });
    channel.onmessage(outputFrame(transportId, "first prompt"));
    channel.onmessage({ kind: "ready", transportId, historyId: crypto.randomUUID() });
  });
  const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
  expect(new TextDecoder().decode(terminal.getOutput())).toBe("first prompt");
});

it("renders automatic backoff and waits for Stop cleanup before allowing manual retry", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.ready();
  await c.output("old output");
  await c.emit({ kind: "retrying", attempt: 2, delaySeconds: 2, error: "Network connection lost" });
  expect(screen.getByRole("status").textContent).toContain("Retry 2 of 5 in 2 seconds");
  expect(screen.getByText("Reconnecting starts a new remote shell. Your terminal output stays here.")).toBeTruthy();
  await c.output("stale");
  const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
  expect(new TextDecoder().decode(terminal.getOutput())).toBe("old output");
  await userEvent.click(screen.getByRole("button", { name: "Stop reconnecting" }));
  expect(f.matching("session_stop_reconnecting")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Reconnect" })).toHaveProperty("disabled", true);
  await c.ready();
  expect(screen.getByRole("status").textContent).toContain("closed");
  await c.emit({ kind: "closed" });
  expect(screen.getByRole("button", { name: "Reconnect" })).toHaveProperty("disabled", false);
});

it("reports a failed Stop intent without leaving controls stuck", async () => {
  const f = fixture();
  const pending = f.delay("session_stop_reconnecting");
  render(sessionView());
  const c = await connect(f);
  await c.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  await userEvent.click(screen.getByRole("button", { name: "Stop reconnecting" }));
  await act(() => pending.reject("session control unavailable"));
  expect(screen.getByRole("alert").textContent).toBe("session control unavailable");
  expect(screen.getByRole("button", { name: "Reconnect" })).toHaveProperty("disabled", false);
});

it.each(["reservation", "manager"])("recreates a failed %s and retains the terminal", async (failure) => {
  const f = fixture();
  const pending = failure === "reservation" ? f.delay("session_reserve_transport") : null;
  const view = render(sessionView());
  const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
  if (pending) {
    await waitFor(() => expect(f.matching("session_reserve_transport")).toHaveLength(1));
    await act(() => pending.reject("reservation failed"));
  } else {
    const c = await connect(f);
    await c.ready();
    await c.output("keep this");
    await act(() => c.finish.reject("manager failed"));
  }
  const oldId = f.matching("session_reserve_transport")[0]!.args.sessionId;
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  await waitFor(() => expect(f.matching("session_reserve_transport")).toHaveLength(2));
  expect(f.matching("session_reserve_transport")[1]?.args.sessionId).toBe(oldId);
  expect(f.matching("session_retry_transport")).toHaveLength(0);
  expect(view.container.querySelector("scoplen-terminal")).toBe(terminal);
  if (!pending) expect(new TextDecoder().decode(terminal.getOutput())).toBe("keep this");
});

it("closes a late reservation ACK after tab closure without starting SSH", async () => {
  const f = fixture();
  const pending = f.delay("session_reserve_transport");
  const view = render(sessionView());
  await waitFor(() => expect(f.matching("session_reserve_transport")).toHaveLength(1));
  const oldId = f.matching("session_reserve_transport")[0]!.args.sessionId;
  view.unmount();
  const count = f.matching("session_close_transport").length;
  await act(() => pending.resolve(null));
  expect(f.connections).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(count + 1);
  expect(f.matching("session_close_transport").at(-1)?.args.sessionId).toBe(oldId);
});

it("accepts each hop's exact current prompt without renderer-supplied trust data", async () => {
  const f = fixture();
  render(sessionView());
  const c = await connect(f);
  await c.prepare({ kind: "progress", context: context(2), phase: "connecting" });
  expect(screen.getByText("Jump host · 2 / 3")).toBeTruthy();
  for (const position of [1, 2, 3]) {
    await c.prepare(trust(position, position === 2));
    expect(screen.getByText(`Host ${position} · Login ${position}`)).toBeTruthy();
    expect(within(screen.getByRole("dialog")).getByText(`ops@jump${position}.example:2222`)).toBeTruthy();
    expect(screen.getByText(`SHA256:hop-${position}`)).toBeTruthy();
    if (position === 2) expect(screen.getByRole("heading", { name: "Host key changed" })).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
    expect(f.matching("session_respond").at(-1)?.args).toEqual({
      sessionId: c.sessionId,
      transportId: c.transportId,
      promptId: `trust-${position}`,
      intent: { kind: "acceptHostKey" },
    });
  }
  await c.ready();
  expect(screen.getByRole("status").textContent).toContain("Connected");
});

it("shows each verified source and time without another prompt and fences old-attempt details", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.prepare(verified(1));
  const target = verified(2, true);
  await c.prepare({
    ...target,
    context: { ...target.context, target: true, environment: "Production", authentication: "deviceKey" },
  });
  await c.ready();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByText("Production")).toBeTruthy();
  expect(f.matching("session_respond")).toHaveLength(0);
  await userEvent.click(screen.getByRole("button", { name: "Connection details" }));
  expect(screen.getByRole("heading", { name: "Connection details" })).toBeTruthy();
  expect(screen.getByText("Authentication · Device-bound key")).toBeTruthy();
  expect(screen.getAllByText("Office Mac")).toHaveLength(2);
  expect(screen.getByText("Manually confirmed")).toBeTruthy();
  expect(screen.getByText("Imported from known_hosts")).toBeTruthy();
  expect(view.baseElement.querySelector("time")?.getAttribute("datetime")).toBe(new Date(1792800000000).toISOString());
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(document.activeElement).toBe(screen.getByRole("button", { name: "Connection details" }));
  await c.emit({ kind: "closed" });
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  const next = await c.start();
  await c.prepare(verified(3));
  expect(screen.queryByRole("button", { name: "Connection details" })).toBeNull();
  await next.prepare(verified(3));
  await userEvent.click(screen.getByRole("button", { name: "Connection details" }));
  expect(screen.getByText("SHA256:hop-3")).toBeTruthy();
  expect(screen.queryByText("SHA256:hop-1")).toBeNull();
});

it.each(["revokedDevice", "unverifiedSource"] as const)(
  "requires a fresh exact-key confirmation for %s",
  async (review) => {
    const f = fixture();
    render(sessionView());
    const c = await connect(f);
    const prompt = trust();
    prompt.hostKey.review = review;
    prompt.hostKey.previousSource = review === "revokedDevice" ? verified().source : null;
    await c.prepare(prompt);
    expect(screen.getByRole("heading", { name: "Confirm this host key again" })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Host key changed" })).toBeNull();
    if (review === "revokedDevice") {
      expect(screen.getByText("Office Mac")).toBeTruthy();
      expect(screen.getByText(/The device that trusted this key has been revoked/)).toBeTruthy();
    } else {
      expect(screen.queryByText("Office Mac")).toBeNull();
      expect(screen.getByText(/This saved key has no verified source/)).toBeTruthy();
    }
    expect(f.matching("session_respond")).toHaveLength(0);
    await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
    expect(f.matching("session_respond").at(-1)?.args).toEqual({
      sessionId: c.sessionId,
      transportId: c.transportId,
      promptId: "trust-1",
      intent: { kind: "acceptHostKey" },
    });
  },
);

it("clears one-time passphrases, handles incorrect replies, and asks again on a fresh attempt", async () => {
  const f = fixture();
  render(sessionView());
  const c = await connect(f);
  await c.prepare(passphrase());
  await userEvent.click(screen.getByRole("button", { name: "Unlock and connect" }));
  expect(screen.getByText("Enter the key passphrase to connect.")).toBeTruthy();
  for (const [value, incorrect] of [
    ["wrong-disposable", false],
    ["correct-disposable", true],
  ] as const) {
    if (incorrect) {
      await c.prepare(passphrase(1, true));
      expect(screen.getByText("That passphrase did not unlock the key. Check it and try again.")).toBeTruthy();
    }
    const input = screen.getByLabelText("Key passphrase") as HTMLInputElement;
    expect(input.value).toBe("");
    await userEvent.type(input, value);
    await userEvent.keyboard("{Enter}");
    expect(input.value).toBe("");
    expect(f.matching("session_respond").at(-1)?.args).toMatchObject({
      promptId: `pass-1-${incorrect}`,
      intent: { kind: "passphrase", value },
    });
  }
  await c.emit({
    kind: "failed",
    error: "connection lost",
    exhausted: false,
    teamSshFailure: null,
    teamSshPolicyDenial: null,
  });
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  const second = await c.start();
  await second.prepare(passphrase(3));
  await c.prepare(passphrase(1, true));
  expect(screen.getByText("Host 3 · Login 3")).toBeTruthy();
  expect((screen.getByLabelText("Key passphrase") as HTMLInputElement).value).toBe("");
});

it("fences delayed prompt responses and duplicate trust intents", async () => {
  const f = fixture();
  const first = f.delay("session_respond");
  render(sessionView());
  const c = await connect(f);
  await c.prepare(trust());
  const button = screen.getByRole("button", { name: "Trust and connect" });
  act(() => {
    button.click();
    button.click();
  });
  expect(f.matching("session_respond")).toHaveLength(1);
  await c.prepare(trust(2));
  await act(() => first.resolve(null));
  expect(screen.getByText("SHA256:hop-2")).toBeTruthy();
  const rejected = f.delay("session_respond");
  await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
  await act(() => rejected.reject("store unavailable"));
  expect(screen.getByRole("alert").textContent).toBe("store unavailable");
  const pending = f.delay("session_respond");
  await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
  await userEvent.keyboard("{Escape}");
  await act(() => pending.resolve(null));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.getByRole("status").textContent).toContain("closed");
});

it.each(["trust", "passphrase", "command"])(
  "cancels a %s prompt and waits for cleanup without destroying its logical session",
  async (kind) => {
    const f = fixture();
    render(sessionView());
    const c = await connect(f);
    await c.prepare(
      kind === "command"
        ? {
            kind: "commandExecution",
            context: context(),
            promptId: "command-one",
            program: "local-helper",
            arguments: ["--host=team.example.test"],
          }
        : kind === "trust"
          ? trust()
          : passphrase(),
    );
    await userEvent.click(screen.getAllByRole("button", { name: "Cancel" }).at(-1)!);
    expect(f.matching("session_stop_reconnecting").at(-1)?.args.sessionId).toBe(c.sessionId);
    expect(f.matching("session_close_transport")).toHaveLength(0);
    await c.prepare(trust(2));
    await c.ready();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByRole("button", { name: "Reconnect" })).toHaveProperty("disabled", true);
    await c.emit({ kind: "closed" });
    expect(screen.getByRole("button", { name: "Reconnect" })).toHaveProperty("disabled", false);
    expect(screen.getByRole("alert").textContent).toContain("cancelled");
    if (kind === "command") {
      expect(screen.getByRole("alert").textContent).toBe("Connection cancelled before the local command was approved.");
      expect(f.matching("session_respond")).toHaveLength(0);
    }
    await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
    expect(f.matching("session_retry_transport").at(-1)?.args.sessionId).toBe(c.sessionId);
    const second = await c.start();
    await second.prepare(trust(3));
    expect(screen.getByText("SHA256:hop-3")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
    await second.ready();
    expect(screen.getByRole("status").textContent).toContain("Connected");
    expect(f.connections).toHaveLength(1);
  },
);

it("reads native text only on Paste and never asks the WebView, including after a failed read", async () => {
  vi.stubGlobal("isTauri", true);
  const user = userEvent.setup();
  const browserRead = vi.spyOn(navigator.clipboard, "readText");
  const f = fixture();
  const desktop = (active = true) => (
    <ContextMenuProvider editLabels={{ cut: "Cut", copy: "Copy", paste: "Paste", selectAll: "Select all" }}>
      {sessionView("en", active)}
    </ContextMenuProvider>
  );
  const view = render(desktop());
  const c = await connect(f);
  await c.ready();
  const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
  const paste = async () => {
    const pending = f.delay("paste_text");
    const count = f.matching("paste_text").length;
    fireEvent.contextMenu(terminal);
    const item = await screen.findByRole("menuitem", { name: "Paste" });
    expect(f.matching("paste_text")).toHaveLength(count);
    await user.click(item);
    expect(f.matching("paste_text")).toHaveLength(count + 1);
    return pending;
  };
  const denied = await paste();
  await act(async () => denied.reject("clipboardUnavailable"));
  expect(await screen.findByRole("alert")).toHaveProperty("textContent", en["session.clipboardUnavailable"]);
  const multiline = await paste();
  await act(async () => multiline.resolve("first\r\nsecond"));
  expect(await screen.findByRole("alertdialog", { name: en["session.paste.title"] })).toBeTruthy();
  expect(f.matching("session_input")).toHaveLength(0);
  await user.keyboard("{Escape}");
  const stale = await paste();
  view.rerender(desktop(false));
  await act(async () => stale.resolve("stale"));
  expect(f.matching("session_input")).toHaveLength(0);
  view.rerender(desktop());
  const single = await paste();
  await act(async () => single.resolve("ok"));
  await waitFor(() => expect(f.matching("session_input")).toHaveLength(1));
  expect(f.matching("session_input")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    data: [111, 107],
  });
  expect(browserRead).not.toHaveBeenCalled();
});

it.each(["en", "zh-Hans"] as const)("keeps the shell connected after a denied clipboard read in %s", async (locale) => {
  const messages = locale === "en" ? en : zhHans;
  const f = fixture();
  const view = render(
    <ContextMenuProvider editLabels={{ cut: "Cut", copy: "Copy", paste: "Paste", selectAll: "Select all" }}>
      {sessionView(locale)}
    </ContextMenuProvider>,
  );
  const c = await connect(f);
  await c.ready();
  const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
  const readText = vi.fn().mockRejectedValueOnce(new Error("private clipboard detail")).mockResolvedValue("ok");
  terminal.clipboard = { readText, writeText: vi.fn() };
  const paste = async () => {
    fireEvent.contextMenu(terminal);
    await userEvent.click(screen.getByRole("menuitem", { name: messages["menu.paste"] }));
  };
  await paste();
  expect(screen.getByRole("status").textContent).toBe(messages["session.connected"]);
  expect(screen.getByRole("alert").textContent).toBe(messages["session.clipboardUnavailable"]);
  expect(screen.queryByText(/private clipboard detail/)).toBeNull();
  expect(f.matching("session_input")).toHaveLength(0);
  await paste();
  await waitFor(() => expect(f.matching("session_input")).toHaveLength(1));
  expect(f.matching("session_input")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    data: [111, 107],
  });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(f.matching("session_fail_transport")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
  expect(f.matching("session_retry_transport")).toHaveLength(0);
});

it("sends an edited multiline paste only after approval on its original terminal", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.ready();
  const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
  const text = "first\nsecond";
  terminal.clipboard = { readText: async () => text };

  let paste!: Promise<boolean>;
  await act(async () => {
    paste = terminal.paste();
  });
  const dialog = await screen.findByRole("alertdialog", { name: en["session.paste.title"] });
  const editor = within(dialog).getByRole("textbox", { name: en["session.paste.text"] });
  expect(editor).toHaveProperty("value", text);
  expect(dialog.textContent).toContain("Silent server");
  expect(f.matching("session_input")).toHaveLength(0);
  fireEvent.change(editor, { target: { value: "first\nchanged" } });
  await userEvent.click(within(dialog).getByRole("button", { name: en["menu.paste"] }));
  expect(await paste).toBe(true);
  expect(f.matching("session_input")).toHaveLength(1);
  expect(f.matching("session_input")[0]?.args).toMatchObject({
    sessionId: c.sessionId,
    transportId: c.transportId,
    data: Array.from(new TextEncoder().encode("first\nchanged")),
  });

  await act(async () => {
    paste = terminal.paste();
  });
  const repeatedReview = await screen.findByRole("alertdialog", { name: en["session.paste.title"] });
  expect(document.activeElement).toBe(within(repeatedReview).getByRole("button", { name: en["add.cancel"] }));
  await userEvent.keyboard("{Escape}");
  expect(await paste).toBe(false);
  expect(f.matching("session_input")).toHaveLength(1);

  await act(async () => {
    paste = terminal.paste();
  });
  await screen.findByRole("alertdialog", { name: en["session.paste.title"] });
  view.rerender(sessionView("en", false));
  expect(await paste).toBe(false);
  view.rerender(sessionView());
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(f.matching("session_input")).toHaveLength(1);
});

it.each(["en", "zh-Hans"] as const)(
  "keeps oversized multiline edits available for correction in %s",
  async (locale) => {
    const messages = locale === "en" ? en : zhHans;
    const f = fixture();
    const view = render(sessionView(locale));
    const c = await connect(f);
    await c.ready();
    const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    terminal.maxInputBytes = 7;
    let result!: Promise<boolean>;
    await act(async () => {
      result = terminal.paste("a\nb");
    });
    const dialog = await screen.findByRole("alertdialog", { name: messages["session.paste.title"] });
    const editor = within(dialog).getByRole("textbox");
    const submit = within(dialog).getByRole("button", { name: messages["menu.paste"] });
    fireEvent.change(editor, { target: { value: "中\n文x" } });
    expect(within(dialog).getByText(messages["session.inputTooLarge"])).toBeTruthy();
    expect(editor.getAttribute("aria-invalid")).toBe("true");
    expect(submit).toHaveProperty("disabled", true);
    expect(editor).toHaveProperty("value", "中\n文x");
    fireEvent.change(editor, { target: { value: "" } });
    expect(submit).toHaveProperty("disabled", true);
    expect(f.matching("session_input")).toHaveLength(0);
    fireEvent.change(editor, { target: { value: "中\n文" } });
    expect(submit).toHaveProperty("disabled", false);
    expect(within(dialog).queryByText(messages["session.inputTooLarge"])).toBeNull();
    terminal.maxInputBytes = 6;
    await userEvent.click(submit);
    expect(editor).toHaveProperty("value", "中\n文");
    expect(submit).toHaveProperty("disabled", true);
    expect(f.matching("session_input")).toHaveLength(0);
    fireEvent.change(editor, { target: { value: "中\nok" } });
    await userEvent.click(submit);
    expect(await result).toBe(true);
    expect(f.matching("session_input")).toHaveLength(1);
    expect(f.matching("session_input")[0]?.args).toMatchObject({
      sessionId: c.sessionId,
      transportId: c.transportId,
      data: Array.from(new TextEncoder().encode("中\nok")),
    });
    expect(f.matching("session_fail_transport")).toHaveLength(0);
  },
);

it("keeps receiving output and accepting input after retained bytes wrap", async () => {
  const f = fixture();
  const view = render(sessionView());
  const connection = await connect(f);
  await connection.ready();
  const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
  terminal.maxOutputBytes = 6;
  await connection.output("before");
  await connection.output(" overflow");
  await connection.output(" tail!");
  expect(new TextDecoder().decode(terminal.getOutput())).toBe(" tail!");
  await terminal.send(new TextEncoder().encode("x"));
  expect(f.matching("session_input")[0]?.args).toMatchObject({
    transportId: connection.transportId,
    data: [120],
  });
  expect(f.matching("session_fail_transport")).toHaveLength(0);
  expect(screen.queryByRole("alert")).toBeNull();
});

it.each(["en", "zh-Hans"] as const)(
  "explains input backpressure and waits for explicit reconnect in %s",
  async (locale) => {
    const messages = locale === "en" ? en : zhHans;
    const f = fixture();
    const view = render(sessionView(locale));
    const c = await connect(f);
    await c.ready();
    const terminal = view.container.querySelector("scoplen-terminal")!;
    act(() => {
      for (let i = 0; i < 2; i++) {
        terminal.dispatchEvent(new CustomEvent("terminal-error", { detail: new TerminalBackpressureError(32) }));
      }
    });
    expect(screen.getByRole("alert").textContent).toBe(messages["session.inputQueueFull"]);
    expect(f.matching("session_fail_transport")).toHaveLength(1);
    const reconnect = screen.getByRole("button", { name: messages["session.reconnect"] });
    expect(reconnect).toHaveProperty("disabled", true);
    await c.emit({ kind: "closed" });
    expect(f.matching("session_retry_transport")).toHaveLength(0);
    await userEvent.click(reconnect);
    expect(f.matching("session_retry_transport")).toHaveLength(1);
  },
);

it("waits for renderer failure cleanup and rejects late readiness", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  const terminal = view.container.querySelector("scoplen-terminal")!;
  act(() => terminal.dispatchEvent(new CustomEvent("terminal-error", { detail: { message: "write failed" } })));
  expect(f.matching("session_fail_transport")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Reconnect" })).toHaveProperty("disabled", true);
  await c.ready();
  expect(screen.getByRole("status").textContent).toContain("failed");
  await c.emit({
    kind: "failed",
    error: "terminal unusable",
    exhausted: false,
    teamSshFailure: null,
    teamSshPolicyDenial: null,
  });
  expect(screen.getByRole("alert").textContent).toBe("write failed");
  await userEvent.click(screen.getByRole("button", { name: "Reconnect" }));
  expect(f.matching("session_retry_transport")).toHaveLength(1);
});

it("cancels pending and queued old input without failing an automatic replacement", async () => {
  const f = fixture();
  const pending = f.delay("session_input");
  const view = render(sessionView());
  const c = await connect(f);
  const terminal = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
  await c.ready();
  const cancelled = Promise.allSettled([terminal.send(new Uint8Array([13])), terminal.send(new Uint8Array([14]))]);
  await waitFor(() => expect(f.matching("session_input")).toHaveLength(1));
  await c.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  const second = await c.start(true);
  await second.ready();
  await act(async () => {
    pending.reject("old input failed");
    expect((await cancelled).map((r) => r.status)).toEqual(["rejected", "rejected"]);
  });
  expect(screen.getByRole("status").textContent).toContain("Connected");
  expect(screen.queryByRole("alert")).toBeNull();
  expect(f.matching("session_input")).toHaveLength(1);
  await terminal.send(new Uint8Array([15]));
  expect(f.matching("session_input").at(-1)?.args.transportId).toBe(second.transportId);
});

it("defers background prompts until selection and discards hidden passphrase input", async () => {
  const f = fixture();
  const view = render(sessionView("en", false));
  const c = await connect(f);
  await c.prepare(trust());
  expect(screen.queryByRole("dialog")).toBeNull();
  view.rerender(sessionView());
  expect(screen.getByRole("dialog")).toBeTruthy();
  await c.prepare(passphrase());
  await userEvent.type(screen.getByLabelText("Key passphrase"), "discard-when-hidden");
  view.rerender(sessionView("en", false));
  expect(screen.queryByRole("dialog")).toBeNull();
  view.rerender(sessionView());
  expect((screen.getByLabelText("Key passphrase") as HTMLInputElement).value).toBe("");
  expect(f.matching("session_stop_reconnecting")).toHaveLength(0);
});

it("ignores late prompts, readiness, output and replies after tab closure", async () => {
  const f = fixture();
  const pending = f.delay("session_respond");
  const report = vi.fn();
  const view = render(sessionView("en", true, vi.fn(), report));
  const c = await connect(f);
  await c.prepare(trust());
  await userEvent.click(screen.getByRole("button", { name: "Trust and connect" }));
  view.unmount();
  report.mockClear();
  await act(() => pending.resolve(null));
  await c.prepare(passphrase());
  await c.ready();
  await c.output("stale");
  await act(() => c.finish.reject("late failure"));
  expect(report).not.toHaveBeenCalled();
  expect(f.matching("session_respond")).toHaveLength(1);
  expect(f.matching("session_close_transport").at(-1)?.args.sessionId).toBe(c.sessionId);
});

it("exposes snippets only on a ready foreground terminal and invalidates an open dialog when its tab is hidden", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  expect(screen.queryByRole("button", { name: "Snippets" })).toBeNull();
  await c.ready();
  const list = f.delay("snippets_list");
  await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
  await act(() => list.resolve([]));
  expect(screen.getByRole("dialog")).toBeTruthy();
  view.rerender(sessionView("en", false));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByRole("button", { name: "Snippets" })).toBeNull();
  view.rerender(sessionView());
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(f.matching("session_input")).toHaveLength(0);
});

it("discards a snippet preview on transport replacement and never sends it to the new connection", async () => {
  const f = fixture();
  render(sessionView());
  const c = await connect(f);
  await c.ready();
  const list = f.delay("snippets_list");
  await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
  await act(() =>
    list.resolve([
      {
        id: "0199a653-8392-7355-8b91-70ab85182e3a",
        name: "Show user",
        template: "whoami",
        variables: [],
        tags: [],
        folder: null,
        readOnly: false,
        issue: null,
      },
    ]),
  );
  await userEvent.click(screen.getByRole("button", { name: "Use snippet" }));
  const preparation = f.delay("snippets_prepare");
  await userEvent.click(screen.getByRole("button", { name: "Review command" }));
  await act(() => preparation.resolve({ snippetId: "0199a653-8392-7355-8b91-70ab85182e3a", command: "whoami" }));
  expect(screen.getByRole("button", { name: "Send command" })).toBeTruthy();
  await c.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "Network connection lost" });
  expect(screen.queryByRole("dialog")).toBeNull();
  const replacement = await c.start(true);
  await replacement.ready();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(f.matching("session_input")).toHaveLength(0);
  const fresh = f.delay("snippets_list");
  await userEvent.click(screen.getByRole("button", { name: "Snippets" }));
  await act(() => fresh.resolve([]));
  expect(screen.queryByRole("button", { name: "Send command" })).toBeNull();
});

describe("current-pane terminal Find", () => {
  beforeEach(() => {
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addListener() {},
      removeListener() {},
      addEventListener() {},
      removeEventListener() {},
    }));
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("overlays the latest output action in scrollback and restores terminal input at the bottom", async () => {
    const f = fixture();
    const view = render(sessionView("zh-Hans"));
    const c = await connect(f);
    await c.ready();
    await c.output("log entry\r\n".repeat(120));
    const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    await terminal.serialize();
    const scrollToBottom = vi.spyOn(terminal, "scrollToBottom");
    const scrollback = (linesBelow: number) =>
      fireEvent(terminal, new CustomEvent("terminal-scrollback", { detail: linesBelow }));
    const name = zhHans["session.output.latest"].replace("{count}", "14");

    scrollback(14);
    const latest = screen.getByRole("button", { name });
    // The shared Button is relative by default, which otherwise clips this action below the pane.
    expect(latest.classList).toContain("absolute!");
    await userEvent.click(latest);
    expect(scrollToBottom).toHaveBeenCalledTimes(1);
    expect(document.activeElement).toBe(terminal);
    expect(terminal.shadowRoot?.activeElement?.classList.contains("xterm-helper-textarea")).toBe(true);
    expect(f.matching("session_input")).toHaveLength(0);
    scrollback(0);
    expect(latest.isConnected).toBe(false);
  });

  it("opens a visible nonmodal field without replacing the live terminal, connecting again or sending the query", async () => {
    const f = fixture();
    const view = render(sessionView());
    const c = await connect(f);
    await c.ready();
    await c.output("retained Exact [text].*\r\n");
    const element = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
    await element.serialize();
    const resizeCount = f.matching("session_resize").length;
    await userEvent.click(screen.getByRole("button", { name: "Find" }));
    expect(f.matching("session_resize")).toHaveLength(resizeCount);
    expect(screen.queryByRole("dialog")).toBeNull();
    const field = screen.getByRole("textbox", { name: "Find in terminal output" });
    const header = field.closest("header");
    expect(header?.contains(screen.getByRole("search"))).toBe(true);
    expect(header?.contains(element)).toBe(false);
    expect(header?.querySelector("[inert] button")).toBeTruthy();
    expect(document.activeElement).toBe(field);
    await userEvent.type(field, "Exact [[text].*");
    await userEvent.keyboard("{Enter}");
    expect(screen.getByText("Match selected.")).toBeTruthy();
    expect(view.container.querySelector("scoplen-terminal")).toBe(element);
    expect(f.connections).toHaveLength(1);
    expect(f.matching("session_close_transport")).toHaveLength(0);
    expect(f.matching("session_input")).toHaveLength(0);
    expect(f.matching("session_resize")).toHaveLength(resizeCount);
    expect((await element.serialize()).data).not.toContain("Find in terminal output");
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("search")).toBeNull();
    expect(header?.querySelector("[inert]")).toBeNull();
    expect(document.activeElement).toBe(element);
    expect(element.shadowRoot?.activeElement?.classList.contains("xterm-helper-textarea")).toBe(true);
    expect(view.container.querySelector("scoplen-terminal")).toBe(element);
    expect(f.matching("session_resize")).toHaveLength(resizeCount);
  });

  it.each([
    ["Win32", { ctrlKey: true, shiftKey: true }],
    ["MacIntel", { metaKey: true }],
  ])("handles the active-pane Find shortcut on %s while retaining ordinary remote Ctrl+F", async (platform, keys) => {
    vi.spyOn(navigator, "platform", "get").mockReturnValue(platform);
    const f = fixture();
    const view = render(sessionView());
    const c = await connect(f);
    await c.ready();
    const element = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
    fireEvent.keyDown(element, { key: "f", ctrlKey: true });
    await waitFor(() => expect(f.matching("session_input")).toHaveLength(1));
    expect(f.matching("session_input")[0]?.args.data).toEqual([6]);
    expect(screen.queryByRole("search")).toBeNull();
    fireEvent.keyDown(element, { key: "f", ...keys });
    expect(screen.getByRole("search", { name: "Find" })).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole("textbox", { name: "Find in terminal output" }));
    expect(f.matching("session_input")).toHaveLength(1);
  });

  it.each([
    ["Win32", { ctrlKey: true }],
    ["MacIntel", { metaKey: true }],
  ] as const)("adjusts only this pane's text without sending the shortcut on %s", async (platform, keys) => {
    vi.spyOn(navigator, "platform", "get").mockReturnValue(platform);
    const f = fixture();
    const view = render(withMenu());
    const c = await connect(f);
    await c.ready();
    const element = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    const original = element.profile.fontSize!;
    fireEvent.keyDown(element, { key: "+", shiftKey: true, ...keys });
    expect(element.profile.fontSize).toBe(original + 1);
    fireEvent.keyDown(element, { key: "-", ...keys });
    expect(element.profile.fontSize).toBe(original);
    await userEvent.click(screen.getByRole("button", { name: en["session.actions"] }));
    await userEvent.click(await screen.findByRole("menuitem", { name: /Larger text/ }));
    expect(element.profile.fontSize).toBe(original + 1);
    fireEvent.keyDown(element, { key: "0", ...keys });
    expect(element.profile.fontSize).toBe(original);
    expect(view.container.querySelector("scoplen-terminal")).toBe(element);
    expect(f.matching("session_input")).toHaveLength(0);
    expect(f.connections).toHaveLength(1);
  });

  it("ignores the hidden-pane shortcut and retains independent queries through pane selection", async () => {
    vi.spyOn(navigator, "platform", "get").mockReturnValue("Win32");
    const f = fixture();
    const panes = (first: boolean) => (
      <div>
        <div data-testid="first">{sessionView("en", first)}</div>
        <div data-testid="second">{sessionView("en", !first)}</div>
      </div>
    );
    const view = render(panes(true));
    await waitFor(() => expect(f.connections).toHaveLength(2));
    const first = within(screen.getByTestId("first"));
    const second = within(screen.getByTestId("second"));
    const elements = view.container.querySelectorAll("scoplen-terminal");
    fireEvent.keyDown(elements[1]!, { key: "f", ctrlKey: true, shiftKey: true });
    expect(second.queryByRole("search")).toBeNull();
    await userEvent.click(first.getByRole("button", { name: "Find" }));
    await userEvent.type(first.getByRole("textbox"), "first query");
    view.rerender(panes(false));
    fireEvent.keyDown(elements[1]!, { key: "f", ctrlKey: true, shiftKey: true });
    await userEvent.type(second.getByRole("textbox"), "second query");
    view.rerender(panes(true));
    expect(first.getByRole<HTMLInputElement>("textbox").value).toBe("first query");
    expect(document.activeElement).toBe(first.getByRole("textbox"));
    expect(second.getByRole<HTMLInputElement>("textbox").value).toBe("second query");
    expect(view.container.querySelectorAll("scoplen-terminal")[0]).toBe(elements[0]);
    expect(view.container.querySelectorAll("scoplen-terminal")[1]).toBe(elements[1]);
    expect(f.connections).toHaveLength(2);
    expect(f.matching("session_input")).toHaveLength(0);
  });

  it("searches read-only saved output and returns focus without opening a connection", async () => {
    const f = fixture();
    const view = render(
      sessionView("en", true, vi.fn(), vi.fn(), {
        savedOutput: { version: 1, columns: 80, rows: 24, data: "Offline Exact text" },
      }),
    );
    const element = view.container.querySelector("scoplen-terminal") as ScoplenTerminalElement;
    await waitFor(() => expect(element.findNext("Offline Exact text")).toBe(true));
    await userEvent.click(screen.getByRole("button", { name: "Find" }));
    await userEvent.type(screen.getByRole("textbox"), "Offline Exact text");
    await userEvent.keyboard("{Enter}");
    expect(screen.getByText("Match selected.")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Close find" }));
    expect(document.activeElement).toBe(element);
    expect(f.connections).toHaveLength(0);
    expect(f.matching("session_reserve_transport")).toHaveLength(0);
    expect(f.matching("session_input")).toHaveLength(0);
    expect(element.readOnly).toBe(true);
  });

  it("discards Find state through the real Account generation boundary", async () => {
    const f = fixture();
    const snapshot = { generation: "1", selected: null, accounts: [], retainedProfile: false };
    const pending = f.delay("account_profiles_snapshot");
    const view = render(
      <I18nProvider locale="en">
        <AccountProfilesBoundary>{sessionView()}</AccountProfilesBoundary>
      </I18nProvider>,
    );
    await act(() => pending.resolve(snapshot));
    await connect(f);
    const original = view.container.querySelector("scoplen-terminal");
    await userEvent.click(screen.getByRole("button", { name: "Find" }));
    await userEvent.type(screen.getByRole("textbox"), "transient previous account query");
    await act(async () => emit("profile-changed", { snapshot: { ...snapshot, generation: "2" } }));
    await waitFor(() => expect(f.connections).toHaveLength(2));
    expect(screen.queryByRole("search")).toBeNull();
    expect(view.container.querySelector("scoplen-terminal")).not.toBe(original);
    await userEvent.click(screen.getByRole("button", { name: "Find" }));
    expect(screen.getByRole<HTMLInputElement>("textbox").value).toBe("");
    expect(f.matching("session_input")).toHaveLength(0);
  });
});

it("shows bounded connection activity across reconnects and copies only sanitized events", async () => {
  const user = userEvent.setup();
  const write = vi.spyOn(navigator.clipboard, "writeText");
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.prepare(verified(1));
  await c.ready();
  const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
  await terminal.send(new TextEncoder().encode("sample-input"));
  await c.output("remote-content");
  await c.emit({ kind: "retrying", attempt: 1, delaySeconds: 1, error: "private-network-name" });
  const next = await c.start(true);
  await next.ready();
  await c.output("stale output");
  await next.output("ok");
  await user.click(screen.getByRole("button", { name: en["session.details.open"] }));
  const activity = within(screen.getByRole("region", { name: en["session.diagnostics.title"] }));
  const format = new Intl.NumberFormat("en", { style: "unit", unit: "byte", unitDisplay: "narrow" });
  expect(activity.getByText(format.format(12))).toBeTruthy();
  expect(activity.getByText(format.format(16))).toBeTruthy();
  await user.click(activity.getByRole("button", { name: en["session.diagnostics.copy"] }));
  const report = write.mock.calls.at(-1)![0];
  expect(report).toContain("Connection lost · retry 1");
  expect(report).toContain("Host key verified");
  expect(report).not.toMatch(
    /sample-input|remote-content|stale output|private-network-name|jump|Office Mac|ops@|SHA256/,
  );
  expect(report).not.toContain(c.transportId);
  expect(report).not.toContain(next.transportId);
  expect(f.connections).toHaveLength(1);
  expect(f.matching("session_close_transport")).toHaveLength(0);
  expect(view.container.querySelector("scoplen-terminal")).toBe(terminal);
});

it("offers activity after an early connection failure and reports clipboard errors without details", async () => {
  const user = userEvent.setup();
  vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("private clipboard error"));
  const f = fixture();
  render(sessionView("zh-Hans"));
  const c = await connect(f);
  await c.emit({
    kind: "failed",
    error: "connection failed",
    exhausted: false,
    teamSshFailure: null,
    teamSshPolicyDenial: null,
  });
  await user.click(screen.getByRole("button", { name: zhHans["session.details.open"] }));
  const activity = within(screen.getByRole("region", { name: zhHans["session.diagnostics.title"] }));
  expect(activity.getByText(zhHans["session.failed"])).toBeTruthy();
  await user.click(activity.getByRole("button", { name: zhHans["session.diagnostics.copy"] }));
  expect(await activity.findByRole("alert")).toHaveProperty("textContent", zhHans["session.clipboardUnavailable"]);
  expect(screen.queryByText(/private clipboard error/)).toBeNull();
});

it("rejects hidden paste controls without disturbing the shell or blocking direct terminal input", async () => {
  const f = fixture();
  const view = render(sessionView());
  const c = await connect(f);
  await c.ready();
  const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
  for (const control of [
    "\x00",
    "\x03",
    "\x08",
    "\x0b",
    "\x0c",
    "\x1b[201~",
    "\x1f",
    "\x7f",
    "\x80",
    "\x85",
    "\x9b",
    "\x9f",
    "\u061c",
    "\u200e",
    "\u200f",
    "\u2028",
    "\u2029",
    "\u202e",
    "\u2066",
    "\u2069",
  ]) {
    await act(async () => {
      expect(await terminal.paste("hidden" + control + "value")).toBe(false);
    });
  }
  expect(screen.queryByRole("alertdialog")).toBeNull();
  expect(screen.getByRole("alert").textContent).toBe(en["session.paste.unsafe"]);
  expect(screen.queryByText(/hidden.*value/)).toBeNull();
  expect(f.matching("session_input")).toHaveLength(0);
  const direct = [3, 27, 91, 65];
  await terminal.send(new Uint8Array(direct));
  await act(async () => {
    expect(await terminal.paste("中\tعربي")).toBe(true);
  });
  expect(screen.queryByRole("alert")).toBeNull();
  expect(f.matching("session_input").map(({ args }) => args.data)).toEqual([
    direct,
    Array.from(new TextEncoder().encode("中\tعربي")),
  ]);
  expect(f.matching("session_fail_transport")).toHaveLength(0);
  expect(f.matching("session_close_transport")).toHaveLength(0);
});

it.each(["en", "zh-Hans"] as const)(
  "checks clipboard content and all multiline edits before paste in %s",
  async (locale) => {
    const messages = locale === "en" ? en : zhHans;
    const f = fixture();
    const view = render(sessionView(locale));
    const c = await connect(f);
    await c.ready();
    const terminal = view.container.querySelector<ScoplenTerminalElement>("scoplen-terminal")!;
    terminal.clipboard = { readText: async () => "first\n\x1b[201~second" };
    let result!: Promise<boolean>;
    await act(async () => {
      result = terminal.paste();
    });
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(await result).toBe(false);
    expect(screen.getByRole("alert").textContent).toBe(messages["session.paste.unsafe"]);
    await act(async () => {
      result = terminal.paste("one\r\ntwo\rthree");
    });
    const dialog = await screen.findByRole("alertdialog", { name: messages["session.paste.title"] });
    expect(dialog.textContent).toContain("Silent server");
    expect(dialog.textContent).toContain(messages["session.paste.lines"].replace("{count}", "3"));
    const editor = within(dialog).getByRole("textbox");
    const submit = within(dialog).getByRole("button", { name: messages["menu.paste"] });
    for (const text of ["a\nb\x03", "a\u202eb", "a\n\u2069b"]) {
      fireEvent.change(editor, { target: { value: text } });
      expect(within(dialog).getByText(messages["session.paste.unsafe"])).toBeTruthy();
      expect(editor.getAttribute("aria-invalid")).toBe("true");
      expect(submit).toHaveProperty("disabled", true);
    }
    expect(f.matching("session_input")).toHaveLength(0);
    fireEvent.change(editor, { target: { value: "one" } });
    expect(dialog.textContent).toContain(messages["session.paste.oneLine"]);
    fireEvent.change(editor, { target: { value: "" } });
    expect(dialog.textContent).toContain(messages["session.paste.lines"].replace("{count}", "0"));
    expect(submit).toHaveProperty("disabled", true);
    fireEvent.change(editor, { target: { value: "ok\n\tfine" } });
    expect(within(dialog).queryByText(messages["session.paste.unsafe"])).toBeNull();
    await userEvent.click(submit);
    expect(await result).toBe(true);
    expect(f.matching("session_input")).toHaveLength(1);
    expect(f.matching("session_input")[0]?.args).toMatchObject({
      sessionId: c.sessionId,
      transportId: c.transportId,
      data: Array.from(new TextEncoder().encode("ok\n\tfine")),
    });
  },
);
