// SPDX-License-Identifier: Apache-2.0
import { useEffect, useMemo, useRef, useState } from "react";
import { TerminalWorkspace, type TerminalLayoutNode, type TerminalSplitDirection } from "@scoplen/terminal";
import { Button, IconButton } from "@scoplen/ui";
import { Maximize2, Minimize2 } from "lucide-react";
import { isTauri } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { commands as applicationCommands, events } from "./ipc/bindings";
import { useI18n } from "./i18n";
import type {
  AppInfo,
  Status,
  SavedTerminalOutput,
  TerminalSnapshot,
  WorkspaceTree,
  WorkspaceTreeInput,
  SessionTarget,
  OpenedWorkspace,
  WorkspaceFilesInput,
  WorkspaceDirectory,
  QuickConnectTarget,
} from "./ipc/bindings";
import { Frame } from "./frame";
import { HostsHome } from "./inventory/home";
import { AddHostDialog } from "./inventory/add-host";
import { ConnectionPalette } from "./inventory/connection-palette";
import { createPaletteActions } from "./inventory/palette-actions";
import { InventoryContext } from "./inventory/api";
import { createInventoryApi } from "./inventory/core-api";
import { SessionTerminal, type LiveTerminal, type SessionState } from "./session";
import { SettingsView, type SettingsSection } from "./settings";
import { LocalSync } from "./local-sync";
import { ForwardOwnersContext, ForwardsContext, useForwards, type ForwardStartResult } from "./use-forwards";
import { useProfile, useProfileCommands } from "./account-profiles";
import { WorkspacesDialog } from "./workspaces";
import { canvasMinimum, paneDepth, paneOrder, paneRectangles } from "./terminal-layout";
import type { SnippetTarget } from "./session-snippets";
import type { ComparisonPeer } from "./session-file-comparison";

type View = "hosts" | "settings";

const openDialog = ':is([role="dialog"], [role="alertdialog"]):not([data-closed])';

type OpenSession = {
  id: string;
  target: SessionTarget;
  label: string;
  snapshot?: TerminalSnapshot;
  terminalProfile?: string | null;
  sessionId?: string;
  files: WorkspaceFilesInput;
  initialFiles?: WorkspaceDirectory | null;
  identity?: string;
  revision?: string;
  reviewedRevision?: string;
  hostId?: string;
  justSaved?: boolean;
};

function savedTree(node: TerminalLayoutNode, sessions: OpenSession[]): WorkspaceTreeInput {
  if (node.type === "pane") {
    const session = sessions.find((entry) => entry.id === node.paneId)!;
    return session.snapshot || session.target.kind !== "personal"
      ? { kind: "savedOutput" }
      : { kind: "terminal", profileId: session.target.profileId, files: session.files };
  }
  return {
    kind: "split",
    direction: node.direction,
    first: savedTree(node.children[0]!, sessions),
    second: savedTree(node.children[1]!, sessions),
  };
}

function restoredTree(tree: WorkspaceTree, sessions: OpenSession[]): TerminalLayoutNode {
  if (tree.kind === "terminal") {
    const terminal = tree.terminal;
    sessions.push({
      id: terminal.sessionId,
      sessionId: terminal.sessionId,
      target: { kind: "personal", profileId: terminal.profileId },
      label: terminal.label,
      files: terminal.files ? { kind: "open", path: terminal.files.path } : { kind: "closed" },
      initialFiles: terminal.files,
    });
    return { type: "pane", paneId: terminal.sessionId };
  }
  return {
    type: "split",
    direction: tree.direction,
    children: [restoredTree(tree.first, sessions), restoredTree(tree.second, sessions)],
  };
}

/** The application once its local data is open. */
export function Shell({
  info,
  status,
  onStatus,
}: {
  info: AppInfo;
  status: Status & { state: "open" };
  onStatus: (status: Status) => void;
}) {
  const { t } = useI18n();
  const commands = useProfileCommands();
  const profile = useProfile();
  const profileGeneration = profile?.snapshot.generation;
  const teamEnabled = profile?.organizationCapabilities.status === "enabled";
  const [view, setView] = useState<View>("hosts");
  const [sessions, setSessions] = useState<OpenSession[]>([]);
  const [workspace] = useState(() => new TerminalWorkspace());
  const [layout, setLayout] = useState(() => workspace.snapshot());
  useEffect(() => workspace.subscribe(setLayout), [workspace]);
  const activeTab = layout.activeTabId ?? "hosts";
  const setActiveTab = (id: string) => workspace.setActiveTab(id === "hosts" ? null : id);
  // Tab decorations are local to the window. They never replace a Login's identity
  // or reorder the mounted terminal elements.
  const [tabOptions, setTabOptions] = useState<Record<string, { alias?: string; pinned?: boolean }>>({});
  const [unread, setUnread] = useState<string[]>([]);
  const [zoomTab, setZoomTab] = useState<string | null>(null);
  const orderedTabs = [...layout.tabs].sort(
    (a, b) => Number(!!tabOptions[b.id]?.pinned) - Number(!!tabOptions[a.id]?.pinned),
  );
  const currentIds = layout.layout ? paneOrder(layout.layout) : [];
  const zoomed = activeTab === zoomTab && currentIds.length > 1;
  const displayed: TerminalLayoutNode | null =
    zoomed && layout.activePaneId ? { type: "pane", paneId: layout.activePaneId } : layout.layout;
  const minimum = displayed ? canvasMinimum(displayed) : { width: 320, height: 240 };
  const rectangles = displayed ? paneRectangles(displayed) : {};
  if (view !== "settings" && unread.some((id) => rectangles[id])) {
    setUnread(unread.filter((id) => !rectangles[id]));
  }
  const [states, setStates] = useState<Record<string, { state: SessionState; live?: LiveTerminal }>>({});
  const [comparisonPeers, setComparisonPeers] = useState<Record<string, ComparisonPeer | null>>({});
  const [settingsSection, setSettingsSection] = useState<SettingsSection>("appearance");
  const [setupRequest, setSetupRequest] = useState(0);
  const setupSequence = useRef(0);
  useEffect(() => {
    if (!isTauri() || !profileGeneration) return;
    let active = true;
    let retry: number | undefined;
    const reviewPendingSetup = async () => {
      try {
        const request = await applicationCommands.registrationSetupPending();
        if (!active || !request || request <= setupSequence.current) return;
        setupSequence.current = request;
        setSettingsSection("personal");
        setView("settings");
        setSetupRequest(request);
      } catch {
        // Keep the queued document available for the next notification or check.
      }
    };
    const checkWindowsSetup = async () => {
      await reviewPendingSetup();
      // Windows can lose the WebView event while activating an existing window.
      if (active) retry = window.setTimeout(() => void checkWindowsSetup(), 1000);
    };
    const subscription = events.registrationSetupOpened.listen(() => void reviewPendingSetup());
    if (info.platform === "windows") void checkWindowsSetup();
    else void subscription.then(reviewPendingSetup).catch(reviewPendingSetup);
    return () => {
      active = false;
      window.clearTimeout(retry);
      void subscription.then((unlisten) => unlisten()).catch(() => undefined);
    };
  }, [info.platform, profileGeneration]);
  const inventory = useMemo(() => createInventoryApi(commands, profileGeneration), [commands, profileGeneration]);
  const forwards = useForwards();
  const closeControllers = useRef(new Map<string, (discard?: boolean) => Promise<boolean>>());
  const focusControllers = useRef(new Map<string, () => void>());
  const snippetTargets = useRef(new Map<string, () => SnippetTarget | null>());
  const paneElements = useRef(new Map<string, HTMLDivElement>());
  const [focusRequest, setFocusRequest] = useState<{ id: string } | null>(null);
  const [closingPanes, setClosingPanes] = useState<string[]>([]);
  useEffect(() => {
    if (!focusRequest) return;
    paneElements.current.get(focusRequest.id)?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
    focusControllers.current.get(focusRequest.id)?.();
  }, [focusRequest]);
  const selectTab = (id: string) => {
    setActiveTab(id);
    setView("hosts");
    const focused = workspace.snapshot().activePaneId;
    if (focused) setFocusRequest({ id: focused });
  };
  const toggleZoom = () => {
    if (!layout.activePaneId || currentIds.length < 2 || view === "settings") return;
    setZoomTab(zoomed ? null : activeTab);
    setFocusRequest({ id: layout.activePaneId });
  };
  const closingTabs = useRef(false);
  const allowWindowClose = useRef(false);
  const [windowError, setWindowError] = useState(false);
  const [workspacesOpen, setWorkspacesOpen] = useState(false);
  const [restoringForwards, setRestoringForwards] = useState(false);
  const [restoreReport, setRestoreReport] = useState<Array<
    OpenedWorkspace["forwards"][number] & { result: ForwardStartResult | null }
  > | null>(null);
  const [tunnelsRequest, setTunnelsRequest] = useState(0);
  const [openSshImportRequest, setOpenSshImportRequest] = useState(0);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [quickAdd, setQuickAdd] = useState<QuickConnectTarget | null>(null);
  const paletteOpener = useRef<HTMLElement | null>(null);
  const fileOpeners = useRef(new Map<string, () => void>());
  const showPalette = () => {
    if (document.querySelector(openDialog)) return;
    let focused = document.activeElement;
    while (focused?.shadowRoot?.activeElement) focused = focused.shadowRoot.activeElement;
    paletteOpener.current = focused instanceof HTMLElement ? focused : null;
    setPaletteOpen(true);
  };
  const paletteDismissed = () => {
    setPaletteOpen(false);
    const opener = paletteOpener.current;
    window.requestAnimationFrame(() => {
      if (opener?.isConnected) opener.focus({ preventScroll: true });
    });
  };
  useEffect(() => {
    const open = (event: KeyboardEvent) => {
      const mac = info.platform === "macos";
      if (
        event.defaultPrevented ||
        event.isComposing ||
        event.keyCode === 229 ||
        !event.shiftKey ||
        event.altKey ||
        event.ctrlKey === mac ||
        event.metaKey !== mac ||
        (event.code !== "KeyP" && event.key.toLowerCase() !== "p")
      )
        return;
      if (document.querySelector(openDialog)) return;
      event.preventDefault();
      event.stopPropagation();
      showPalette();
    };
    window.addEventListener("keydown", open, true);
    return () => window.removeEventListener("keydown", open, true);
  }, [info.platform]);
  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.keyCode === 229 || event.getModifierState("AltGraph"))
        return;
      const mac = info.platform === "macos";
      const toggle =
        event.shiftKey &&
        !event.altKey &&
        event.metaKey === mac &&
        event.ctrlKey !== mac &&
        (event.code === "KeyM" || event.key.toLowerCase() === "m");
      const cycle = event.ctrlKey && !event.metaKey && !event.altKey && event.key === "Tab";
      // Option can turn a number into a symbol. Leave Alt+numpad for Windows character entry.
      const direct = event.altKey && !event.metaKey && !event.ctrlKey && !event.shiftKey;
      if (!toggle && !cycle && !direct) return;
      const code = !event.code || event.code === "Unidentified" ? "Digit" + event.key : event.code;
      const digit = direct ? /^Digit([1-9])$/.exec(code)?.[1] : undefined;
      if (direct && !digit) return;
      if (
        document.querySelector(openDialog + ', [role="menu"]:not([data-closed]), [role="listbox"]:not([data-closed])')
      )
        return;
      if (
        event.target instanceof HTMLElement &&
        (event.target.isContentEditable || event.target.matches("input,textarea,select"))
      )
        return;
      if (toggle) {
        if (currentIds.length < 2 || view === "settings") return;
        event.preventDefault();
        event.stopPropagation();
        if (!event.repeat) toggleZoom();
        return;
      }
      const count = orderedTabs.length;
      if (!count) return;
      const index = orderedTabs.findIndex((tab) => tab.id === activeTab);
      const next = direct
        ? Number(digit) - 1
        : event.shiftKey
          ? (Math.max(index, 0) + count - 1) % count
          : (index + 1) % count;
      const target = orderedTabs[next];
      if (!target) return;
      event.preventDefault();
      event.stopPropagation();
      selectTab(target.id);
    };
    window.addEventListener("keydown", shortcut, true);
    return () => window.removeEventListener("keydown", shortcut, true);
  });
  const alive = useRef(false);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const restoreForwards = async (intents: OpenedWorkspace["forwards"]) => {
    if (intents.length === 0) {
      setRestoreReport(null);
      return;
    }
    setRestoreReport(intents.map((intent) => ({ ...intent, result: null })));
    setRestoringForwards(true);
    for (const intent of intents) {
      if (!alive.current) return;
      const result = await forwards.start({ kind: "saved", forwardId: intent.forwardId, profileId: intent.profileId });
      if (!alive.current) return;
      setRestoreReport(
        (current) => current?.map((row) => (row.forwardId === intent.forwardId ? { ...row, result } : row)) ?? null,
      );
    }
    setRestoringForwards(false);
  };

  const openSession = (target: SessionTarget, label: string, justSaved = false, reviewedRevision?: string) => {
    const id = `session-${crypto.randomUUID()}`;
    workspace.restoreTab({ id, title: label }, { type: "pane", paneId: id }, id);
    setSessions((current) => [
      ...current,
      { id, target, label, justSaved, reviewedRevision, files: { kind: "closed" } },
    ]);
    setActiveTab(id);
    setView("hosts");
    setFocusRequest({ id });
  };

  const viewOutput = (output: SavedTerminalOutput) => {
    const id = `output-${crypto.randomUUID()}`;
    const { target, snapshot } = output;
    workspace.restoreTab({ id, title: target.hostName }, { type: "pane", paneId: id }, id);
    setSessions((current) => [
      ...current,
      {
        id,
        target: target.target,
        label: `${target.hostName} · ${target.loginName}`,
        snapshot,
        terminalProfile: target.terminalProfile,
        files: { kind: "closed" },
      },
    ]);
    setActiveTab(id);
    setView("hosts");
  };

  const closeSession = (id: string, discard = false) => {
    void closeSessions([id], discard);
  };

  const selectPane = (id: string, input = false) => {
    workspace.focusPane(id);
    paneElements.current.get(id)?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
    if (input) setFocusRequest({ id });
  };
  const split = (id: string, direction: TerminalSplitDirection) => {
    const session = sessions.find((entry) => entry.id === id);
    const snapshot = workspace.snapshot();
    const tabId = snapshot.panes.find((pane) => pane.id === id)?.tabId;
    const tree = tabId ? snapshot.layouts[tabId] : null;
    if (
      !session ||
      session.snapshot ||
      closingTabs.current ||
      !tree ||
      paneOrder(tree).length >= 8 ||
      paneDepth(tree, id) >= 3
    )
      return;
    const paneId = `pane-${crypto.randomUUID()}`;
    setZoomTab(null);
    workspace.splitPane(id, direction, paneId);
    setSessions((current) => [
      ...current,
      { id: paneId, target: session.target, label: session.label, files: { kind: "closed" } },
    ]);
    setFocusRequest({ id: paneId });
  };

  // Closing tabs ends their sessions; if the open tab goes, its left neighbor opens.
  const closeSessions = async (ids: string[], discard = false, automatic = false) => {
    if (closingTabs.current) return;
    closingTabs.current = true;
    setClosingPanes(ids);
    const closed: string[] = [];
    let failed: string | undefined;
    try {
      for (const id of ids) {
        const controller = closeControllers.current.get(id);
        if (controller && !(await controller(discard))) {
          failed ??= id;
          continue;
        }
        closed.push(id);
        const snapshot = workspace.snapshot();
        const focused = snapshot.activePaneId === id;
        const owner = snapshot.panes.find((pane) => pane.id === id)?.tabId;
        workspace.closePane(id);
        if (owner) {
          const tree = workspace.snapshot().layouts[owner];
          if (!tree || tree.type === "pane") setZoomTab((current) => (current === owner ? null : current));
          if (!tree) {
            setTabOptions((current) => Object.fromEntries(Object.entries(current).filter(([id]) => id !== owner)));
            if (focused) {
              const remaining = workspace.snapshot().layouts;
              const left = orderedTabs
                .slice(
                  0,
                  orderedTabs.findIndex((tab) => tab.id === owner),
                )
                .reverse()
                .find((tab) => remaining[tab.id]);
              workspace.setActiveTab(left?.id ?? null);
            }
          }
        }
        const next = workspace.snapshot().activePaneId;
        if (focused && next) setFocusRequest({ id: next });
        setSessions((current) => current.filter((session) => session.id !== id));
      }
    } finally {
      closingTabs.current = false;
      setClosingPanes([]);
    }
    setUnread((current) => current.filter((id) => !closed.includes(id)));
    setStates((current) => Object.fromEntries(Object.entries(current).filter(([id]) => !closed.includes(id))));
    setComparisonPeers((current) => Object.fromEntries(Object.entries(current).filter(([id]) => !closed.includes(id))));
    if (failed && !automatic) {
      selectPane(failed, true);
      setView("hosts");
    }
  };

  useEffect(() => {
    if (!isTauri()) return;
    const window = getCurrentWindow();
    let active = true;
    const subscription = window.onCloseRequested((event) => {
      if (allowWindowClose.current) return;
      event.preventDefault();
      if (closingTabs.current) return;
      closingTabs.current = true;
      void (async () => {
        // Saving can re-render the shell and re-register every pane at the
        // end of this live Map. Still check new panes opened during a save.
        const saved = new Set<string>();
        for (const [id, close] of closeControllers.current) {
          if (saved.has(id)) continue;
          if (!(await close())) {
            if (active) {
              workspace.focusPane(id);
              setView("hosts");
            }
            return;
          }
          if (!active) return;
          saved.add(id);
        }
        allowWindowClose.current = true;
        // Request normal native close again, preserving geometry and shutdown hooks.
        await window.close();
      })()
        .catch(() => {
          allowWindowClose.current = false;
          if (active) setWindowError(true);
        })
        .finally(() => {
          closingTabs.current = false;
        });
    });
    void subscription.catch(() => {
      if (active) setWindowError(true);
    });
    return () => {
      active = false;
      void subscription.then((unlisten) => unlisten()).catch(() => undefined);
    };
  }, [workspace]);

  const tabs = [
    { id: "hosts", label: t("frame.hosts") },
    ...orderedTabs.map((tab) => {
      const ids = paneOrder(layout.layouts[tab.id]!);
      const first = sessions.find((session) => session.id === ids[0]);
      const attention = ids
        .map((id) => states[id]?.state)
        .find(
          (state) => state && ["command", "trusting", "passphrase", "keyboardInteractive", "failed"].includes(state),
        );
      return {
        id: tab.id,
        label: first?.label ?? tab.title,
        ...tabOptions[tab.id],
        unread: ids.some((id) => unread.includes(id)),
        seed: first?.target.profileId,
        state: attention ?? states[ids[0]!]?.state,
        ringing: ids.some((id) => states[id]?.live?.ringing),
      };
    }),
  ];
  const orderedPanes = orderedTabs.flatMap((tab, tabIndex) =>
    paneOrder(layout.layouts[tab.id]!).flatMap((id, paneIndex) => {
      const session = sessions.find((entry) => entry.id === id);
      return session ? [{ session, tab: tabIndex + 1, pane: paneIndex + 1 }] : [];
    }),
  );
  const forwardOwners = Object.fromEntries(
    orderedPanes.map(({ session, tab, pane }) => [
      session.sessionId ?? session.id,
      { label: session.label, tab, pane },
    ]),
  );
  const palettePanes = paletteOpen
    ? orderedPanes.flatMap(({ session, tab, pane }) => {
        if (session.snapshot || closingPanes.includes(session.id)) return [];
        return [
          {
            id: session.id,
            target: session.target,
            label: session.label,
            identity: session.identity,
            revision: session.revision,
            hostId: session.hostId,
            state: states[session.id]?.state,
            tab,
            pane,
          },
        ];
      })
    : [];
  const paletteActions = createPaletteActions({
    labels: {
      addHost: t("hosts.add"),
      settings: t("frame.settings"),
      workspaces: t("workspaces.title"),
      tunnels: t("tunnels.title"),
      importOpenSsh: t("hosts.importOpenSsh"),
    },
    onAddHost: () => {
      setPaletteOpen(false);
      setQuickAdd({ address: "", username: null, port: null });
    },
    onSettings: () => {
      setPaletteOpen(false);
      setSetupRequest(0);
      setSettingsSection("appearance");
      setView("settings");
    },
    onWorkspaces: () => {
      setPaletteOpen(false);
      setWorkspacesOpen(true);
    },
    onTunnels: () => {
      setPaletteOpen(false);
      setActiveTab("hosts");
      setView("hosts");
      setTunnelsRequest((value) => value + 1);
    },
    onImportOpenSsh: () => {
      setPaletteOpen(false);
      setActiveTab("hosts");
      setView("hosts");
      setOpenSshImportRequest((value) => value + 1);
    },
  });
  const availablePeers = layout.panes.flatMap(({ id }) => {
    const peer = comparisonPeers[id];
    return peer && !closingPanes.includes(id) ? [peer] : [];
  });
  const activeTerminals = new Map(
    orderedPanes.flatMap(({ session: { id }, tab, pane }) => {
      const live = states[id]?.live;
      if (!live || closingPanes.includes(id)) return [];
      const focus = () => {
        if (live.isConnected() && !closingTabs.current) selectPane(id, true);
      };
      return [[live.historyId, { tab, pane, focus }] as const];
    }),
  );

  return (
    <Frame
      platform={info.platform}
      tabs={tabs}
      active={activeTab}
      onTab={selectTab}
      onRename={(id, alias) => setTabOptions((current) => ({ ...current, [id]: { ...current[id], alias } }))}
      onPin={(id, pinned) => setTabOptions((current) => ({ ...current, [id]: { ...current[id], pinned } }))}
      onSettings={() => {
        setSetupRequest(0);
        setSettingsSection("appearance");
        setView(view === "settings" ? "hosts" : "settings");
      }}
      onSync={() => {
        setSetupRequest(0);
        setSettingsSection("personal");
        setView("settings");
      }}
      settingsActive={view === "settings"}
      onWorkspaces={() => setWorkspacesOpen(true)}
      onFind={showPalette}
      workspacesBusy={restoringForwards}
      onCloseTabs={(ids) => {
        void closeSessions(ids.flatMap((id) => (layout.layouts[id] ? paneOrder(layout.layouts[id]) : [])));
      }}
      onDuplicate={(id) => {
        const session = sessions.find((candidate) => candidate.id === paneOrder(layout.layouts[id]!)[0]);
        if (session) openSession(session.target, session.label);
      }}
    >
      <div className="flex h-full min-h-0 flex-col">
        <LocalSync automatic />
        <InventoryContext.Provider value={inventory}>
          {paletteOpen ? (
            <ConnectionPalette
              panes={palettePanes}
              finalFocus={() => false}
              onDismiss={paletteDismissed}
              onFocusPane={(id, files) => {
                if (!workspace.snapshot().panes.some((pane) => pane.id === id)) return;
                setPaletteOpen(false);
                setView("hosts");
                selectPane(id, true);
                if (files) fileOpeners.current.get(id)?.();
              }}
              onConnect={(target, label, revision) => {
                setPaletteOpen(false);
                openSession(target, label, false, revision);
              }}
              onReview={(target) => {
                setPaletteOpen(false);
                setQuickAdd(target);
              }}
              onTunnels={() => {
                setPaletteOpen(false);
                setActiveTab("hosts");
                setView("hosts");
                setTunnelsRequest((value) => value + 1);
              }}
              actions={paletteActions}
            />
          ) : null}
          {quickAdd ? (
            <AddHostDialog
              open
              initial={quickAdd}
              canConnect
              onOpenChange={(open) => !open && setQuickAdd(null)}
              onAdded={(host, connect) => {
                const login = host.logins.length === 1 ? host.logins[0] : host.logins.find((entry) => entry.isDefault);
                if (connect && login)
                  openSession(
                    { kind: "personal", profileId: login.id },
                    `${host.name} · ${login.name ?? login.username}`,
                    true,
                  );
                else {
                  setView("hosts");
                  setActiveTab("hosts");
                }
              }}
            />
          ) : null}
        </InventoryContext.Provider>
        {restoreReport ? (
          <section
            aria-label={t("workspaces.restoreTitle")}
            className="max-h-48 shrink-0 overflow-y-auto border-b border-border bg-raised px-4 py-3 text-sm"
          >
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="m-0 min-w-0 flex-1 text-sm font-medium">{t("workspaces.restoreTitle")}</h2>
              <Button
                variant="ghost"
                onClick={() => {
                  setActiveTab("hosts");
                  setView("hosts");
                  setTunnelsRequest((current) => current + 1);
                }}
              >
                {t("workspaces.showTunnels")}
              </Button>
              <Button variant="ghost" onClick={() => setRestoreReport(null)}>
                {t("workspaces.dismissReport")}
              </Button>
            </div>
            <p className="mt-1 mb-2 text-xs text-muted-foreground">{t("workspaces.restoreHelp")}</p>
            <ul aria-live="polite" aria-label={t("workspaces.restoreResults")} className="m-0 list-none space-y-1 p-0">
              {restoreReport.map((row) => (
                <li key={row.forwardId} className="flex flex-wrap gap-x-3 gap-y-1">
                  <span className="min-w-0 flex-1 break-words">
                    {row.name} · {row.label}
                  </span>
                  <span className={row.result?.status === "error" ? "text-attention" : "text-muted-foreground"}>
                    {row.result === null
                      ? t("workspaces.restorePending")
                      : row.result.status === "ok"
                        ? t("workspaces.restoreAccepted")
                        : t(`tunnels.issue.${row.result.error}`)}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        <div className="relative min-h-0 flex-1 overflow-hidden">
          {workspacesOpen ? (
            <WorkspacesDialog
              teamSessions={sessions.some((session) => session.target.kind !== "personal")}
              tabs={orderedTabs.map((tab) => ({
                tree: savedTree(layout.layouts[tab.id]!, sessions),
                focused: paneOrder(layout.layouts[tab.id]!).indexOf(layout.focusedPaneIds[tab.id]!),
              }))}
              active={activeTab === "hosts" ? null : orderedTabs.findIndex((tab) => tab.id === activeTab)}
              onClose={() => setWorkspacesOpen(false)}
              onFind={() => {
                setWorkspacesOpen(false);
                // Let the dialog restore focus before the palette records its opener.
                window.requestAnimationFrame(showPalette);
              }}
              onOpen={(opened) => {
                const added: OpenSession[] = [];
                const ids = opened.tabs.map((tab) => {
                  const tree = restoredTree(tab.tree, added);
                  const id = `tab-${crypto.randomUUID()}`;
                  const first = added.find((session) => session.id === paneOrder(tree)[0])!;
                  return { id, title: first.label, tree, focused: tab.focusedSessionId };
                });
                for (const tab of ids) {
                  // The local model accepts only complete safe projections returned by Rust.
                  workspace.restoreTab({ id: tab.id, title: tab.title }, tab.tree, tab.focused);
                }
                setSessions((current) => [...current, ...added]);
                setActiveTab(opened.active === null ? "hosts" : ids[opened.active]!.id);
                if (opened.active !== null) setFocusRequest({ id: ids[opened.active]!.focused });
                setView("hosts");
                void restoreForwards(opened.forwards);
              }}
            />
          ) : null}
          {windowError ? (
            <p role="alert" className="m-0 px-4 py-2 text-sm text-attention">
              {t("session.output.windowCloseFailed")}
            </p>
          ) : null}
          {view === "settings" ? (
            <InventoryContext.Provider value={inventory}>
              <SettingsView
                status={status}
                onStatus={onStatus}
                section={settingsSection}
                onSectionChange={setSettingsSection}
                setupRequest={setupRequest}
                teamEnabled={teamEnabled}
                onConnect={(target) => openSession(target, target.profileId)}
              />
            </InventoryContext.Provider>
          ) : activeTab !== "hosts" ? null : (
            <InventoryContext.Provider value={inventory}>
              <ForwardsContext.Provider value={forwards}>
                <ForwardOwnersContext.Provider value={forwardOwners}>
                  <main id="main" tabIndex={-1} className="h-full min-h-0 focus:outline-none">
                    <HostsHome
                      key={tunnelsRequest}
                      initialSection={tunnelsRequest ? "tunnels" : null}
                      manage
                      onConnect={openSession}
                      onViewOutput={viewOutput}
                      activeTerminals={activeTerminals}
                      openSshImportRequest={openSshImportRequest}
                      onImportStarted={() => setOpenSshImportRequest(0)}
                    />
                  </main>
                </ForwardOwnersContext.Provider>
              </ForwardsContext.Provider>
            </InventoryContext.Provider>
          )}
          <main
            hidden={view === "settings" || activeTab === "hosts"}
            aria-label={t("panes.workspace")}
            className="h-full min-h-0"
          >
            {currentIds.length > 1 ? (
              <div className="flex h-10 shrink-0 items-center justify-end gap-1 border-b border-border px-3">
                <Button
                  variant="ghost"
                  onClick={() => {
                    const id = workspace.moveFocus(-1);
                    if (id) selectPane(id, true);
                  }}
                >
                  {t("panes.previous")}
                </Button>
                <Button
                  variant="ghost"
                  onClick={() => {
                    const id = workspace.moveFocus(1);
                    if (id) selectPane(id, true);
                  }}
                >
                  {t("panes.next")}
                </Button>
                <IconButton
                  label={t(zoomed ? "panes.restore" : "panes.maximize")}
                  aria-keyshortcuts={info.platform === "macos" ? "Meta+Shift+M" : "Control+Shift+M"}
                  pressed={zoomed}
                  onClick={toggleZoom}
                >
                  {zoomed ? (
                    <Minimize2 aria-hidden="true" className="size-4" />
                  ) : (
                    <Maximize2 aria-hidden="true" className="size-4" />
                  )}
                </IconButton>
              </div>
            ) : null}
            <div
              className="min-h-0 overflow-auto overscroll-contain"
              style={{ height: currentIds.length > 1 ? "calc(100% - 2.5rem)" : "100%" }}
            >
              <div className="relative h-full w-full" style={{ minWidth: minimum.width, minHeight: minimum.height }}>
                {/* Stable siblings preserve terminal DOM and transport across layout changes. */}
                {sessions.map((session) => {
                  const rectangle = rectangles[session.id];
                  const owner = layout.panes.find((pane) => pane.id === session.id)?.tabId;
                  const tree = owner ? layout.layouts[owner] : null;
                  const splitIssue = session.snapshot
                    ? t("panes.offline")
                    : closingPanes.includes(session.id)
                      ? t("panes.closing")
                      : tree && (paneOrder(tree).length >= 8 || paneDepth(tree, session.id) >= 3)
                        ? t("panes.limit")
                        : undefined;
                  return (
                    <div
                      key={session.id}
                      hidden={view === "settings" || !rectangle}
                      data-pane-id={session.id}
                      ref={(element) => {
                        if (element) paneElements.current.set(session.id, element);
                        else paneElements.current.delete(session.id);
                      }}
                      onPointerDownCapture={() => selectPane(session.id)}
                      onFocusCapture={() => {
                        if (rectangle && view !== "settings") selectPane(session.id);
                      }}
                      className={`absolute min-h-0 min-w-0 border border-border ${layout.activePaneId === session.id ? "ring-1 ring-primary ring-inset" : ""}`}
                      style={
                        rectangle
                          ? {
                              left: `${rectangle.left}%`,
                              top: `${rectangle.top}%`,
                              width: `${rectangle.width}%`,
                              height: `${rectangle.height}%`,
                            }
                          : undefined
                      }
                    >
                      <SessionTerminal
                        target={session.target}
                        onConnect={(target) => openSession(target, target.profileId)}
                        label={session.label}
                        active={view !== "settings" && session.id === layout.activePaneId}
                        justSaved={session.justSaved}
                        reviewedRevision={session.reviewedRevision}
                        comparisonPeers={availablePeers}
                        onComparisonPeer={(peer) =>
                          setComparisonPeers((current) => {
                            if (peer) return { ...current, [session.id]: peer };
                            if (!current[session.id]) return current;
                            return { ...current, [session.id]: null };
                          })
                        }
                        savedOutput={session.snapshot}
                        savedTerminalProfile={session.terminalProfile}
                        sessionId={session.sessionId ?? session.id}
                        initialFiles={session.initialFiles}
                        onFilesChange={(files) =>
                          setSessions((current) =>
                            current.map((pane) => (pane.id === session.id ? { ...pane, files } : pane)),
                          )
                        }
                        forwardRuntime={forwards}
                        splitIssue={splitIssue}
                        onSplit={(direction) => split(session.id, direction)}
                        registerFocus={(focus) => {
                          focusControllers.current.set(session.id, focus);
                          return () => {
                            if (focusControllers.current.get(session.id) === focus)
                              focusControllers.current.delete(session.id);
                          };
                        }}
                        registerFiles={(open) => {
                          fileOpeners.current.set(session.id, open);
                          return () => {
                            if (fileOpeners.current.get(session.id) === open) fileOpeners.current.delete(session.id);
                          };
                        }}
                        registerSnippetTarget={(target) => {
                          snippetTargets.current.set(session.id, target);
                          return () => {
                            if (snippetTargets.current.get(session.id) === target)
                              snippetTargets.current.delete(session.id);
                          };
                        }}
                        getSnippetTargets={() =>
                          orderedTabs.flatMap((tab, tabIndex) =>
                            paneOrder(layout.layouts[tab.id]!).flatMap((id, paneIndex) => {
                              const target = snippetTargets.current.get(id)?.();
                              return target
                                ? [{ ...target, location: { tab: tabIndex + 1, pane: paneIndex + 1 } }]
                                : [];
                            }),
                          )
                        }
                        onClose={(discard) => closeSession(session.id, discard)}
                        onShellExit={() => {
                          // A sibling completing its save re-renders the workspace and retries this pane.
                          if (closingTabs.current) return false;
                          void closeSessions([session.id], false, true);
                          return true;
                        }}
                        registerClose={(close) => {
                          closeControllers.current.set(session.id, close);
                          return () => {
                            if (closeControllers.current.get(session.id) === close)
                              closeControllers.current.delete(session.id);
                          };
                        }}
                        onBackgroundOutput={
                          rectangle && view !== "settings"
                            ? undefined
                            : () =>
                                setUnread((current) =>
                                  current.includes(session.id) ? current : [...current, session.id],
                                )
                        }
                        onStateChange={(state, live) => {
                          if (state === "connecting" || state === "reconnecting")
                            setUnread((current) =>
                              current.includes(session.id) ? current.filter((id) => id !== session.id) : current,
                            );
                          setStates((current) => ({ ...current, [session.id]: { state, live } }));
                        }}
                        onLabelChange={(label, identity, hostId, revision) =>
                          setSessions((current) =>
                            current.map((pane) =>
                              pane.id === session.id &&
                              (pane.label !== label ||
                                pane.identity !== identity ||
                                pane.hostId !== hostId ||
                                pane.revision !== revision)
                                ? { ...pane, label, identity, hostId, revision }
                                : pane,
                            ),
                          )
                        }
                        onOpenColors={() => {
                          setSettingsSection("terminal");
                          setView("settings");
                        }}
                      />
                    </div>
                  );
                })}
              </div>
            </div>
          </main>
        </div>
      </div>
    </Frame>
  );
}
