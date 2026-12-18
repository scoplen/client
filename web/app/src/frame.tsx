// SPDX-License-Identifier: Apache-2.0
import { Button, HostEgg, IconButton, Mark, useContextMenu, type MarkMood } from "@scoplen/ui";
import { Bell, PanelsTopLeft, Search, Settings, X } from "lucide-react";
import { useLayoutEffect, useRef, type ReactNode } from "react";
import { useI18n } from "./i18n";
import type { Platform } from "./ipc/bindings";
import type { SessionState } from "./session";
import { ProfileSwitcher } from "./account-profiles";

export interface FrameTab {
  id: string;
  label: string;
  /** For a session tab: what the connection is doing, shown on the host's egg. */
  state?: SessionState;
  ringing?: boolean;
  /** For a session tab: the login, so the tab's egg matches the host's. */
  seed?: string;
}

/** The face a session tab's egg makes for each connection state. */
const faces: Record<SessionState, { mood: MarkMood; active: boolean; attention: boolean }> = {
  verifying: { mood: "awake", active: true, attention: false },
  trusting: { mood: "awake", active: true, attention: true },
  command: { mood: "awake", active: true, attention: true },
  passphrase: { mood: "awake", active: true, attention: true },
  keyboardInteractive: { mood: "awake", active: true, attention: true },
  connecting: { mood: "awake", active: true, attention: false },
  reconnecting: { mood: "awake", active: true, attention: false },
  connected: { mood: "rest", active: true, attention: false },
  closed: { mood: "closed", active: false, attention: false },
  failed: { mood: "low", active: false, attention: true },
};

/**
 * The window: a strip of tabs above the content. The first tab is always
 * Hosts, led by the mark; each session adds a tab led by its host's egg,
 * whose face shows the connection (eyes wide while connecting, asleep when
 * closed). The strip is the title bar, leaving room for macOS traffic lights
 * or Windows controls. Dragging its empty space moves the window.
 */
export function Frame({
  platform,
  tabs,
  active,
  onTab,
  onSettings,
  onSync,
  settingsActive,
  onCloseTabs,
  onDuplicate,
  onWorkspaces,
  workspacesBusy = false,
  onFind,
  children,
}: {
  platform: Platform;
  tabs: FrameTab[];
  active: string;
  onTab: (id: string) => void;
  onSettings: () => void;
  onSync?: () => void;
  settingsActive: boolean;
  /** Closes these session tabs (the Hosts tab cannot be closed). */
  onCloseTabs?: (ids: string[]) => void;
  /** Opens another session to the same login as this tab. */
  onDuplicate?: (id: string) => void;
  /** Manage saved tabs without changing the currently selected terminal. */
  onWorkspaces?: () => void;
  workspacesBusy?: boolean;
  onFind?: () => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const menu = useContextMenu();
  const sessionIds = tabs.slice(1).map((tab) => tab.id);
  const activeTab = useRef<HTMLDivElement>(null);
  const activeLabel = tabs.find((tab) => tab.id === active)?.label;
  useLayoutEffect(() => {
    activeTab.current?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, [active, activeLabel, settingsActive]);
  const controls = `${platform === "macos" ? "pl-[5.75rem]" : "pl-2"} ${platform === "windows" ? "pr-[8.625rem]" : "pr-2"}`;
  return (
    <div className="isolate flex h-screen flex-col bg-background text-foreground">
      <header
        data-tauri-drag-region
        className={`flex shrink-0 flex-wrap items-center border-b-(length:--scoplen-border-width) border-border bg-raised/45 overflow-hidden max-md:px-0 md:h-12 md:flex-nowrap md:gap-1.5 ${controls}`}
      >
        <div
          role="tablist"
          aria-label={t("frame.tabs")}
          className="scoplen-tab-strip order-last flex w-full min-w-0 scroll-px-6 items-center gap-1 overflow-x-auto overflow-y-hidden px-2 py-1.5 md:order-first md:-my-1.5 md:w-auto md:pr-1.5 md:pl-0.5"
        >
          {tabs.map((tab, index) => {
            const selected = tab.id === active && !settingsActive;
            const face = tab.state ? faces[tab.state] : null;
            const closable = index > 0 && onCloseTabs;
            return (
              <div
                key={tab.id}
                ref={selected ? activeTab : null}
                className={[
                  "group/tab relative flex h-8 max-w-56 shrink-0 items-center rounded-md border-(length:--scoplen-border-width) border-transparent text-sm text-muted-foreground",
                  "transition-[background-color,color,box-shadow] duration-(--duration-state) hover:bg-inset hover:text-foreground",
                  "has-[[aria-selected=true]]:border-border has-[[aria-selected=true]]:bg-raised has-[[aria-selected=true]]:text-foreground has-[[aria-selected=true]]:shadow-(--scoplen-shadow-control)",
                  "has-[[aria-selected=true]]:after:absolute has-[[aria-selected=true]]:after:inset-x-3 has-[[aria-selected=true]]:after:-bottom-[0.1rem] has-[[aria-selected=true]]:after:h-0.5 has-[[aria-selected=true]]:after:rounded-full has-[[aria-selected=true]]:after:bg-primary",
                  index > 0 ? "scoplen-tab-in" : "",
                ].join(" ")}
                onAuxClick={(event) => {
                  if (closable && event.button === 1) onCloseTabs([tab.id]);
                }}
                onContextMenu={(event) => {
                  if (!closable) return menu(event, []);
                  const right = sessionIds.slice(sessionIds.indexOf(tab.id) + 1);
                  menu(event, [
                    ...(onDuplicate
                      ? [{ label: t("menu.duplicate"), onSelect: () => onDuplicate(tab.id) }, "separator" as const]
                      : []),
                    { label: t("menu.closeTab"), onSelect: () => onCloseTabs([tab.id]) },
                    {
                      label: t("menu.closeOthers"),
                      disabled: sessionIds.length < 2,
                      onSelect: () => onCloseTabs(sessionIds.filter((id) => id !== tab.id)),
                    },
                    { label: t("menu.closeRight"), disabled: right.length === 0, onSelect: () => onCloseTabs(right) },
                  ]);
                }}
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => onTab(tab.id)}
                  className={`flex h-full min-w-0 items-center gap-2 rounded-md pl-3 ${closable ? "pr-1.5" : "pr-3"}`}
                >
                  {index === 0 ? (
                    <Mark size="1.125rem" className={selected ? "text-primary" : ""} />
                  ) : tab.ringing ? (
                    <Bell aria-hidden="true" className="size-[1.125rem] shrink-0 text-primary" />
                  ) : (
                    <HostEgg
                      seed={tab.seed ?? tab.id}
                      size="1.125rem"
                      mood={face?.mood}
                      active={face?.active ?? selected}
                      attention={face?.attention}
                    />
                  )}
                  <span className="truncate">{tab.label}</span>
                  {tab.state ? <span className="sr-only">{t(`frame.state.${tab.state}`)}</span> : null}
                  {tab.ringing && <span className="sr-only">{t("session.bell")}</span>}
                </button>
                {closable ? (
                  <IconButton
                    label={t("frame.close", { name: tab.label })}
                    onClick={() => onCloseTabs([tab.id])}
                    className={`mr-1 size-5! rounded-sm! ${selected ? "" : "opacity-0 group-hover/tab:opacity-100 focus-visible:opacity-100"}`}
                  >
                    <X aria-hidden="true" className="size-3.5" />
                  </IconButton>
                ) : null}
              </div>
            );
          })}
        </div>
        <div
          data-tauri-drag-region
          className={`flex h-12 w-full min-w-0 items-center gap-1.5 max-[360px]:gap-0 md:contents ${controls}`}
        >
          <div data-tauri-drag-region className="h-full min-w-6 flex-1 max-[360px]:min-w-1" />
          {onFind ? (
            <IconButton
              label={t("palette.title")}
              onClick={onFind}
              aria-keyshortcuts={platform === "macos" ? "Meta+Shift+P" : "Control+Shift+P"}
            >
              <Search aria-hidden="true" className="size-4" />
            </IconButton>
          ) : null}
          <ProfileSwitcher onSync={onSync} />
          {onWorkspaces ? (
            <Button
              variant="ghost"
              aria-label={t("workspaces.title")}
              title={t("workspaces.title")}
              className="shrink-0 gap-1.5 px-2"
              onClick={onWorkspaces}
              disabled={workspacesBusy}
            >
              <PanelsTopLeft aria-hidden="true" className="size-4" />
              <span className="hidden sm:inline">{t("workspaces.title")}</span>
            </Button>
          ) : null}
          <IconButton label={t("frame.settings")} pressed={settingsActive} onClick={onSettings}>
            <Settings aria-hidden="true" className="size-4" />
          </IconButton>
        </div>
      </header>
      <div className="relative min-h-0 min-w-0 flex-1 overflow-hidden">{children}</div>
    </div>
  );
}
