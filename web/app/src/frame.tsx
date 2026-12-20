// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Field, HostEgg, IconButton, Mark, Select, useContextMenu, type MarkMood } from "@scoplen/ui";
import { Bell, PanelsTopLeft, Pin, Search, Settings, X } from "lucide-react";
import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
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
  pinned?: boolean;
  unread?: boolean;
  alias?: string;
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

function updateEdges(strip: HTMLElement) {
  const remaining = strip.scrollWidth - strip.clientWidth - strip.scrollLeft;
  strip.toggleAttribute("data-more-left", strip.scrollLeft > 1);
  strip.toggleAttribute("data-more-right", remaining > 1);
}

function reveal(tab: HTMLDivElement | null) {
  tab?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
}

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
  onPin,
  onRename,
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
  onPin?: (id: string, pinned: boolean) => void;
  onRename?: (id: string, alias: string | undefined) => void;
  /** Manage saved tabs without changing the currently selected terminal. */
  onWorkspaces?: () => void;
  workspacesBusy?: boolean;
  onFind?: () => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const menu = useContextMenu();
  const [rename, setRename] = useState<{ id: string; draft: string } | null>(null);
  const renameTab = tabs.find((tab) => tab.id === rename?.id);
  const renameForm = useId();
  const applyName = (name?: string) => {
    if (renameTab) onRename?.(renameTab.id, name);
    setRename(null);
  };
  const activeIndex = tabs.findIndex((tab) => tab.id === active);
  const activeTab = useRef<HTMLDivElement>(null);
  const space = useRef<HTMLDivElement>(null);
  const viewport = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const [overflow, setOverflow] = useState(false);
  const activeLabel = tabs[activeIndex]?.alias ?? tabs[activeIndex]?.label;
  useLayoutEffect(() => {
    if (!space.current || !list.current || !viewport.current || typeof ResizeObserver === "undefined") return;
    const available = space.current;
    const content = list.current;
    const strip = viewport.current;
    // Measure the full allocation, independent of the picker's own width.
    const observer = new ResizeObserver(() => {
      setOverflow(content.offsetWidth > available.clientWidth);
      reveal(activeTab.current);
      updateEdges(strip);
    });
    observer.observe(available);
    observer.observe(content);
    observer.observe(strip);
    return () => observer.disconnect();
  }, []);
  useLayoutEffect(() => {
    reveal(activeTab.current);
  }, [active, activeLabel, activeIndex, settingsActive]);
  const controls = `${platform === "macos" ? "pl-[5.75rem]" : "pl-2"} ${platform === "windows" ? "pr-[8.625rem]" : "pr-2"}`;
  return (
    <div className="isolate flex h-screen flex-col bg-background text-foreground">
      <header
        data-tauri-drag-region
        className={`relative flex shrink-0 flex-wrap items-center overflow-hidden bg-raised/45 after:pointer-events-none after:absolute after:inset-x-0 after:bottom-0 after:h-(--scoplen-border-width) after:bg-border max-md:px-0 md:h-12 md:flex-nowrap md:gap-1.5 ${controls}`}
      >
        <div
          ref={space}
          data-tauri-drag-region
          className="order-last flex w-full min-w-0 items-center md:order-first md:w-auto md:flex-1"
        >
          <div
            ref={viewport}
            className="scoplen-tab-strip min-w-0 scroll-px-6 overflow-x-auto overflow-y-hidden"
            onScroll={(event) => updateEdges(event.currentTarget)}
            onWheel={(event) => {
              if (!overflow || event.ctrlKey || event.shiftKey || event.deltaX !== 0) return;
              const strip = event.currentTarget;
              const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? strip.clientWidth : 1;
              strip.scrollLeft += event.deltaY * unit;
            }}
          >
            <div
              ref={list}
              role="tablist"
              aria-label={t("frame.tabs")}
              data-tauri-drag-region
              className="flex h-12 w-max items-center gap-1 px-2 md:pr-1.5 md:pl-1"
            >
              {tabs.map((tab, index) => {
                const selected = tab.id === active && !settingsActive;
                const face = tab.state ? faces[tab.state] : null;
                const closable = index > 0 && !!onCloseTabs;
                const nickname = tab.alias ?? tab.label;
                const editName = () => setRename({ id: tab.id, draft: nickname });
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
                      if (closable && !tab.pinned && event.button === 1) onCloseTabs([tab.id]);
                    }}
                    onContextMenu={(event) => {
                      if (!closable) return menu(event, []);
                      const others = tabs
                        .slice(1)
                        .filter((item) => !item.pinned && item.id !== tab.id)
                        .map((item) => item.id);
                      const right = tabs
                        .slice(index + 1)
                        .filter((item) => !item.pinned)
                        .map((item) => item.id);
                      menu(event, [
                        ...(onRename ? [{ label: t("frame.rename"), shortcut: "F2", onSelect: editName }] : []),
                        ...(onPin
                          ? [
                              {
                                label: t(tab.pinned ? "frame.unpin" : "frame.pin"),
                                onSelect: () => onPin(tab.id, !tab.pinned),
                              },
                            ]
                          : []),
                        ...(onDuplicate
                          ? [{ label: t("menu.duplicate"), onSelect: () => onDuplicate(tab.id) }, "separator" as const]
                          : []),
                        { label: t("menu.closeTab"), onSelect: () => onCloseTabs([tab.id]) },
                        {
                          label: t("menu.closeOthers"),
                          disabled: others.length === 0,
                          onSelect: () => onCloseTabs(others),
                        },
                        {
                          label: t("menu.closeRight"),
                          disabled: right.length === 0,
                          onSelect: () => onCloseTabs(right),
                        },
                      ]);
                    }}
                  >
                    <button
                      type="button"
                      role="tab"
                      aria-selected={selected}
                      title={tab.alias ? nickname + " · " + tab.label : tab.label}
                      aria-keyshortcuts={index > 0 && index <= 9 ? "Alt+" + index : undefined}
                      onKeyDown={(event) => {
                        if (index && onRename && event.key === "F2" && !event.nativeEvent.isComposing) {
                          event.preventDefault();
                          editName();
                        }
                      }}
                      onClick={() => onTab(tab.id)}
                      className={`flex h-full min-w-0 items-center gap-2 rounded-md pl-3 ${closable && !tab.pinned ? "pr-1.5" : "pr-3"}`}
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
                      <span className="truncate">{nickname}</span>
                      {tab.pinned ? (
                        <>
                          <Pin aria-hidden="true" className="size-3 shrink-0" />
                          <span className="sr-only">{t("frame.pinned")}</span>
                        </>
                      ) : null}
                      {tab.unread ? (
                        <>
                          <span
                            aria-hidden="true"
                            className="absolute top-1 left-6 size-2 rounded-full bg-primary ring-2 ring-raised"
                          />
                          <span className="sr-only">{t("frame.unread")}</span>
                        </>
                      ) : null}
                      {tab.state ? <span className="sr-only">{t(`frame.state.${tab.state}`)}</span> : null}
                      {tab.ringing && <span className="sr-only">{t("session.bell")}</span>}
                    </button>
                    {closable && !tab.pinned ? (
                      <IconButton
                        label={t("frame.close", { name: nickname })}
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
          </div>
          {overflow && (
            <div className="shrink-0" onFocus={() => reveal(activeTab.current)}>
              <Select
                label={t("frame.tabs")}
                size="icon"
                value={settingsActive ? "" : active}
                options={tabs.map((tab, index) => ({
                  value: tab.id,
                  label: [
                    tab.alias ?? tab.label,
                    index || undefined,
                    tab.pinned && t("frame.pinned"),
                    tab.unread && t("frame.unread"),
                  ]
                    .filter(Boolean)
                    .join(" · "),
                }))}
                onValueChange={onTab}
              />
            </div>
          )}
        </div>
        <div
          data-tauri-drag-region
          className={`flex h-12 w-full min-w-0 items-center gap-1.5 max-[360px]:gap-0 md:contents ${controls}`}
        >
          <div data-tauri-drag-region className="h-full min-w-6 flex-1 max-[360px]:min-w-1 md:flex-none" />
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
      {rename && renameTab ? (
        <Dialog
          open
          onOpenChange={(open) => {
            if (!open) setRename(null);
          }}
          title={t("frame.rename")}
          closeLabel={t("frame.cancelRename")}
          footer={
            <>
              {renameTab.alias && (
                <Button variant="ghost" onClick={() => applyName()}>
                  {t("frame.resetName")}
                </Button>
              )}
              <Button variant="primary" type="submit" form={renameForm} disabled={!rename.draft.trim()}>
                {t("frame.applyName")}
              </Button>
            </>
          }
        >
          <form
            id={renameForm}
            onSubmit={(event) => {
              event.preventDefault();
              const name = rename.draft.trim();
              if (name) applyName(name === renameTab.label ? undefined : name);
            }}
          >
            <Field
              label={t("frame.name")}
              value={rename.draft}
              autoFocus
              autoComplete="off"
              maxLength={80}
              onFocus={(event) => event.currentTarget.select()}
              onChange={(event) => setRename({ id: rename.id, draft: event.currentTarget.value })}
            />
          </form>
        </Dialog>
      ) : null}
      <div className="relative min-h-0 min-w-0 flex-1 overflow-hidden">{children}</div>
    </div>
  );
}
