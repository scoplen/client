// SPDX-License-Identifier: Apache-2.0
import {
  Button,
  Confirm,
  HostEgg,
  IconButton,
  Mark,
  type MarkMood,
  Notice,
  Pick,
  SearchField,
  Tag,
  useContextMenu,
} from "@scoplen/ui";
import {
  Cable,
  Clock3,
  Copy,
  FileInput,
  Folder,
  FolderOpen,
  KeyRound,
  Plug,
  Plus,
  RotateCcw,
  Route,
  Server,
  SquareTerminal,
  Star,
  Trash2,
  UserRound,
} from "lucide-react";
import { useContext, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { useI18n } from "../i18n";
import { AddHostDialog } from "./add-host";
import { loginTitle, reviewedLogin, sshEndpoint } from "./connection-login";
import { QuickConnectForm } from "./quick-connect";
import { useOpenSshImport } from "./openssh-import";
import { useInventory, type GroupSummary, type HostSource, type HostSummary, type Id, type RecentSession } from "./api";
import { HostDetailsPanel } from "./host-details";
import { SavedScreenPreview } from "./saved-screen";
import { InventoryObjects } from "./objects";
import { routeText } from "./labels";
import type { ObjectSection } from "./objects";
import { useLoad, type Loaded } from "./use-load";
import { TunnelsHome } from "./tunnels";
import { ForwardsContext } from "../use-forwards";
import type { HostConnectionLogin, QuickConnectTarget, SessionTarget } from "../ipc/bindings";

type ManageSection = ObjectSection | "tunnels";
export type ActiveTerminal = { tab: number; pane: number; focus: () => void };

type Toast = { message: string; undo?: string; retryHost?: { host: HostSummary; login: HostConnectionLogin } } | null;

/**
 * The Hosts tab: where the inventory is, and the way into every session.
 * The sidebar stays in place; choosing a host list, or logins, keys, or
 * routes, changes what is shown beside it.
 */
export function HostsHome({
  manage = false,
  onConnect,
  onViewOutput,
  activeTerminals,
  initialSection = null,
  openSshImportRequest = 0,
  onImportStarted,
}: {
  /** Whether the logins, keys, and routes editors are offered. */
  manage?: boolean;
  onConnect?: (target: SessionTarget, label: string, justSaved?: boolean, reviewedRevision?: string) => void;
  onViewOutput?: (output: import("../ipc/bindings").SavedTerminalOutput) => void;
  activeTerminals?: ReadonlyMap<Id, ActiveTerminal>;
  initialSection?: ManageSection | null;
  openSshImportRequest?: number;
  onImportStarted?: () => void;
} = {}) {
  const { t } = useI18n();
  const api = useInventory();
  const [source, setSource] = useState<HostSource>({ kind: "all" });
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<{ id: Id; match?: HostSummary } | null>(null);
  const [objects, setObjects] = useState<ManageSection | null>(initialSection);
  const [adding, setAdding] = useState<QuickConnectTarget | "manual" | null>(null);
  const [deleting, setDeleting] = useState<HostSummary | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [toast, setToast] = useState<Toast>(null);
  const importing = useOpenSshImport((message) => setToast({ message }));
  const { start: startOpenSshImport } = importing;
  const openedImportRequest = useRef(0);
  useEffect(() => {
    if (openSshImportRequest === openedImportRequest.current) return;
    openedImportRequest.current = openSshImportRequest;
    if (!openSshImportRequest) return;
    onImportStarted?.();
    void startOpenSshImport();
  }, [openSshImportRequest, onImportStarted, startOpenSshImport]);
  const [forgetting, setForgetting] = useState<RecentSession | null>(null);
  const forgetTrigger = useRef<HTMLButtonElement | null>(null);
  const [reconnectBusy, setReconnectBusy] = useState<Id | null>(null);
  const search = useRef<HTMLInputElement>(null);
  const connectRequest = useRef(0);
  const [searchRevision, setSearchRevision] = useState(0);

  useLayoutEffect(
    () => () => {
      connectRequest.current += 1;
    },
    [api, objects, source],
  );

  const sourceKey = source.kind === "group" ? `group:${source.id}` : source.kind;
  const areas = useLoad(() => api.areas(), "areas");
  const groups = useLoad(() => api.groups(), "groups");
  const hosts = useLoad(() => api.hosts(source, query.trim()), `${sourceKey}|${searchRevision}|${query.trim()}`);
  const recentSessions = useLoad(() => api.recentSessions(), "recent-sessions");

  const groupList = groups.state === "ready" ? groups.data : [];
  const matchedHost = selected?.match;
  const title =
    source.kind === "all"
      ? t("hosts.title")
      : source.kind === "favorites"
        ? t("hosts.favorites")
        : source.kind === "recent"
          ? t("hosts.recent")
          : (groupList.find((g) => g.id === source.id)?.name ?? t("hosts.groups"));

  const confirmDelete = async () => {
    if (!deleting) return;
    setDeleteBusy(true);
    const outcome = await api.deleteHost(deleting.id);
    setDeleteBusy(false);
    setDeleting(null);
    if (outcome.status === "ok") {
      if (selected?.id === deleting.id) setSelected(null);
      setToast({ message: t("delete.done", { name: deleting.name }), undo: outcome.data.token });
    } else {
      setToast({
        message: `${t("failed.body")} ${t("startup.error.reference", { reference: outcome.error.reference })}`,
      });
    }
  };

  const reconnect = async (sessionId: Id) => {
    if (reconnectBusy || !onConnect) return;
    const request = ++connectRequest.current;
    setReconnectBusy(sessionId);
    try {
      const outcome = await api.reconnectSession(sessionId);
      if (request !== connectRequest.current) return;
      if (outcome.status === "ok") {
        onConnect(outcome.data.target, `${outcome.data.hostName} · ${outcome.data.loginName}`);
      } else {
        const message =
          outcome.error.kind === "failed"
            ? `${t("failed.body")} ${t("startup.error.reference", { reference: outcome.error.reference })}`
            : t("hosts.recentSessions.reconnectFailed");
        setToast({ message });
      }
    } catch {
      if (request === connectRequest.current) setToast({ message: t("hosts.recentSessions.reconnectFailed") });
    } finally {
      setReconnectBusy(null);
    }
  };

  const viewOutput = async (sessionId: Id) => {
    if (reconnectBusy || !onViewOutput) return;
    const request = ++connectRequest.current;
    setReconnectBusy(sessionId);
    try {
      const outcome = await api.savedOutput(sessionId);
      if (request !== connectRequest.current) return;
      if (outcome.status === "ok") onViewOutput(outcome.data);
      else setToast({ message: t("session.output.unavailable") });
    } catch {
      if (request === connectRequest.current) setToast({ message: t("session.output.unavailable") });
    } finally {
      setReconnectBusy(null);
    }
  };

  const forgetSession = async () => {
    if (!forgetting || reconnectBusy) return;
    setReconnectBusy(forgetting.id);
    try {
      const result = await api.forgetSession(forgetting.id);
      if (result.status === "ok") forgetTrigger.current = null;
      setToast({
        message: t(result.status === "ok" ? "hosts.recentSessions.forgotten" : "hosts.recentSessions.forgetFailed"),
      });
    } catch {
      setToast({ message: t("hosts.recentSessions.forgetFailed") });
    } finally {
      setForgetting(null);
      setReconnectBusy(null);
    }
  };

  const connectHost = async (host: HostSummary, shownLogin: HostConnectionLogin) => {
    const request = ++connectRequest.current;
    const retryHost = { host, login: shownLogin };
    setToast((current) => (current?.retryHost ? null : current));
    let outcome;
    try {
      outcome = await api.host(host.id);
    } catch {
      if (request === connectRequest.current) {
        setToast({ message: t("hosts.connect.failed", { name: host.name }), retryHost });
      }
      return;
    }
    if (request !== connectRequest.current) return;
    if (outcome.status === "error") {
      setToast({
        message: `${t("hosts.connect.failed", { name: host.name })} ${t("startup.error.reference", { reference: outcome.error.reference })}`,
        retryHost,
      });
      return;
    }
    const login = reviewedLogin(outcome.data, host, shownLogin);
    if (!login) {
      setSearchRevision((value) => value + 1);
      setToast({ message: t("hosts.connect.unavailable", { name: host.name }), retryHost });
      return;
    }
    onConnect?.(
      { kind: "personal", profileId: login.id },
      `${outcome.data!.name} · ${login.name ?? login.username}`,
      false,
      login.revision,
    );
  };

  const onListKeyDown = (event: KeyboardEvent) => {
    // "/" focuses the search, as in many lists, unless the user is typing.
    if (
      event.key === "/" &&
      event.target instanceof HTMLElement &&
      !event.target.closest('input, textarea, [contenteditable="true"], [role="dialog"], [role="alertdialog"]')
    ) {
      event.preventDefault();
      search.current?.focus();
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col md:flex-row" onKeyDown={onListKeyDown}>
      <Sidebar
        source={source}
        onSource={(next) => {
          setSource(next);
          setSelected(null);
          setObjects(null);
        }}
        objects={objects}
        favorites={areas.state === "ready" && areas.data.favorites}
        recent={areas.state === "ready" && areas.data.recent}
        groups={areas.state === "ready" && areas.data.groups ? groupList : []}
        keys={areas.state === "ready" && areas.data.keys}
        routes={areas.state === "ready" && areas.data.routes}
        onOpenObjects={manage ? setObjects : undefined}
      />

      {objects ? (
        <div className="min-w-0 flex-1">
          {objects === "tunnels" ? (
            <TunnelsHome />
          ) : (
            <InventoryObjects key={objects} section={objects} embedded onBack={() => setObjects(null)} />
          )}
        </div>
      ) : (
        <>
          <section aria-labelledby="hosts-title" className="@container flex min-w-0 flex-1 flex-col">
            <header className="flex flex-wrap items-center gap-x-4 gap-y-3 border-b border-border/70 bg-background/70 px-6 pt-6 pb-4">
              <div className="flex min-w-0 basis-full items-baseline gap-3 @xl:flex-1">
                <h1 id="hosts-title" className="ui-display truncate text-2xl" title={title}>
                  {title}
                </h1>
                {hosts.state === "ready" ? (
                  <span className="shrink-0 rounded-full bg-inset px-2 py-0.5 text-xs font-medium text-muted-foreground tabular-nums">
                    {t("hosts.count", { count: hosts.data.length })}
                  </span>
                ) : null}
              </div>
              <SearchField
                ref={search}
                label={t("hosts.search")}
                placeholder={t("hosts.search")}
                clearLabel={t("hosts.search.clear")}
                value={query}
                onChange={(value) => {
                  setQuery(value);
                  setSelected(null);
                }}
                className="min-w-40 flex-1 basis-40 @xl:max-w-48 @2xl:max-w-64"
              />
              <Button variant="primary" onClick={() => setAdding("manual")} className="gap-1.5 pl-3">
                <Plus aria-hidden="true" className="size-4" />
                {t("hosts.add")}
              </Button>
            </header>

            <div className="min-h-0 flex-1 overflow-y-auto px-5 pb-8 pt-2">
              {source.kind === "recent" ? (
                <RecentSessionSection
                  sessions={recentSessions}
                  activeTerminals={activeTerminals}
                  onSelect={(id) => setSelected({ id })}
                  onReconnect={onConnect ? reconnect : undefined}
                  onViewOutput={onViewOutput ? viewOutput : undefined}
                  onForget={(session, button) => {
                    forgetTrigger.current = button;
                    setForgetting(session);
                  }}
                  reconnectBusy={reconnectBusy}
                />
              ) : null}
              {hosts.state === "loading" ? (
                <p className="sr-only" role="status">
                  {t("hosts.loading")}
                </p>
              ) : null}
              {hosts.state === "failed" ? (
                <Empty mood="low" attention>
                  <p role="alert" className="max-w-sm text-attention">
                    {t("failed.body")} {t("startup.error.reference", { reference: hosts.reference })}
                  </p>
                </Empty>
              ) : null}
              {hosts.state === "ready" ? (
                <HostList
                  hosts={hosts.data}
                  selected={selected?.id ?? null}
                  onSelect={(id) =>
                    setSelected({ id, match: hosts.data.find((host) => host.id === id && host.loginMatch) })
                  }
                  onFavorite={(host) => void api.setFavorite(host.id, !host.favorite)}
                  onConnect={onConnect ? (host, login) => void connectHost(host, login) : undefined}
                  onDelete={setDeleting}
                  empty={
                    query.trim() !== "" ? (
                      <Empty mood="awake" look={{ x: -0.8, y: 0.2 }}>
                        <p>{t("hosts.noMatch", { query: query.trim() })}</p>
                        <Button variant="ghost" className="mt-3" onClick={() => setQuery("")}>
                          {t("hosts.noMatch.clear")}
                        </Button>
                      </Empty>
                    ) : source.kind === "all" ? (
                      <Empty mood="awake" look={{ x: 0, y: -0.7 }} large>
                        <h2 className="ui-display text-xl text-foreground">{t("quick.first")}</h2>
                        <div className="mt-5 w-full max-w-lg">
                          <QuickConnectForm onReview={setAdding} />
                          <div className="mt-4 flex flex-wrap justify-center gap-2">
                            <Button className="gap-1.5" busy={importing.busy} onClick={() => void importing.start()}>
                              <FileInput aria-hidden="true" className="size-4" />
                              {t("hosts.importOpenSsh")}
                            </Button>
                          </div>
                          {importing.error ? (
                            <p role="alert" className="mt-3 text-attention">
                              {importing.error}
                            </p>
                          ) : null}
                        </div>
                      </Empty>
                    ) : (
                      <Empty>
                        <p>
                          {source.kind === "favorites"
                            ? t("hosts.empty.favorites")
                            : source.kind === "recent"
                              ? t("hosts.empty.recent")
                              : t("hosts.empty.group")}
                        </p>
                      </Empty>
                    )
                  }
                />
              ) : null}
            </div>
          </section>

          {selected ? (
            <HostDetailsPanel
              id={selected.id}
              groups={groupList}
              matchingLogins={matchedHost?.connectionLogins.map((login) => login.id)}
              onClose={() => setSelected(null)}
              onDelete={(host) => setDeleting(host)}
              onConnect={
                onConnect
                  ? (profileId, label) => {
                      if (!matchedHost) {
                        onConnect({ kind: "personal", profileId }, label);
                        return;
                      }
                      const login = matchedHost.connectionLogins.find((candidate) => candidate.id === profileId);
                      if (login) void connectHost(matchedHost, login);
                    }
                  : undefined
              }
            />
          ) : null}
        </>
      )}

      {adding ? (
        <AddHostDialog
          open
          initial={adding === "manual" ? undefined : adding}
          canConnect={!!onConnect}
          onOpenChange={(open) => !open && setAdding(null)}
          onAdded={(host, connect) => {
            setSelected({ id: host.id });
            setToast({ message: t("add.done", { name: host.name }) });
            const login = host.logins.length === 1 ? host.logins[0] : host.logins.find((login) => login.isDefault);
            if (connect && login)
              onConnect?.(
                { kind: "personal", profileId: login.id },
                `${host.name} · ${login.name ?? login.username}`,
                true,
              );
          }}
        />
      ) : null}
      {importing.dialog}

      <Confirm
        open={deleting !== null}
        onOpenChange={(open) => !open && setDeleting(null)}
        title={t("delete.title", { name: deleting?.name ?? "" })}
        body={<p className="m-0">{t("delete.body")}</p>}
        confirmLabel={t("delete.confirm")}
        cancelLabel={t("delete.cancel")}
        onConfirm={() => void confirmDelete()}
        busy={deleteBusy}
        destructive
      />

      <Confirm
        open={forgetting !== null}
        onOpenChange={(open) => !open && !reconnectBusy && setForgetting(null)}
        title={t("hosts.recentSessions.forgetTitle", { name: forgetting?.hostName ?? "" })}
        body={<p className="m-0">{t("hosts.recentSessions.forgetBody")}</p>}
        confirmLabel={t("hosts.recentSessions.forgetConfirm")}
        finalFocus={() => (forgetTrigger.current?.isConnected ? forgetTrigger.current : search.current)}
        cancelLabel={t("delete.cancel")}
        onConfirm={() => void forgetSession()}
        busy={reconnectBusy !== null}
        destructive
      />
      {toast ? (
        <Notice
          message={toast.message}
          onDismiss={() => setToast(null)}
          action={
            toast.undo
              ? {
                  label: t("delete.undo"),
                  onAction: () => {
                    const token = toast.undo!;
                    setToast(null);
                    void api.undoDelete(token);
                  },
                }
              : toast.retryHost
                ? {
                    label: t("startup.error.retry"),
                    onAction: () => {
                      if (toast.retryHost) void connectHost(toast.retryHost.host, toast.retryHost.login);
                    },
                  }
                : undefined
          }
        />
      ) : null}
    </div>
  );
}

/**
 * An empty or failed list: the mark, looking at what to do next (or down,
 * when something failed), above the words and actions.
 */
function Empty({
  children,
  mood = "rest",
  look,
  large,
  attention,
}: {
  children: React.ReactNode;
  mood?: MarkMood;
  look?: { x: number; y: number };
  large?: boolean;
  attention?: boolean;
}) {
  return (
    <div className="scoplen-rise flex flex-col items-center px-6 py-16 text-center text-sm text-muted-foreground">
      <Mark
        size={large ? "4.5rem" : "3rem"}
        mood={mood}
        look={look}
        className={`mb-5 ${attention ? "text-attention" : large ? "text-primary" : "text-egg"}`}
      />
      {children}
    </div>
  );
}

function RecentSessionSection({
  sessions,
  activeTerminals,
  onSelect,
  onReconnect,
  onViewOutput,
  onForget,
  reconnectBusy,
}: {
  sessions: Loaded<RecentSession[]>;
  activeTerminals?: ReadonlyMap<Id, ActiveTerminal>;
  onSelect: (id: Id) => void;
  onForget: (session: RecentSession, button: HTMLButtonElement) => void;
  onReconnect?: (id: Id) => void;
  onViewOutput?: (id: Id) => void;
  reconnectBusy: Id | null;
}) {
  const { t } = useI18n();
  if (sessions.state === "loading") {
    return (
      <p className="sr-only" role="status">
        {t("hosts.recentSessions.loading")}
      </p>
    );
  }
  if (sessions.state === "failed") {
    return (
      <p role="alert" className="px-3 py-3 text-sm text-attention">
        {t("failed.body")} {t("startup.error.reference", { reference: sessions.reference })}
      </p>
    );
  }
  return (
    <section aria-labelledby="recent-sessions-title" className="border-b border-border px-3 pt-1 pb-4">
      <h2 id="recent-sessions-title" className="px-3 pb-2 text-xs font-medium text-muted-foreground">
        {t("hosts.recentSessions")}
      </h2>
      {sessions.data.length === 0 ? (
        <p className="px-3 text-sm text-muted-foreground">{t("hosts.recentSessions.empty")}</p>
      ) : (
        <ul aria-label={t("hosts.recentSessions")} className="m-0 flex list-none flex-col p-0">
          {sessions.data.map((session) => (
            <RecentSessionRow
              key={session.id}
              session={session}
              terminal={activeTerminals?.get(session.id)}
              onSelect={onSelect}
              onReconnect={onReconnect}
              onViewOutput={onViewOutput}
              onForget={onForget}
              reconnectBusy={reconnectBusy}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

function RecentSessionRow({
  session,
  terminal,
  onSelect,
  onReconnect,
  onViewOutput,
  onForget,
  reconnectBusy,
}: {
  session: RecentSession;
  terminal?: ActiveTerminal;
  onSelect: (id: Id) => void;
  onForget: (session: RecentSession, button: HTMLButtonElement) => void;
  onReconnect?: (id: Id) => void;
  onViewOutput?: (id: Id) => void;
  reconnectBusy: Id | null;
}) {
  const { t } = useI18n();
  const status = session.outcome ?? (session.ownershipUnknown ? "unknown" : "open");
  const active = session.kind === "terminal" && status === "open" && session.endedAt === null ? terminal : undefined;
  const location = active ? t("palette.location", { tab: active.tab, pane: active.pane }) : "";
  const date = new Date(Number(session.startedAt));
  const formatted = Number.isNaN(date.getTime()) ? "" : date.toLocaleString();
  const team = session.target.kind !== "personal" ? session.target.source : null;
  const Kind = session.kind === "terminal" ? SquareTerminal : session.kind === "files" ? FolderOpen : Cable;
  const kind = t(`hosts.recentSessions.kind.${session.kind}`);
  const content = (
    <>
      <span className="flex min-w-0 items-center gap-2">
        <span className="truncate text-sm font-medium text-foreground">{session.hostName}</span>
        <span className="order-first shrink-0 text-muted-foreground" title={kind}>
          <Kind aria-hidden="true" className="size-4" />
          <span className="sr-only">{kind}</span>
        </span>
      </span>
      {team ? (
        <span className="break-all pl-6 text-xs text-muted-foreground">
          {t("teams.title")} · {team.organizationId} · {team.origin}
        </span>
      ) : null}
      <span className="flex min-w-0 items-center justify-between gap-3 pl-6 text-xs text-muted-foreground">
        <span className="truncate font-mono">
          {session.username ? `${session.username}@` : ""}
          {session.address}
          {session.port !== 22 ? `:${session.port}` : ""}
        </span>
        <span className={status === "failed" ? "shrink-0 text-attention" : "shrink-0"}>
          {t(`hosts.recentSessions.${status}`)}
        </span>
      </span>
      <span className="flex flex-wrap items-center justify-between gap-x-3 pl-6 text-xs text-muted-foreground">
        {formatted ? <time dateTime={date.toISOString()}>{formatted}</time> : null}
        {location && <span>{location}</span>}
      </span>
    </>
  );
  return (
    <li className="group flex flex-wrap items-center justify-end rounded-md hover:bg-inset/60">
      {team ? (
        <div className="flex min-w-0 grow basis-full flex-col gap-0.5 px-3 py-2 @md:basis-0">{content}</div>
      ) : (
        <button
          type="button"
          onClick={() => onSelect(session.hostId)}
          className="flex min-w-0 grow basis-full flex-col gap-0.5 rounded-md px-3 py-2 text-left focus-visible:outline-offset-0 @md:basis-0"
        >
          {content}
        </button>
      )}
      {active ? (
        <Button
          variant="ghost"
          aria-label={t("hosts.recentSessions.goLabel", { name: session.hostName, location })}
          disabled={reconnectBusy !== null}
          onClick={active.focus}
          className="mr-1 shrink-0 px-2 text-xs"
        >
          {t("hosts.recentSessions.go")}
        </Button>
      ) : null}
      {onViewOutput && session.kind === "terminal" && session.hasSavedOutput ? (
        <>
          <SavedScreenPreview session={session} disabled={reconnectBusy !== null} />
          <Button
            variant="ghost"
            disabled={reconnectBusy !== null}
            onClick={() => onViewOutput(session.id)}
            className="mr-1 shrink-0 px-2 text-xs"
          >
            {t("session.output.view")}
          </Button>
        </>
      ) : null}
      {onReconnect && session.kind === "terminal" && session.outcome !== null && session.endedAt !== null ? (
        <IconButton
          label={t("hosts.recentSessions.reconnect", { name: session.hostName })}
          onClick={() => onReconnect(session.id)}
          disabled={reconnectBusy !== null}
          className="mr-1 focus-visible:opacity-100 md:opacity-0 md:group-focus-within:opacity-100 md:group-hover:opacity-100"
        >
          <RotateCcw aria-hidden="true" className="size-4" />
        </IconButton>
      ) : null}
      {session.endedAt !== null && session.outcome !== null ? (
        <IconButton
          label={t("hosts.recentSessions.forget", { name: session.hostName })}
          onClick={(event) => onForget(session, event.currentTarget)}
          disabled={reconnectBusy !== null}
          className="mr-1 focus-visible:opacity-100 md:opacity-0 md:group-focus-within:opacity-100 md:group-hover:opacity-100"
        >
          <Trash2 aria-hidden="true" className="size-4" />
        </IconButton>
      ) : null}
    </li>
  );
}

function ObjectItem({ current, onClick, children }: { current: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <span className="relative block">
      {current ? <Pick /> : null}
      <button type="button" aria-current={current ? "page" : undefined} onClick={onClick} className={sideItem}>
        {children}
      </button>
    </span>
  );
}

const sourceIcons = { all: Server, favorites: Star, recent: Clock3, group: Folder };

const sideItem =
  "flex h-8 w-auto items-center gap-2.5 truncate rounded-md pr-3 pl-3.5 text-left text-sm text-muted-foreground transition-colors duration-(--duration-micro) hover:bg-inset hover:text-foreground aria-[current=page]:bg-raised aria-[current=page]:font-medium aria-[current=page]:text-foreground aria-[current=page]:shadow-(--scoplen-shadow-card) md:w-full";

function Sidebar({
  source,
  onSource,
  favorites,
  recent,
  groups,
  keys,
  routes,
  objects,
  onOpenObjects,
}: {
  source: HostSource;
  onSource: (source: HostSource) => void;
  favorites: boolean;
  recent: boolean;
  groups: GroupSummary[];
  keys: boolean;
  routes: boolean;
  objects: ManageSection | null;
  onOpenObjects?: (section: ManageSection) => void;
}) {
  const { t } = useI18n();
  const forwards = useContext(ForwardsContext);
  const attention =
    forwards?.snapshots.filter((run) => run.phase === "preparing" && run.preparation && "promptId" in run.preparation)
      .length ?? 0;
  const is = (other: HostSource) =>
    objects === null &&
    other.kind === source.kind &&
    (other.kind !== "group" || (source.kind === "group" && source.id === other.id));
  const item = (label: string, target: HostSource, depth = 0, count?: number) => {
    const Icon = sourceIcons[target.kind];
    return (
      <li key={target.kind === "group" ? target.id : target.kind} className="relative shrink-0">
        {is(target) ? <Pick /> : null}
        <button
          type="button"
          aria-current={is(target) ? "page" : undefined}
          onClick={() => onSource(target)}
          style={{ paddingLeft: `${0.875 + depth * 0.875}rem` }}
          className={sideItem}
        >
          <Icon aria-hidden="true" className="size-4 shrink-0" />
          <span className="truncate">{label}</span>
          {count !== undefined ? (
            <span aria-hidden="true" className="ml-auto pl-2 text-xs tabular-nums opacity-70">
              {count}
            </span>
          ) : null}
        </button>
      </li>
    );
  };

  // Groups nested under their parents, depth first.
  const ordered: { group: GroupSummary; depth: number }[] = [];
  const visit = (parent: Id | null, depth: number) => {
    for (const group of groups.filter((g) => g.parent === parent).sort((a, b) => a.name.localeCompare(b.name))) {
      ordered.push({ group, depth });
      visit(group.id, depth + 1);
    }
  };
  visit(null, 0);

  return (
    <nav
      aria-label={t("hosts.sidebar")}
      className="flex max-w-full shrink-0 items-center gap-3 overflow-x-auto border-b-(length:--scoplen-border-width) border-border bg-inset/25 px-3 py-2 md:w-60 md:flex-col md:items-stretch md:overflow-y-auto md:border-r-(length:--scoplen-border-width) md:border-b-0 md:py-5"
    >
      <ul className="m-0 flex shrink-0 list-none gap-0.5 p-0 md:flex-col">
        {item(t("hosts.title"), { kind: "all" })}
        {favorites ? item(t("hosts.favorites"), { kind: "favorites" }) : null}
        {recent ? item(t("hosts.recent"), { kind: "recent" }) : null}
      </ul>
      {ordered.length > 0 ? (
        <div className="shrink-0 border-l border-border pl-3 md:border-t md:border-l-0 md:pt-3 md:pl-0">
          <h2 className="sr-only">{t("hosts.groups")}</h2>
          <ul className="m-0 flex list-none gap-0.5 p-0 md:flex-col">
            {ordered.map(({ group, depth }) =>
              item(group.name, { kind: "group", id: group.id }, depth, group.hostCount),
            )}
          </ul>
        </div>
      ) : null}
      {onOpenObjects ? (
        <div className="shrink-0 border-l border-border pl-3 md:border-t md:border-l-0 md:pt-3 md:pl-0">
          <h2 className="sr-only">{t("hosts.manage")}</h2>
          <ul className="m-0 flex list-none gap-0.5 p-0 md:flex-col">
            <li className="shrink-0">
              <ObjectItem current={objects === "logins"} onClick={() => onOpenObjects("logins")}>
                <UserRound aria-hidden="true" className="size-4 shrink-0" />
                {t("frame.logins")}
              </ObjectItem>
            </li>
            <li className="shrink-0">
              <ObjectItem current={objects === "tunnels"} onClick={() => onOpenObjects("tunnels")}>
                <Cable aria-hidden="true" className="size-4 shrink-0" />
                {t("tunnels.title")}
                {attention ? (
                  <span className="ml-auto text-xs text-attention">
                    {t("tunnels.attentionCount", { count: attention })}
                  </span>
                ) : null}
              </ObjectItem>
            </li>
            {keys ? (
              <li className="shrink-0">
                <ObjectItem current={objects === "keys"} onClick={() => onOpenObjects("keys")}>
                  <KeyRound aria-hidden="true" className="size-4 shrink-0" />
                  {t("frame.keys")}
                </ObjectItem>
              </li>
            ) : null}
            {routes ? (
              <li className="shrink-0">
                <ObjectItem current={objects === "routes"} onClick={() => onOpenObjects("routes")}>
                  <Route aria-hidden="true" className="size-4 shrink-0" />
                  {t("frame.routes")}
                </ObjectItem>
              </li>
            ) : null}
          </ul>
        </div>
      ) : null}
    </nav>
  );
}

function HostList({
  hosts,
  selected,
  onSelect,
  onFavorite,
  onConnect,
  onDelete,
  empty,
}: {
  hosts: HostSummary[];
  selected: Id | null;
  onSelect: (id: Id) => void;
  onFavorite: (host: HostSummary) => void;
  onConnect?: (host: HostSummary, login: HostConnectionLogin) => void;
  onDelete: (host: HostSummary) => void;
  empty: React.ReactNode;
}) {
  const { t } = useI18n();
  const list = useRef<HTMLUListElement>(null);

  if (hosts.length === 0) return <>{empty}</>;

  // Up and down move between hosts, selecting as they go.
  const move = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const target =
      event.key === "ArrowDown"
        ? index + 1
        : event.key === "ArrowUp"
          ? index - 1
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? hosts.length - 1
              : null;
    if (target === null || target < 0 || target >= hosts.length) return;
    event.preventDefault();
    const buttons = list.current?.querySelectorAll<HTMLButtonElement>("[data-host]");
    buttons?.[target]?.focus();
    onSelect(hosts[target]!.id);
  };

  return (
    <ul ref={list} aria-label={t("hosts.list")} className="m-0 flex list-none flex-col gap-1 p-0">
      {hosts.map((host, index) => (
        <HostRow
          key={host.id}
          host={host}
          selected={host.id === selected}
          onSelect={() => onSelect(host.id)}
          onKeyDown={(event) => move(event, index)}
          onFavorite={() => onFavorite(host)}
          onConnect={onConnect ? (login) => onConnect(host, login) : undefined}
          onDelete={() => onDelete(host)}
        />
      ))}
    </ul>
  );
}

/**
 * One host: its egg, its name, and where it is. The egg blinks when the
 * pointer arrives, and takes the accent while the host is selected.
 */
function HostRow({
  host,
  selected,
  onSelect,
  onKeyDown,
  onFavorite,
  onConnect,
  onDelete,
}: {
  host: HostSummary;
  selected: boolean;
  onSelect: () => void;
  onKeyDown: (event: KeyboardEvent<HTMLButtonElement>) => void;
  onFavorite: () => void;
  onConnect?: (login: HostConnectionLogin) => void;
  onDelete: () => void;
}) {
  const { t } = useI18n();
  const menu = useContextMenu();
  const logins = host.loginMatch ? host.connectionLogins : host.connectionLogins.slice(0, 1);
  const address = sshEndpoint(host.address, host.port, logins.length === 1 ? logins[0]!.username : null);
  const [blinks, setBlinks] = useState(0);
  const tags = Object.entries(host.tags);
  return (
    <li
      onPointerEnter={() => setBlinks((n) => n + 1)}
      onContextMenu={(event) => {
        onSelect();
        menu(event, [
          ...(onConnect
            ? host.connectionLogins.map((login) => ({
                label:
                  host.loginMatch || host.connectionLogins.length > 1
                    ? t("hosts.connect.as", { login: loginTitle(login), route: routeText(t, login.route) })
                    : t("session.connect"),
                icon: <Plug className="size-4" />,
                onSelect: () => onConnect(login),
              }))
            : []),
          { label: t("menu.showDetails"), onSelect },
          "separator",
          {
            label: host.favorite ? t("menu.unfavorite") : t("menu.favorite"),
            icon: <Star className="size-4" />,
            onSelect: onFavorite,
          },
          {
            label: t("menu.copyAddress"),
            icon: <Copy className="size-4" />,
            onSelect: () => void navigator.clipboard?.writeText(address).catch(() => undefined),
          },
          "separator",
          { label: t("host.delete"), icon: <Trash2 className="size-4" />, destructive: true, onSelect: onDelete },
        ]);
      }}
      className={[
        "group relative flex min-h-16 items-center rounded-lg border-(length:--scoplen-border-width) transition-[background-color,border-color,box-shadow,transform] duration-(--duration-state)",
        selected
          ? "border-border bg-raised shadow-(--scoplen-shadow-card)"
          : "border-transparent hover:translate-x-px hover:bg-inset/70 hover:shadow-(--scoplen-shadow-control)",
      ].join(" ")}
    >
      {selected ? <Pick /> : null}
      <button
        type="button"
        data-host=""
        aria-current={selected ? "true" : undefined}
        onClick={onSelect}
        onKeyDown={onKeyDown}
        className="flex min-w-0 flex-1 items-center gap-3 rounded-lg py-3 pr-2 pl-3.5 text-left focus-visible:outline-offset-0"
      >
        <HostEgg seed={host.id} active={selected} blink={blinks} />
        <span className="flex min-w-0 flex-col gap-0.5">
          <span className="flex items-center gap-2">
            <span className="truncate text-sm font-medium text-foreground">{host.name}</span>
            {host.restored ? (
              <span className="shrink-0 rounded-full bg-[color-mix(in_srgb,var(--primary)_12%,transparent)] px-1.5 text-xs text-primary">
                {t("hosts.restored")}
              </span>
            ) : null}
          </span>
          {logins.length ? (
            logins.map((login) => (
              <span
                key={login.id}
                className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted-foreground"
              >
                <span className="min-w-0 font-mono wrap-anywhere">
                  {sshEndpoint(host.address, host.port, login.username)}
                </span>
                {login.route.kind !== "direct" ? (
                  <span className="inline-flex min-w-0 items-center gap-1 wrap-anywhere">
                    <Route aria-hidden="true" className="size-3 shrink-0" />
                    {routeText(t, login.route)}
                  </span>
                ) : null}
              </span>
            ))
          ) : (
            <span className="truncate font-mono text-xs text-muted-foreground">{address}</span>
          )}
        </span>
      </button>
      {tags.length > 0 ? (
        <span className="mr-1 hidden shrink-0 items-center gap-1 @2xl:flex">
          {tags.slice(0, 2).map(([key, value]) => (
            <Tag key={key}>{value ? `${key}: ${value}` : key}</Tag>
          ))}
          {tags.length > 2 ? <Tag>+{tags.length - 2}</Tag> : null}
        </span>
      ) : null}
      <IconButton
        label={
          host.favorite ? t("hosts.favorite.remove", { name: host.name }) : t("hosts.favorite.add", { name: host.name })
        }
        pressed={host.favorite}
        onClick={onFavorite}
        className={`mr-1.5 ${host.favorite ? "" : "opacity-0 group-focus-within:opacity-100 group-hover:opacity-100 focus-visible:opacity-100"}`}
      >
        <Star
          aria-hidden="true"
          className={`size-4 transition-transform duration-(--duration-state) ease-(--ease-spring) ${host.favorite ? "scale-110 fill-current" : ""}`}
        />
      </IconButton>
    </li>
  );
}
