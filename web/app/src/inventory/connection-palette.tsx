// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog } from "@scoplen/ui";
import { Cable, FolderOpen, Plug, Search, SquareTerminal, type LucideIcon } from "lucide-react";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import type { HostConnectionLogin, QuickConnectTarget, SessionTarget } from "../ipc/bindings";
import type { Messages } from "../messages/en";
import type { SessionState } from "../session";
import { useInventory, type HostSummary } from "./api";
import { loginTitle, reviewedLogin, sshEndpoint } from "./connection-login";
import { routeText } from "./labels";
import type { PaletteAction } from "./palette-actions";
import { quickConnectInputIssue, quickConnectParseIssue } from "./quick-connect";
import { useLoad } from "./use-load";

export interface PalettePane {
  id: string;
  target: SessionTarget;
  label: string;
  identity?: string;
  hostId?: string;
  revision?: string;
  tab: number;
  pane: number;
  state?: SessionState;
}

interface Choice {
  id: string;
  action: keyof Messages;
  icon: LucideIcon;
  title: string;
  detail?: string;
  run?: () => void;
}

function matches(text: string, query: string) {
  return text.toLowerCase().includes(query.toLowerCase());
}

function endpointWithPort(query: string) {
  // An unbracketed IPv6 suffix is part of the address, not an SSH port.
  const match = /^(?:([^@\s]+)@)?(?:\[([^@[\]\s]+)\]|([^:@[\]\s]+)):(\d+)$/.exec(query);
  if (!match) return;
  const [, username, ipv6, host, port] = match;
  return { address: (ipv6 ?? host)!, username: username ?? null, port: Number(port) };
}

function exactHosts(hosts: HostSummary[], target: QuickConnectTarget) {
  return hosts.flatMap((host) => {
    if (host.port !== (target.port ?? 22) || host.address.toLowerCase() !== target.address.toLowerCase()) return [];
    const connectionLogins = host.connectionLogins.filter(
      (login) => target.username === null || login.username === target.username,
    );
    return connectionLogins.length ? [{ ...host, connectionLogins }] : [];
  });
}

export function ConnectionPalette({
  panes,
  finalFocus,
  onDismiss,
  onFocusPane,
  onConnect,
  onReview,
  onTunnels,
  actions = [],
}: {
  panes: PalettePane[];
  finalFocus: () => HTMLElement | false;
  onDismiss: () => void;
  onFocusPane: (id: string, files: boolean) => void;
  onConnect: (target: SessionTarget, label: string, revision: string) => void;
  onReview: (target: QuickConnectTarget) => void;
  onTunnels: () => void;
  actions?: PaletteAction[];
}) {
  const { t } = useI18n();
  const api = useInventory();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const live = useRef<typeof api | null>(null);
  const pending = useRef(false);
  const [query, setQuery] = useState("");
  const [reviewed, setReviewed] = useState<{ target: QuickConnectTarget; logins: Map<string, string> }>();
  const [cursor, setCursor] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [unsafePaste, setUnsafePaste] = useState(false);
  const [revision, setRevision] = useState(0);
  const trimmed = query.trim();
  const link = trimmed.includes("://");
  const command = !reviewed && (link || /^ssh(?:\s|$)/.test(trimmed));
  const endpoint = link ? undefined : endpointWithPort(trimmed);
  const exact = reviewed?.target ?? endpoint;
  // The inventory's @host:port search includes all usernames on this endpoint.
  const search = endpoint ? (endpoint.username ? trimmed : `@${trimmed}`) : (reviewed?.target.address ?? trimmed);
  const hosts = useLoad(
    () =>
      command || unsafePaste
        ? Promise.resolve({ status: "ok" as const, data: [] })
        : api.hosts({ kind: "all" }, search),
    JSON.stringify([revision, search, command, unsafePaste, !!reviewed]),
  );
  useLayoutEffect(() => {
    live.current = api;
    return () => {
      live.current = null;
    };
  }, [api]);

  const act = async (task: () => Promise<void>, failure: string) => {
    if (pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await task();
    } catch {
      if (live.current === api) setError(failure);
    } finally {
      pending.current = false;
      if (live.current) setBusy(false);
    }
  };

  const connect = (host: HostSummary, shown: HostConnectionLogin) =>
    void act(
      async () => {
        const result = await api.host(host.id);
        if (live.current !== api) return;
        if (result.status === "error") {
          setError(t("hosts.connect.failed", { name: host.name }));
          return;
        }
        const login = reviewedLogin(result.data, host, shown);
        if (!login) {
          setRevision((value) => value + 1);
          setCursor(null);
          setError(t("hosts.connect.unavailable", { name: host.name }));
          return;
        }
        onConnect(
          { kind: "personal", profileId: login.id },
          `${host.name} · ${login.name ?? login.username}`,
          login.revision,
        );
      },
      t("hosts.connect.failed", { name: host.name }),
    );

  const review = () =>
    void act(async () => {
      const result = await api.parseQuickConnect(
        endpoint ? `ssh -p ${endpoint.port} ${trimmed.slice(0, trimmed.lastIndexOf(":"))}` : query,
      );
      if (live.current !== api) return;
      if (result.status === "error") {
        setError(t(`quick.error.${quickConnectParseIssue(query, result.error)}`));
        return;
      }
      const target = result.data;
      const lookup = await api.hosts({ kind: "all" }, endpoint ? search : target.address);
      if (live.current !== api) return;
      if (lookup.status === "error") throw new Error("inventory unavailable");
      const candidates = exactHosts(lookup.data, target);
      if (candidates.length) {
        setReviewed({
          target,
          logins: new Map(
            candidates.flatMap((host) => host.connectionLogins.map((login) => [login.id, login.revision] as const)),
          ),
        });
        setCursor(null);
        window.requestAnimationFrame(() => input.current?.focus());
        return;
      }
      onReview(target);
    }, t("quick.error.unavailable"));

  const results = hosts.state === "ready" && !command && !unsafePaste ? hosts.data : [];
  const matchingHosts = exact ? exactHosts(results, exact) : results;
  const matchedLogins = new Map(
    matchingHosts.flatMap((host) => host.connectionLogins.map((login) => [login.id, { host, login }] as const)),
  );
  const filteredHosts = new Set(matchingHosts.filter((host) => host.loginMatch).map((host) => host.id));
  const matchingPanes =
    command || unsafePaste
      ? []
      : panes.filter((pane) => {
          if (!trimmed) return true;
          const candidate = pane.target.kind === "personal" && matchedLogins.get(pane.target.profileId);
          if (candidate) {
            const { host, login } = candidate;
            if (!exact && !pane.identity) return true;
            return (
              pane.hostId === host.id &&
              pane.revision === login.revision &&
              pane.identity === sshEndpoint(host.address, host.port, login.username, true)
            );
          }
          if (reviewed || endpoint?.username === null) return false;
          if (trimmed.includes("@")) return pane.identity === trimmed;
          return (
            (!pane.hostId || !filteredHosts.has(pane.hostId)) &&
            matches(`${pane.label} ${pane.identity ?? ""}`, trimmed)
          );
        });
  const liveLogins = new Set(
    matchingPanes
      .filter((pane) => pane.target.kind === "personal" && pane.state === "connected")
      .map((pane) => pane.target.profileId),
  );
  const returns: Choice[] = matchingPanes.map((pane) => {
    const candidate = pane.target.kind === "personal" && matchedLogins.get(pane.target.profileId);
    const detail = [
      t("palette.location", { tab: pane.tab, pane: pane.pane }),
      pane.state ? t(`frame.state.${pane.state}`) : pane.label,
    ];
    if (candidate && pane.revision === candidate.login.revision) detail.push(routeText(t, candidate.login.route));
    return {
      id: `pane-${pane.id}`,
      icon: SquareTerminal,
      action: pane.state === "connected" ? "palette.return" : "palette.offline",
      title: pane.identity ?? pane.label,
      detail: detail.join(" · "),
      run: () => onFocusPane(pane.id, false),
    };
  });
  const saved: Choice[] = matchingHosts.flatMap((host) =>
    host.connectionLogins.map<Choice>((login) => ({
      id: `login-${login.id}-${login.revision}`,
      icon: Plug,
      action: liveLogins.has(login.id) ? "palette.new" : "session.connect",
      title: `${host.name} · ${loginTitle(login)}`,
      detail: `${sshEndpoint(host.address, host.port, login.username, true)} · ${routeText(t, login.route)}`,
      run: () => connect(host, login),
    })),
  );
  const files: Choice[] = matchingPanes
    .filter((pane) => pane.state === "connected")
    .map((pane) => ({
      id: `files-${pane.id}`,
      icon: FolderOpen,
      action: "palette.files",
      title: pane.identity ?? pane.label,
      detail: t("palette.location", { tab: pane.tab, pane: pane.pane }),
      run: () => onFocusPane(pane.id, true),
    }));
  const actionChoices: Choice[] = [];
  if (!exact && !unsafePaste && !command) {
    for (const action of actions) {
      if (action.id === "action:tunnels" || !matches(`${action.label} ${action.detail ?? ""}`, trimmed)) continue;
      actionChoices.push({
        id: action.id,
        icon: action.icon,
        action: "palette.action",
        title: action.label,
        detail: action.detail,
        run: action.run,
      });
    }
    if (matches(t("tunnels.title"), trimmed)) {
      const tunnels = actions.find((action) => action.id === "action:tunnels");
      actionChoices.push({
        id: "action:tunnels",
        icon: tunnels?.icon ?? Cable,
        action: "tunnels.title",
        title: "",
        run: tunnels?.run ?? onTunnels,
      });
    }
  }
  const choices = [
    ...returns,
    ...(exact ? saved : saved.slice(0, Math.max(12, 36 - returns.length))),
    ...files,
    ...actionChoices,
  ];
  if (
    !reviewed &&
    !unsafePaste &&
    trimmed &&
    (command || (hosts.state === "ready" && !trimmed.includes(" ") && !saved.length && !matchingPanes.length))
  ) {
    choices.push({ id: "review", icon: Search, action: "quick.review", title: link ? "" : trimmed });
  }
  const changed =
    reviewed &&
    (reviewed.logins.size !== matchedLogins.size ||
      Array.from(matchedLogins).some(([key, { login }]) => reviewed.logins.get(key) !== login.revision));
  const defaultChoice = () => {
    if (!trimmed || changed || saved.length > 1 || returns.length > 1) return;
    if (endpoint && (endpoint.port < 1 || endpoint.port > 65535)) return;
    if (!command && hosts.state !== "ready") return;
    if (returns.length) {
      if (saved.length && !Array.from(matchedLogins.keys()).some((id) => liveLogins.has(id))) return;
      return returns[0];
    }
    const exactAction = actionChoices.find(
      (choice) => (choice.title || t(choice.action)).toLowerCase() === trimmed.toLowerCase(),
    );
    return saved[0] ?? exactAction ?? choices.find((choice) => choice.id === "review");
  };
  const selected = cursor ? choices.find((choice) => choice.id === cursor) : defaultChoice();

  return (
    <Dialog
      open
      title={t("palette.title")}
      closeLabel={t("add.close")}
      finalFocus={finalFocus}
      onOpenChange={(open) => {
        if (!open) onDismiss();
      }}
      footer={null}
    >
      <div
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing || event.keyCode === 229 || busy || (event.key === "Enter" && event.repeat))
            return;
          if (event.key === "Enter" && event.target === input.current && selected) {
            event.preventDefault();
            (selected.run ?? review)();
          } else if ((event.key === "ArrowDown" || event.key === "ArrowUp") && choices.length) {
            event.preventDefault();
            const current = choices.findIndex(
              (choice) =>
                choice.id ===
                (event.target === input.current ? selected?.id : (event.target as HTMLElement).dataset.choice),
            );
            const index =
              current < 0
                ? event.key === "ArrowDown"
                  ? 0
                  : choices.length - 1
                : (current + (event.key === "ArrowDown" ? 1 : -1) + choices.length) % choices.length;
            const next = choices[index]!;
            setCursor(next.id);
            if (event.target !== input.current) document.getElementById(`${id}-${next.id}`)?.focus();
            else document.getElementById(`${id}-${next.id}`)?.scrollIntoView?.({ block: "nearest" });
          }
        }}
        onPaste={(event) => {
          if (event.target !== input.current) return;
          const issue = quickConnectInputIssue(event.clipboardData.getData("text/plain"));
          if (!issue) return;
          event.preventDefault();
          setUnsafePaste(true);
          setError(t(`quick.error.${issue}`));
        }}
      >
        <label className="relative flex items-center">
          <Search aria-hidden="true" className="pointer-events-none absolute left-3 size-4 text-muted-foreground" />
          <input
            className="ui-input h-10 w-full min-w-0 pr-3 pl-9 text-sm"
            ref={input}
            autoFocus
            type="search"
            spellCheck={false}
            autoComplete="off"
            aria-label={t("palette.search")}
            placeholder={t("palette.placeholder")}
            value={query}
            onChange={(event) => {
              if (pending.current) return;
              const issue = quickConnectInputIssue(event.target.value);
              setQuery(issue ? "" : event.target.value);
              setReviewed(undefined);
              setCursor(null);
              setUnsafePaste(!!issue);
              setError(issue ? t(`quick.error.${issue}`) : "");
            }}
          />
        </label>
        {/* Keep the dialog steady during each lookup, compacting only when filtering starts. */}
        <div
          className={`mt-3 flex flex-col overflow-auto transition-[height] duration-(--duration-state) ease-(--ease-out) ${trimmed ? "h-[min(42vh,12rem)]" : "h-[min(42vh,20rem)]"}`}
        >
          {error ? (
            <p role="alert" className="scoplen-reveal mb-2 text-sm text-attention">
              {error}
            </p>
          ) : null}
          {hosts.state === "loading" && !command ? (
            <p role="status" className="order-last mt-2 text-sm text-muted-foreground">
              {t("palette.loading")}
            </p>
          ) : null}
          {hosts.state === "failed" ? (
            <p role="alert" className="scoplen-reveal mb-2 text-sm text-attention">
              {t("failed.body")}
            </p>
          ) : null}
          {hosts.state === "ready" &&
          !command &&
          !!trimmed &&
          !unsafePaste &&
          !actionChoices.length &&
          !matchingPanes.length &&
          !saved.length ? (
            <p className="mb-2 text-sm text-muted-foreground">{t("palette.noMatch")}</p>
          ) : null}
          <ul
            className="m-0 min-h-12 flex-1 list-none space-y-0.5 overflow-auto p-0.5"
            aria-label={t("palette.search")}
          >
            {choices.map((choice) => (
              <li key={choice.id}>
                <Button
                  id={`${id}-${choice.id}`}
                  data-choice={choice.id}
                  variant="ghost"
                  disabled={busy}
                  aria-current={choice.id === selected?.id ? "true" : undefined}
                  className="h-auto min-h-10 w-full justify-start! gap-2.5 px-2! py-2 text-left aria-current:border-primary/50 aria-current:bg-primary/10 aria-current:text-primary [&>span]:w-full [&>span]:min-w-0 [&>span]:items-center"
                  onClick={choice.run ?? review}
                >
                  <choice.icon aria-hidden="true" className="size-4 shrink-0" />
                  <span className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-x-3 gap-y-1">
                    <span className={choice.title ? "order-last text-xs text-muted-foreground" : ""}>
                      {t(choice.action)}
                    </span>
                    {choice.title ? (
                      <span className="flex min-w-0 flex-col gap-0.5 wrap-anywhere">
                        <span className={choice.action === "quick.review" ? "font-mono" : ""}>{choice.title}</span>
                        {choice.detail ? (
                          <span className="text-xs font-normal text-muted-foreground">{choice.detail}</span>
                        ) : null}
                      </span>
                    ) : null}
                  </span>
                </Button>
              </li>
            ))}
          </ul>
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-1 border-t border-border pt-3 text-xs text-muted-foreground [&_kbd]:rounded-sm [&_kbd]:border [&_kbd]:border-border-strong [&_kbd]:bg-inset [&_kbd]:px-1 [&_kbd]:text-foreground">
          <span>
            <kbd>↑ ↓</kbd> {t("palette.choose")}
          </span>
          <span>
            <kbd>Enter</kbd> {t(selected?.action ?? "palette.open")}
          </span>
          <span>
            <kbd>Esc</kbd> {t("palette.close")}
          </span>
        </div>
      </div>
    </Dialog>
  );
}
