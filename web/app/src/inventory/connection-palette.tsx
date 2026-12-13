// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, Field } from "@scoplen/ui";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";
import type { HostConnectionLogin, QuickConnectError, QuickConnectTarget, SessionTarget } from "../ipc/bindings";
import type { SessionState } from "../session";
import { useInventory, type HostSummary } from "./api";
import { loginTitle, reviewedLogin, sshEndpoint } from "./connection-login";
import { routeText } from "./labels";
import { invalidQuickConnectText } from "./quick-connect";
import { useLoad } from "./use-load";

export interface PalettePane {
  id: string;
  target: SessionTarget;
  label: string;
  identity?: string;
  hostId?: string;
  tab: number;
  pane: number;
  state?: SessionState;
}

interface Choice {
  id: string;
  action: string;
  title: string;
  detail?: string;
  run?: () => void;
}

function matches(text: string, query: string) {
  return text.toLowerCase().includes(query.toLowerCase());
}

export function ConnectionPalette({
  panes,
  finalFocus,
  onDismiss,
  onFocusPane,
  onConnect,
  onReview,
  onTunnels,
}: {
  panes: PalettePane[];
  finalFocus: () => HTMLElement | false;
  onDismiss: () => void;
  onFocusPane: (id: string, files: boolean) => void;
  onConnect: (target: SessionTarget, label: string) => void;
  onReview: (target: QuickConnectTarget) => void;
  onTunnels: () => void;
}) {
  const { t } = useI18n();
  const api = useInventory();
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const live = useRef(false);
  const pending = useRef(false);
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [unsafePaste, setUnsafePaste] = useState(false);
  const [revision, setRevision] = useState(0);
  const trimmed = query.trim();
  const command = /^ssh(?:\s|$)/.test(trimmed);
  const hosts = useLoad(() => api.hosts({ kind: "all" }, trimmed), `${revision}|${trimmed}`);
  useLayoutEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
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
      if (live.current) setError(failure);
    } finally {
      pending.current = false;
      if (live.current) setBusy(false);
    }
  };

  const connect = (host: HostSummary, shown: HostConnectionLogin) =>
    void act(
      async () => {
        const result = await api.host(host.id);
        if (!live.current) return;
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
        onConnect({ kind: "personal", profileId: login.id }, `${host.name} · ${login.name ?? login.username}`);
      },
      t("hosts.connect.failed", { name: host.name }),
    );

  const review = () =>
    void act(async () => {
      const result = await api.parseQuickConnect(query);
      if (!live.current) return;
      if (result.status === "error") {
        setError(t(`quick.error.${result.error satisfies QuickConnectError}`));
        return;
      }
      const target = result.data;
      const lookup = await api.hosts({ kind: "all" }, target.address);
      if (!live.current) return;
      if (lookup.status === "error") throw new Error("inventory unavailable");
      if (
        lookup.data.some(
          (host) =>
            [host.name, host.address].some((name) => name.toLowerCase() === target.address.toLowerCase()) &&
            host.port === (target.port ?? 22) &&
            (!target.username || host.connectionLogins.some((login) => login.username === target.username)),
        )
      ) {
        const endpoint = target.username
          ? sshEndpoint(target.address, target.port ?? 22, target.username, !!target.port)
          : target.address;
        setQuery(endpoint);
        setCursor(null);
        window.requestAnimationFrame(() => input.current?.focus());
        return;
      }
      onReview(target);
    }, t("quick.error.unavailable"));

  const matchingHosts = hosts.state === "ready" && !command && !unsafePaste ? hosts.data : [];
  const matchedLogins = new Set(matchingHosts.flatMap((host) => host.connectionLogins.map((login) => login.id)));
  const filteredHosts = new Set(matchingHosts.filter((host) => host.loginMatch).map((host) => host.id));
  const matchingPanes =
    command || unsafePaste
      ? []
      : panes.filter(
          (pane) =>
            !trimmed ||
            (pane.target.kind === "personal" && matchedLogins.has(pane.target.profileId)) ||
            ((!pane.hostId || !filteredHosts.has(pane.hostId)) &&
              matches(`${pane.label} ${pane.identity ?? ""}`, trimmed)),
        );
  const liveLogins = new Set(
    matchingPanes
      .filter((pane) => pane.target.kind === "personal" && pane.state === "connected")
      .map((pane) => pane.target.profileId),
  );
  const returns: Choice[] = matchingPanes.map((pane) => ({
    id: `pane-${pane.id}`,
    action: t(pane.state === "connected" ? "palette.return" : "palette.offline"),
    title: pane.identity ?? pane.label,
    detail: `${t("palette.location", { tab: pane.tab, pane: pane.pane })} · ${pane.state ? t(`frame.state.${pane.state}`) : pane.label}`,
    run: () => onFocusPane(pane.id, false),
  }));
  const saved: Choice[] = matchingHosts.flatMap((host) =>
    host.connectionLogins.map((login) => ({
      id: `login-${login.id}`,
      action: t(liveLogins.has(login.id) ? "palette.new" : "session.connect"),
      title: `${host.name} · ${loginTitle(login)}`,
      detail: `${sshEndpoint(host.address, host.port, login.username, true)} · ${routeText(t, login.route)}`,
      run: () => connect(host, login),
    })),
  );
  const files: Choice[] = matchingPanes
    .filter((pane) => pane.state === "connected")
    .map((pane) => ({
      id: `files-${pane.id}`,
      action: t("palette.files"),
      title: pane.identity ?? pane.label,
      detail: t("palette.location", { tab: pane.tab, pane: pane.pane }),
      run: () => onFocusPane(pane.id, true),
    }));
  const tunnelLabel = t("tunnels.title");
  const choices = [...returns, ...saved.slice(0, Math.max(12, 36 - returns.length)), ...files];
  if (!unsafePaste && trimmed && (command || (!trimmed.includes(" ") && !saved.length && !matchingPanes.length))) {
    choices.push({ id: "review", action: t("quick.review"), title: trimmed });
  }
  if (!unsafePaste && !command && (!trimmed || matches(tunnelLabel, trimmed))) {
    choices.push({ id: "tunnels", action: tunnelLabel, title: "", run: onTunnels });
  }
  const exactOpenTerminal =
    matchingPanes.length === 1 &&
    matchingPanes[0]?.state === "connected" &&
    matchingPanes[0].identity?.toLowerCase() === trimmed.toLowerCase();
  const selected =
    choices.find((choice) => choice.id === cursor) ??
    (!trimmed || (hosts.state !== "ready" && !exactOpenTerminal)
      ? undefined
      : returns.length === 1
        ? returns[0]
        : returns.length > 1
          ? undefined
          : saved.length === 1
            ? saved[0]
            : saved.length === 0
              ? choices.find((choice) => choice.id === "review")
              : undefined);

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
          if (event.nativeEvent.isComposing || event.keyCode === 229 || busy) return;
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
          if (event.target !== input.current || !invalidQuickConnectText(event.clipboardData.getData("text/plain")))
            return;
          event.preventDefault();
          setUnsafePaste(true);
          setError(t("quick.error.invalidText"));
        }}
      >
        <Field
          ref={input}
          autoFocus
          type="search"
          spellCheck={false}
          autoComplete="off"
          label={t("palette.search")}
          placeholder={t("palette.placeholder")}
          value={query}
          onChange={(event) => {
            if (pending.current) return;
            setQuery(event.target.value);
            setCursor(null);
            setUnsafePaste(false);
            setError("");
          }}
        />
        {error ? (
          <p role="alert" className="mt-2 text-sm text-attention">
            {error}
          </p>
        ) : null}
        {hosts.state === "loading" && !command ? (
          <p role="status" className="mt-2 text-sm text-muted-foreground">
            {t("palette.loading")}
          </p>
        ) : null}
        {hosts.state === "failed" ? (
          <p role="alert" className="mt-2 text-sm text-attention">
            {t("failed.body")}
          </p>
        ) : null}
        {hosts.state === "ready" && !command && !!trimmed && !unsafePaste && !matchingPanes.length && !saved.length ? (
          <p className="mt-2 text-sm text-muted-foreground">{t("palette.noMatch")}</p>
        ) : null}
        <ul
          className="m-0 mt-3 max-h-[39vh] list-none space-y-0.5 overflow-auto p-0.5"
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
                className={`h-auto min-h-10 w-full justify-start! px-2 py-1.5 text-left [&>span]:w-full [&>span]:min-w-0 [&>span]:flex-col [&>span]:items-start ${choice.id === selected?.id ? "bg-inset text-primary" : ""}`}
                onClick={choice.run ?? review}
              >
                <span className="flex w-full min-w-0 flex-wrap items-baseline justify-between gap-x-2">
                  <span className="max-w-full break-words">{choice.action}</span>
                  <span className="min-w-0 break-all font-mono text-xs text-foreground">{choice.title}</span>
                </span>
                {choice.detail ? (
                  <span className="text-xs wrap-anywhere text-muted-foreground">{choice.detail}</span>
                ) : null}
              </Button>
            </li>
          ))}
        </ul>
        <p className="mb-0 border-t border-border pt-3 text-xs text-muted-foreground">{t("palette.keys")}</p>
      </div>
    </Dialog>
  );
}
