// SPDX-License-Identifier: Apache-2.0
import { IconButton } from "@scoplen/ui";
import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";
import { useI18n } from "./i18n";

type Phase =
  "connecting" | "reconnecting" | "verified" | "authenticating" | "connected" | "retrying" | "closed" | "failed";
type Entry = { at: number; phase: Phase; attempt?: number };

const maxEvents = 32;

// This boundary accepts counts and fixed event categories only. No SSH buffers,
// identities, server text, credentials or transport identifiers are retained.
export function createSessionDiagnostics() {
  const events: Entry[] = [];
  let started: number | null = null;
  let ready: number | null = null;
  let setup: number | null = null;
  let online = 0;
  let queued = 0;
  let received = 0;
  let lastOutput: number | null = null;

  return {
    record(phase: Phase, attempt?: number) {
      const now = performance.now();
      if (phase === "connecting" || phase === "reconnecting") {
        started = now;
        setup = null;
      }
      if (phase === "connected") {
        setup = started === null ? null : now - started;
        ready = now;
      } else if (phase === "retrying" || phase === "closed" || phase === "failed") {
        if (ready !== null) online += now - ready;
        ready = null;
        started = null;
        if (phase !== "retrying" && events.at(-1)?.phase === phase) return;
      }
      events.push({ at: Date.now(), phase, attempt });
      if (events.length > maxEvents) events.shift();
    },
    input(bytes: number) {
      queued += bytes;
    },
    output(bytes: number, at: number) {
      received += bytes;
      lastOutput = at;
    },
    snapshot() {
      return {
        setup,
        queued,
        received,
        lastOutput,
        online: online + (ready === null ? 0 : performance.now() - ready),
        events: events.slice(),
      };
    },
  };
}

function clock(milliseconds: number) {
  const seconds = Math.floor(milliseconds / 1000);
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map((value) => String(value).padStart(2, "0"))
    .join(":");
}

export function SessionDiagnostics({ activity }: { activity: ReturnType<typeof createSessionDiagnostics> }) {
  const { locale, t } = useI18n();
  const [stats, setStats] = useState(() => activity.snapshot());
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    const timer = window.setInterval(() => setStats(activity.snapshot()), 1000);
    return () => window.clearInterval(timer);
  }, [activity]);
  useEffect(() => {
    if (copyState !== "copied") return;
    const timer = window.setTimeout(() => setCopyState("idle"), 1500);
    return () => window.clearTimeout(timer);
  }, [copyState]);

  const time = new Intl.DateTimeFormat(locale, { timeStyle: "medium", hourCycle: "h23" });
  const bytes = new Intl.NumberFormat(locale, { style: "unit", unit: "byte", unitDisplay: "narrow" });
  const milliseconds = new Intl.NumberFormat(locale, { style: "unit", unit: "millisecond", unitDisplay: "short" });
  const label = ({ phase, attempt }: Entry) => {
    switch (phase) {
      case "retrying":
        return t("session.diagnostics.retrying", { attempt });
      case "verified":
        return t("session.diagnostics.verified");
      case "authenticating":
        return t("session.diagnostics.authenticating");
      default:
        return t(`session.${phase}`);
    }
  };
  const copy = async () => {
    const text = activity
      .snapshot()
      .events.map((item) => `${new Date(item.at).toISOString()}  ${label(item)}`)
      .join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopyState("copied");
    } catch {
      setCopyState("failed");
    }
  };
  return (
    <section aria-label={t("session.diagnostics.title")} className="min-w-0">
      <div className="mb-2 flex items-center justify-between gap-2">
        <h3 className="m-0 text-sm font-medium">{t("session.diagnostics.title")}</h3>
        <IconButton
          label={copyState === "copied" ? t("session.diagnostics.copied") : t("session.diagnostics.copy")}
          onClick={() => void copy()}
          disabled={!stats.events.length}
        >
          {copyState === "copied" ? (
            <Check aria-hidden="true" className="size-4" />
          ) : (
            <Copy aria-hidden="true" className="size-4" />
          )}
        </IconButton>
      </div>
      {copyState === "failed" ? (
        <p role="alert" className="mb-2 text-xs text-attention">
          {t("session.clipboardUnavailable")}
        </p>
      ) : null}
      <dl className="m-0 grid min-w-0 grid-cols-2 gap-x-4 gap-y-3 text-xs tabular-nums">
        {[
          [t("session.diagnostics.setup"), stats.setup === null ? "—" : milliseconds.format(Math.round(stats.setup))],
          [t("session.diagnostics.online"), clock(stats.online)],
          [t("session.diagnostics.queued"), bytes.format(stats.queued)],
          [t("session.diagnostics.received"), bytes.format(stats.received)],
        ].map(([name, value]) => (
          <div key={name} className="min-w-0">
            <dt className="text-muted-foreground">{name}</dt>
            <dd className="m-0 mt-1 text-sm wrap-anywhere select-text">{value}</dd>
          </div>
        ))}
        <div className="col-span-full flex flex-wrap justify-between gap-2">
          <dt className="text-muted-foreground">{t("session.diagnostics.lastOutput")}</dt>
          <dd className="m-0">{stats.lastOutput === null ? "—" : time.format(stats.lastOutput)}</dd>
        </div>
      </dl>
      <ol className="mt-3 mb-0 max-h-44 list-none space-y-1 overflow-y-auto border-t border-border pt-3 pl-0 text-xs select-text">
        {stats.events
          .slice()
          .reverse()
          .map((item, index) => (
            <li key={index} className="flex items-baseline gap-3">
              <span
                className="shrink-0 text-muted-foreground tabular-nums"
                title={new Date(item.at).toLocaleString(locale)}
              >
                {time.format(item.at)}
              </span>
              <span className={item.phase === "failed" ? "text-attention" : undefined}>{label(item)}</span>
            </li>
          ))}
      </ol>
    </section>
  );
}
