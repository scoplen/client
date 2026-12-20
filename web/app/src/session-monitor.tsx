// SPDX-License-Identifier: Apache-2.0
import { Button, Dialog, IconButton } from "@scoplen/ui";
import { Pause, Play, RefreshCw } from "lucide-react";
import { useEffect, useEffectEvent, useRef, useState } from "react";
import { useI18n } from "./i18n";
import type { HostSample as WireSample } from "./ipc/bindings";

// IPC maps all floating point fields to nullable numbers. A partial baseline
// cannot be used for rates or percentages.
export type HostSample = WireSample & {
  cpuTotal: number;
  cpuIdle: number;
  memoryTotalKiB: number;
  uptimeSeconds: number;
  loadOne: number;
};

export function hasBaseline(sample: WireSample | null): sample is HostSample {
  return (
    !!sample &&
    [sample.cpuTotal, sample.cpuIdle, sample.memoryTotalKiB, sample.uptimeSeconds, sample.loadOne].every(
      Number.isFinite,
    )
  );
}

const windowSize = 20;
type Reading = { cpu: number | null; rx: number | null; tx: number | null };
type Metrics = { latest: HostSample; time: Date; history: Reading[] };

function rate(now: number | null, last: number | null, seconds: number) {
  if (now === null || last === null || seconds <= 0 || now < last) return null;
  return (now - last) / seconds;
}

function append(previous: Metrics | null, latest: HostSample, time: Date): Metrics {
  const last = previous?.latest;
  const elapsed = last ? latest.uptimeSeconds - last.uptimeSeconds : 0;
  const total = last ? latest.cpuTotal - last.cpuTotal : 0;
  const idle = last ? latest.cpuIdle - last.cpuIdle : 0;
  const reading = {
    cpu: total > 0 && idle >= 0 && idle <= total && elapsed > 0 ? (100 * (total - idle)) / total : null,
    rx: rate(latest.rxBytes, last?.rxBytes ?? null, elapsed),
    tx: rate(latest.txBytes, last?.txBytes ?? null, elapsed),
  };
  const history = previous && elapsed >= 0 ? previous.history.slice(1 - windowSize) : [];
  return { latest, time, history: [...history, reading] };
}

function useMetrics(sample: () => Promise<HostSample>, open: boolean) {
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [paused, setPaused] = useState(false);
  const [hidden, setHidden] = useState(document.hidden);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [request, setRequest] = useState(0);
  const pending = useRef(Promise.resolve());
  const resetBaseline = useRef(true);
  const read = useEffectEvent(sample);

  useEffect(() => {
    const update = () => setHidden(document.hidden);
    document.addEventListener("visibilitychange", update);
    return () => document.removeEventListener("visibilitychange", update);
  }, []);

  const stopped = !open || hidden || paused || failed;
  useEffect(() => {
    if (stopped) {
      resetBaseline.current = true;
      return;
    }
    let active = true;
    let timer: number | undefined;
    function poll() {
      // Wait for any retired read to finish, even on rapid pause/resume or Strict Mode remount.
      pending.current = pending.current.then(async () => {
        if (!active || document.hidden) return;
        setBusy(true);
        try {
          const next = await read();
          if (!active || document.hidden) return;
          const time = new Date();
          const fresh = resetBaseline.current;
          resetBaseline.current = false;
          setMetrics((previous) => append(fresh ? null : previous, next, time));
          timer = window.setTimeout(poll, 5000);
        } catch {
          if (active) setFailed(true);
        } finally {
          if (active) setBusy(false);
        }
      });
    }
    poll();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [stopped, request]);

  return {
    metrics,
    busy: busy && !stopped,
    paused,
    hidden,
    failed,
    toggle: () => setPaused(!paused),
    refresh: () => {
      setFailed(false);
      setRequest((count) => count + 1);
    },
  };
}

function bytes(value: number, locale: string) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return value.toLocaleString(locale, { maximumFractionDigits: 1 }) + " " + units[unit];
}

function Trend({
  label,
  history,
  metric,
  scale,
}: {
  label: string;
  history: Reading[];
  metric: keyof Reading;
  scale: number;
}) {
  const { t, locale } = useI18n();
  const values = history.map((point) => point[metric]);
  const available = values.filter((value) => value !== null);
  const format = (value: number | null | undefined) =>
    value == null ? (
      <span aria-label={t("session.monitor.missing")}>—</span>
    ) : metric === "cpu" ? (
      value.toLocaleString(locale, { maximumFractionDigits: 1 }) + "%"
    ) : (
      bytes(value, locale) + "/s"
    );
  return (
    <tr className="border-t border-border">
      <th scope="row" className="py-3 pr-2 text-left font-medium">
        {label}
      </th>
      <td aria-hidden="true" className="w-full">
        <div
          className="grid h-6 items-end gap-px border-b border-border-strong"
          style={{ gridTemplateColumns: `repeat(${windowSize}, minmax(0, 1fr))` }}
        >
          {values.map((value, index) => (
            <span
              key={index}
              className="bg-primary"
              style={{
                gridColumn: windowSize - values.length + index + 1,
                height: value === null ? 0 : (100 * value) / scale + "%",
              }}
            />
          ))}
        </div>
      </td>
      <td className="pl-2 text-right whitespace-nowrap">{format(values.at(-1))}</td>
      <td className="pl-3 text-right whitespace-nowrap text-muted-foreground">
        {format(available.length ? Math.max(...available) : null)}
      </td>
    </tr>
  );
}

function Capacity({ label, total, used }: { label: string; total: number | null; used: number | null }) {
  const { t, locale } = useI18n();
  const valid = total !== null && total > 0 && used !== null && used >= 0 && used <= total;
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-3">
        <dt className="font-medium">{label}</dt>
        <dd className="m-0 text-right">
          {valid ? (
            <>
              {bytes(used * 1024, locale)}{" "}
              <span className="text-muted-foreground">/ {bytes(total * 1024, locale)}</span>
            </>
          ) : total === 0 ? (
            t("session.monitor.disabled")
          ) : (
            t("session.monitor.missing")
          )}
        </dd>
      </div>
      {valid ? (
        <div aria-hidden="true" className="h-1.5 overflow-hidden rounded-sm bg-inset">
          <div className="h-full bg-primary" style={{ width: (100 * used) / total + "%" }} />
        </div>
      ) : null}
    </div>
  );
}

function MonitorReadings({ metrics }: { metrics: Metrics }) {
  const { latest, history } = metrics;
  const { t, locale } = useI18n();
  const days = Math.floor(latest.uptimeSeconds / 86400);
  const hours = Math.floor(latest.uptimeSeconds / 3600) % 24;
  const minutes = Math.floor(latest.uptimeSeconds / 60) % 60;
  const seconds = Math.floor(latest.uptimeSeconds % 60);
  const uptime = days
    ? t("session.monitor.days", { days, hours })
    : hours
      ? t("session.monitor.hours", { hours, minutes })
      : t("session.monitor.minutes", { minutes, seconds });
  const scale = Math.max(1, ...history.flatMap(({ rx, tx }) => [rx ?? 0, tx ?? 0]));
  return (
    <div className="grid gap-4 text-sm tabular-nums">
      <dl className="m-0 flex flex-wrap justify-between gap-x-3 gap-y-1">
        <div className="flex gap-2">
          <dt className="text-muted-foreground">{t("session.monitor.uptime")}</dt>
          <dd className="m-0">{uptime}</dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-muted-foreground">{t("session.monitor.load")}</dt>
          <dd className="m-0">
            {latest.loadOne.toLocaleString(locale, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}
          </dd>
        </div>
      </dl>
      <table className="w-full border-collapse text-xs">
        <thead className="whitespace-nowrap text-muted-foreground">
          <tr>
            <th scope="col" colSpan={2} className="pb-2 text-left font-normal">
              {t("session.monitor.recent")}
            </th>
            <th scope="col" className="pb-2 pl-2 text-right font-normal">
              {t("session.monitor.now")}
            </th>
            <th scope="col" className="pb-2 pl-3 text-right font-normal">
              {t("session.monitor.peak")}
            </th>
          </tr>
        </thead>
        <tbody>
          <Trend label={t("session.monitor.cpu")} history={history} metric="cpu" scale={100} />
          <Trend label={t("session.monitor.rx")} history={history} metric="rx" scale={scale} />
          <Trend label={t("session.monitor.tx")} history={history} metric="tx" scale={scale} />
        </tbody>
      </table>
      <dl className="m-0 space-y-3">
        <Capacity
          label={t("session.monitor.memory")}
          total={latest.memoryTotalKiB}
          used={latest.memoryAvailableKiB === null ? null : latest.memoryTotalKiB - latest.memoryAvailableKiB}
        />
        <Capacity
          label={t("session.monitor.swap")}
          total={latest.swapTotalKiB}
          used={
            latest.swapFreeKiB === null || latest.swapTotalKiB === null
              ? null
              : latest.swapTotalKiB - latest.swapFreeKiB
          }
        />
        <Capacity label={t("session.monitor.disk")} total={latest.rootTotalKiB} used={latest.rootUsedKiB} />
      </dl>
    </div>
  );
}

export function SessionMonitor({ sample, onClose }: { sample: () => Promise<HostSample>; onClose: () => void }) {
  const { t, locale } = useI18n();
  const [open, setOpen] = useState(true);
  const { metrics, busy, hidden, paused, failed, toggle, refresh } = useMetrics(sample, open);
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          setOpen(false);
          onClose();
        }
      }}
      title={t("session.monitor.title")}
      closeLabel={t("session.monitor.close")}
      footer={
        <div className="flex w-full flex-wrap items-center justify-between gap-1 border-t border-border pt-2">
          <span className="text-xs tabular-nums text-muted-foreground">
            {metrics ? t("session.monitor.updated", { time: metrics.time.toLocaleTimeString(locale) }) : null}
          </span>
          {failed ? (
            <Button onClick={refresh} disabled={hidden}>
              {t("session.monitor.retry")}
            </Button>
          ) : (
            <div className="flex items-center">
              <span role="status" className="mr-1 text-xs text-muted-foreground">
                {t(paused || hidden ? "session.monitor.paused" : "session.monitor.live")}
              </span>
              <IconButton label={t(paused ? "session.monitor.resume" : "session.monitor.pause")} onClick={toggle}>
                {paused ? (
                  <Play className="size-4" aria-hidden="true" />
                ) : (
                  <Pause className="size-4" aria-hidden="true" />
                )}
              </IconButton>
              <IconButton label={t("session.monitor.refresh")} onClick={refresh} disabled={paused || hidden || busy}>
                <RefreshCw className={busy ? "size-4 motion-safe:animate-spin" : "size-4"} aria-hidden="true" />
              </IconButton>
            </div>
          )}
        </div>
      }
    >
      {metrics ? (
        <MonitorReadings metrics={metrics} />
      ) : !failed ? (
        <p role="status" className="m-0 text-sm text-muted-foreground">
          {t(paused || hidden ? "session.monitor.paused" : "session.monitor.sampling")}
        </p>
      ) : null}
      {failed ? (
        <p role="alert" className="mb-0 text-sm text-attention">
          {t("session.monitor.failed")}
        </p>
      ) : null}
    </Dialog>
  );
}
