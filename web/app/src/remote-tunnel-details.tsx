// SPDX-License-Identifier: Apache-2.0
import { useI18n } from "./i18n";
import type { ForwardSummary } from "./inventory/api";

export function endpoint(host: string | null, port: number | null): string {
  if (!host || !port) return "—";
  return `${host.includes(":") ? `[${host}]` : host}:${port}`;
}

export function isLoopback(address: string): boolean {
  const normalized = address.trim().toLowerCase();
  return (
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(normalized) || normalized === "::1" || normalized === "0:0:0:0:0:0:0:1"
  );
}

export function RemoteEndpoints({
  bindAddress,
  bindPort,
  targetHost,
  targetPort,
}: Pick<ForwardSummary, "bindAddress" | "bindPort" | "targetHost" | "targetPort">) {
  const { t } = useI18n();
  return (
    <dl className="mt-1 mb-0 text-xs text-muted-foreground">
      {[
        [t("tunnels.remoteListener"), endpoint(bindAddress, bindPort)],
        [t("tunnels.localTarget"), endpoint(targetHost, targetPort)],
      ].map(([label, value]) => (
        <div key={label} className="flex flex-wrap gap-x-2">
          <dt>{label}</dt>
          <dd className="m-0 break-all font-mono select-text">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function RemoteScope({ address }: { address: string }) {
  const { t } = useI18n();
  return (
    <>
      <p className="mt-2 mb-0 text-xs text-muted-foreground">{t("tunnels.remoteScope")}</p>
      {address && !isLoopback(address) ? (
        <p role="note" className="mt-2 mb-0 text-sm text-attention">
          {t("tunnels.remoteNonLoopback")}
        </p>
      ) : null}
    </>
  );
}
