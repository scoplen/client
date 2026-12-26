// SPDX-License-Identifier: Apache-2.0
import { useProfileCommands } from "./account-profiles";
import { IconButton } from "@scoplen/ui";
import { Monitor, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useI18n } from "./i18n";
import { type PersonalAccountSnapshot, type PersonalServerError } from "./ipc/bindings";

export function PersonalAccountSettings({
  authenticated,
  disabled,
  onBusyChange,
}: {
  authenticated: boolean;
  disabled: boolean;
  onBusyChange: (busy: boolean) => void;
}) {
  const commands = useProfileCommands();
  const { t, locale } = useI18n();
  const [snapshot, setSnapshot] = useState<PersonalAccountSnapshot | null>(null);
  const [failed, setFailed] = useState<PersonalServerError | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const pending = useRef(false);

  useEffect(() => {
    let active = true;
    void commands.personalAccountSnapshot().then(
      (result) => {
        if (!active) return;
        if (result.status === "ok") setSnapshot(result.data);
        else setFailed(result.error);
        setLoading(false);
      },
      () => {
        if (active) {
          setFailed("storage");
          setLoading(false);
        }
      },
    );
    return () => {
      active = false;
    };
  }, [commands]);

  const query = async () => {
    if (pending.current || disabled || !authenticated || loading) return;
    pending.current = true;
    setBusy(true);
    setFailed(null);
    onBusyChange(true);
    try {
      const result = await commands.queryPersonalAccount();
      if (result.status === "ok") setSnapshot(result.data);
      else setFailed(result.error);
    } catch {
      setFailed("storage");
    } finally {
      pending.current = false;
      setBusy(false);
      onBusyChange(false);
    }
  };

  return (
    <section aria-labelledby="personal-account-title" className="mt-4 border-t border-border pt-4" aria-busy={busy}>
      <div className="flex items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <h3 id="personal-account-title" className="flex items-center gap-2 text-sm font-medium">
            <Monitor aria-hidden="true" className="size-4 text-muted-foreground" />
            {t("settings.personal.account.title")}
          </h3>
          <p role="status" className="text-xs text-muted-foreground">
            {t(
              busy
                ? "settings.personal.account.querying"
                : loading
                  ? "settings.personal.account.loading"
                  : snapshot
                    ? "settings.personal.account.saved"
                    : authenticated
                      ? "settings.personal.account.empty"
                      : "settings.personal.account.authenticate",
            )}
          </p>
        </div>
        <IconButton
          label={t(busy ? "settings.personal.working" : "settings.personal.account.query")}
          disabled={busy || disabled || loading || !authenticated}
          onClick={() => void query()}
        >
          <RefreshCw aria-hidden="true" className={`size-4 ${busy ? "motion-safe:animate-spin" : ""}`} />
        </IconButton>
      </div>
      {failed ? (
        <p role="alert" className="mt-4 text-sm text-attention">
          {t(
            failed === "network" || failed === "connectionBeforeRequest"
              ? "settings.personal.account.network"
              : failed === "authenticationRequired"
                ? "settings.personal.account.authenticate"
                : failed === "refreshDeferred"
                  ? "settings.personal.account.deferred"
                  : `settings.personal.error.${failed}`,
          )}
        </p>
      ) : null}
      {snapshot ? (
        <>
          <dl className="mt-4 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm sm:grid-cols-[8rem_minmax(0,1fr)] sm:items-baseline sm:gap-x-0">
            <dt className="text-muted-foreground">{t("settings.personal.account.email")}</dt>
            <dd className="m-0 break-all select-text">{snapshot.email ?? t("settings.personal.account.noEmail")}</dd>
            <dt className="text-muted-foreground">{t("settings.personal.account.queriedAt")}</dt>
            <dd className="m-0 break-words">
              {new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(
                Number(snapshot.queriedAt),
              )}
            </dd>
          </dl>
          <ul className="mt-4 list-none divide-y divide-border p-0" aria-label={t("settings.personal.account.devices")}>
            {snapshot.devices.map((device) => (
              <li key={device.id} className="min-w-0 text-sm">
                <details>
                  <summary className="cursor-pointer py-2 hover:text-primary">
                    <span className="min-w-0 break-words font-medium [overflow-wrap:anywhere]">
                      {device.name || t("settings.personal.account.unnamed")}
                    </span>
                    {device.current ? (
                      <span className="ml-2 text-xs text-muted-foreground">
                        {t("settings.personal.account.current")}
                      </span>
                    ) : null}
                    <span className="ml-3 text-xs text-muted-foreground [overflow-wrap:anywhere]">
                      {t("settings.personal.account.platform", {
                        platform: device.platform || t("settings.personal.account.unspecified"),
                      })}
                    </span>
                  </summary>
                  <p className="break-all pb-2 select-text font-mono text-xs text-muted-foreground">{device.id}</p>
                </details>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted-foreground">{t("settings.personal.account.claims")}</p>
        </>
      ) : null}
      {!authenticated && snapshot ? (
        <p className="mt-3 text-sm text-muted-foreground">{t("settings.personal.account.authenticate")}</p>
      ) : null}
    </section>
  );
}
