// SPDX-License-Identifier: Apache-2.0
import { Check, Copy, ShieldCheck } from "lucide-react";
import { Button, IconButton } from "@scoplen/ui";
import { useCallback, useEffect, useRef, useState } from "react";
import { useI18n } from "./i18n";
import { type PersonalServerError, type PersonalServerStatus, type SessionTarget } from "./ipc/bindings";
import { useProfileCommands } from "./account-profiles";
import { AccountRegistration } from "./account-registration";
import { PersonalSyncSettings } from "./personal-sync-settings";
import { PersonalAccountSettings } from "./personal-account-settings";
import { PasswordChangeSettings } from "./password-change-settings";
import { TeamSettings } from "./team-settings";

export function PersonalSettings({
  onConnect,
  setupRequest = 0,
  teamEnabled,
}: {
  onConnect?: (target: SessionTarget) => void;
  setupRequest?: number;
  /** Deployment capability discovered by the native account boundary. */
  teamEnabled?: boolean;
} = {}) {
  const commands = useProfileCommands();
  const { t } = useI18n();
  const [status, setStatus] = useState<PersonalServerStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [verification, setVerification] = useState<"idle" | "working" | "verified">("idle");
  const [failed, setFailed] = useState<PersonalServerError | null>(null);
  const mounted = useRef(false);
  const pending = useRef(false);
  const statusRequest = useRef(0);

  const reload = useCallback(async () => {
    const request = ++statusRequest.current;
    try {
      const result = await commands.personalServerStatus();
      if (!mounted.current || request !== statusRequest.current) return;
      if (result.status === "ok") setStatus(result.data);
      else setFailed(result.error);
    } catch {
      if (mounted.current && request === statusRequest.current) setFailed("storage");
    }
  }, [commands]);

  useEffect(() => {
    let active = true;
    mounted.current = true;
    void commands.personalServerStatus().then(
      (result) => {
        if (!active) return;
        if (result.status === "ok") setStatus(result.data);
        else setFailed(result.error);
      },
      () => {
        if (active) setFailed("storage");
      },
    );
    return () => {
      active = false;
      mounted.current = false;
    };
  }, [commands]);

  const authenticate = async () => {
    if (pending.current) return;
    pending.current = true;
    ++statusRequest.current;
    setBusy(true);
    setVerification("working");
    setFailed(null);
    try {
      const result = await (status?.phase === "revalidation_required"
        ? commands.revalidateRetainedDevice()
        : commands.authenticatePersonalServer());
      if (!mounted.current) return;
      if (result.status === "ok") {
        setStatus(result.data);
        setVerification(result.data.phase === "authenticated" ? "verified" : "idle");
      } else {
        setFailed(result.error);
        setVerification("idle");
      }
      await reload();
    } catch {
      if (mounted.current) {
        setFailed("storage");
        setVerification("idle");
      }
    } finally {
      pending.current = false;
      if (mounted.current) setBusy(false);
    }
  };

  const childBusy = useCallback(
    (value: boolean) => {
      pending.current = value;
      if (!mounted.current) return;
      setBusy(value);
      setVerification("idle");
      if (!value) void reload();
    },
    [reload],
  );

  if (status?.phase === "not_configured" && !failed) return <AccountRegistration setupRequest={setupRequest} />;

  const revalidation = status?.phase === "revalidation_required";
  const configured = revalidation || status?.phase === "authenticated" || status?.phase === "authentication_required";
  const authenticated = status?.phase === "authenticated";
  const context = `${status?.origin ?? ""}/${status?.accountId ?? ""}/${status?.deviceId ?? ""}`;

  return (
    <section className="mt-6" aria-labelledby="personal-title" aria-busy={busy}>
      <h2 id="personal-title" className="sr-only">
        {t("settings.personal.title")}
      </h2>
      {failed ? (
        <p role="alert" className="mt-4 text-sm text-attention">
          {t(`settings.personal.error.${failed}`)}
        </p>
      ) : null}
      {failed ? (
        <Button
          className="mt-4"
          variant="secondary"
          disabled={busy}
          onClick={() => {
            setFailed(null);
            void reload();
          }}
        >
          {t("settings.personal.reload")}
        </Button>
      ) : null}
      {!status && !failed ? (
        <p role="status" className="mt-2 text-sm text-muted-foreground">
          {t("settings.personal.loading")}
        </p>
      ) : null}
      {status?.phase === "retired_entry" ? (
        <p role="status" className="mt-2 text-sm text-muted-foreground">
          {t("settings.personal.error.retiredEntry")}
        </p>
      ) : null}
      {configured && status ? (
        <div key={context}>
          {setupRequest ? (
            <p role="status" className="mt-2 text-sm text-muted-foreground">
              {t("accounts.setupLocalProfile")}
            </p>
          ) : null}
          <dl className="grid gap-2 text-sm [&>div]:grid [&>div]:grid-cols-1 [&>div]:items-center sm:[&>div]:grid-cols-[8rem_minmax(0,1fr)]">
            {status.origin ? <PersonalServerAddress key={status.origin} origin={status.origin} /> : null}
            <div>
              <dt className="text-muted-foreground">{t("settings.personal.deviceName")}</dt>
              <dd className="flex items-center justify-between gap-2">
                <span className="min-w-0 [overflow-wrap:anywhere]">{status.deviceName}</span>
                {authenticated ? (
                  <div className="flex items-center gap-2">
                    <span role="status" className="text-xs text-muted-foreground">
                      {verification === "working"
                        ? t("settings.personal.working")
                        : verification === "verified" && !failed
                          ? t("settings.personal.authenticatedBody")
                          : null}
                    </span>
                    <IconButton
                      label={t(
                        verification === "working" ? "settings.personal.working" : "settings.personal.authenticate",
                      )}
                      disabled={busy}
                      aria-describedby="personal-authentication-hint"
                      onClick={() => void authenticate()}
                    >
                      <ShieldCheck aria-hidden="true" className="size-4" />
                    </IconButton>
                  </div>
                ) : null}
              </dd>
            </div>
          </dl>
          <details className="mt-2 text-xs text-muted-foreground">
            <summary className="w-fit cursor-pointer py-1 hover:text-foreground">
              {t("settings.personal.account.id")}
            </summary>
            <p className="mt-1 break-all select-text font-mono">{status.accountId}</p>
          </details>
          {!authenticated ? (
            <p role="status" className="mt-4 text-sm text-muted-foreground">
              {t(revalidation ? "settings.personal.revalidationBody" : "settings.personal.authenticationRequiredBody")}
            </p>
          ) : null}
          <p id="personal-authentication-hint" className="sr-only">
            {t("settings.personal.authenticationHint")}
          </p>
          {!authenticated ? (
            <Button
              className="mt-3"
              disabled={busy}
              aria-describedby="personal-authentication-hint"
              onClick={() => void authenticate()}
            >
              {t(
                busy
                  ? "settings.personal.working"
                  : revalidation
                    ? "settings.personal.revalidate"
                    : "settings.personal.authenticate",
              )}
            </Button>
          ) : null}
          {!revalidation ? (
            <>
              <PersonalSyncSettings authenticated={authenticated} disabled={busy} onBusyChange={childBusy} />
              <PersonalAccountSettings authenticated={authenticated} disabled={busy} onBusyChange={childBusy} />
              <PasswordChangeSettings disabled={busy} onBusyChange={childBusy} />
              {authenticated && teamEnabled !== false ? (
                <TeamSettings authenticated disabled={busy} onBusyChange={childBusy} onConnect={onConnect} />
              ) : null}
            </>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

function PersonalServerAddress({ origin }: { origin: string }) {
  const { t } = useI18n();
  const [copyResult, setCopyResult] = useState<"copied" | "failed" | null>(null);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(origin);
      setCopyResult("copied");
    } catch {
      setCopyResult("failed");
    }
  };

  return (
    <div>
      <dt className="text-muted-foreground">{t("settings.personal.server")}</dt>
      <dd>
        <div className="flex items-center justify-between gap-2">
          <span className="min-w-0 break-all select-text">{origin}</span>
          <IconButton label={t("settings.personal.copyServerUrl")} onClick={() => void copy()}>
            {copyResult === "copied" ? (
              <Check aria-hidden="true" className="size-4 text-primary" />
            ) : (
              <Copy aria-hidden="true" className="size-4" />
            )}
          </IconButton>
        </div>
        <p role="status" className="text-xs text-muted-foreground">
          {copyResult === "copied" ? (
            <>
              <span>{t("settings.personal.serverUrlCopied")}</span> {t("settings.personal.addDeviceHint")}
            </>
          ) : null}
        </p>
        {copyResult === "failed" ? (
          <p role="alert" className="mt-2 text-sm text-attention">
            {t("settings.personal.copyServerUrlFailed")}
          </p>
        ) : null}
      </dd>
    </div>
  );
}
