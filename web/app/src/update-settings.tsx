// SPDX-License-Identifier: Apache-2.0
import { Download, RefreshCw } from "lucide-react";
import { Button, Checkbox } from "@scoplen/ui";
import { useEffect, useRef, useState } from "react";
import { useI18n } from "./i18n";
import { commands, type DesktopUpdateAction, type DesktopUpdateStatus } from "./ipc/bindings";

export function UpdateSettings() {
  const { t } = useI18n();
  const [status, setStatus] = useState<DesktopUpdateStatus>();
  const [failed, setFailed] = useState(false);
  const [pending, setPending] = useState(false);
  const request = useRef(0);

  useEffect(() => {
    let active = true;
    const invalidate = () => {
      ++request.current;
    };
    const read = async () => {
      const number = request.current;
      try {
        const result = await commands.desktopUpdateStatus();
        if (active && number === request.current) {
          setStatus(result);
          setFailed(false);
        }
      } catch {
        if (active && number === request.current) setFailed(true);
      }
    };
    void read();
    const timer = window.setInterval(() => void read(), 2000);
    return () => {
      active = false;
      window.clearInterval(timer);
      invalidate();
    };
  }, []);

  const perform = async (action: DesktopUpdateAction) => {
    const number = ++request.current;
    setPending(true);
    setFailed(false);
    try {
      const result = await commands.desktopUpdate(action);
      if (number === request.current) setStatus(result);
    } catch {
      if (number === request.current) setFailed(true);
    } finally {
      if (number === request.current) {
        ++request.current;
        setPending(false);
      }
    }
  };

  if (!status)
    return (
      <p role="status" className="mt-6 text-sm">
        {failed ? t("updates.failed") : t("updates.loading")}
      </p>
    );
  const { phase, issue, nextVersion } = status;
  const busy = pending || phase === "checking" || phase === "downloading" || phase === "installing";
  const unavailable = issue === "unconfigured" || issue === "disabled" || issue === "policy";

  return (
    <section className="mt-6 max-w-xl" aria-labelledby="update-title">
      <h2 className="text-base font-medium" id="update-title">
        {t("updates.version", { version: status.currentVersion })}
      </h2>
      <div role="status" className="mt-2 text-sm text-muted-foreground">
        {phase !== "idle" && !unavailable && (!issue || nextVersion) ? (
          <p>{t(`updates.phase.${phase}`, { version: nextVersion ?? "" })}</p>
        ) : null}
        {issue ? (
          <p className={unavailable ? undefined : "mt-2 text-attention"}>{t(`updates.issue.${issue}`)}</p>
        ) : null}
        {failed ? <p className="mt-2 text-attention">{t("updates.failed")}</p> : null}
      </div>
      {!unavailable ? (
        <>
          {phase === "ready" ? <p className="mt-2 text-sm">{t("updates.review")}</p> : null}
          <div className="mt-4 flex flex-wrap gap-2">
            {nextVersion && phase === "ready" ? (
              <Button disabled={busy} onClick={() => void perform({ kind: "install", version: nextVersion })}>
                {t("updates.apply")}
              </Button>
            ) : null}
            {nextVersion && phase === "available" && issue !== "invalid" ? (
              <Button
                className="gap-1.5"
                disabled={busy}
                onClick={() => void perform({ kind: "download", version: nextVersion })}
              >
                <Download aria-hidden="true" className="size-4" />
                {t("updates.download")}
              </Button>
            ) : null}
            <Button
              className="gap-1.5"
              variant="secondary"
              title={t("updates.phase.idle")}
              disabled={busy}
              onClick={() => void perform({ kind: "check" })}
            >
              <RefreshCw aria-hidden="true" className="size-4" />
              {t("updates.check")}
            </Button>
          </div>
          <label className="mt-7 flex items-start gap-3 text-sm">
            <Checkbox
              className="mt-[calc((1lh-1rem)/2)]"
              checked={status.automatic}
              disabled={busy}
              onChange={(event) => void perform({ kind: "automatic", enabled: event.target.checked })}
            />
            <span>
              {t("updates.automatic")}
              <span className="mt-1 block text-muted-foreground">{t("updates.schedule")}</span>
            </span>
          </label>
        </>
      ) : null}
    </section>
  );
}
