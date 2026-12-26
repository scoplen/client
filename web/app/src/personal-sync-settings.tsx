// SPDX-License-Identifier: Apache-2.0
import { useProfile, useProfileCommands } from "./account-profiles";
import { Button, IconButton } from "@scoplen/ui";
import { Cloud, KeyRound } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useI18n } from "./i18n";
import {
  events,
  type PersonalBackgroundStatus,
  type PersonalSyncCommandError,
  type PersonalSyncKeyStatus,
} from "./ipc/bindings";
import { PersonalInventorySettings } from "./personal-inventory-settings";
import { LocalSync } from "./local-sync";

export function PersonalSyncSettings({
  authenticated,
  disabled,
  onBusyChange,
}: {
  authenticated: boolean;
  disabled: boolean;
  onBusyChange: (busy: boolean) => void;
}) {
  const commands = useProfileCommands();
  const { t } = useI18n();
  const [status, setStatus] = useState<PersonalSyncKeyStatus | null>(null);
  const [failed, setFailed] = useState<PersonalSyncCommandError | null>(null);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const pending = useRef(false);

  useEffect(() => {
    let active = true;
    void commands.personalSyncKeyStatus().then(
      (result) => {
        if (!active) return;
        if (result.status === "ok") setStatus(result.data);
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

  const connect = async () => {
    if (pending.current || disabled || !authenticated || loading) return;
    pending.current = true;
    setBusy(true);
    onBusyChange(true);
    setFailed(null);
    try {
      const result = await commands.connectPersonalSync();
      if (result.status === "ok") setStatus(result.data);
      else setFailed(result.error);
    } catch {
      setFailed("storage");
    } finally {
      pending.current = false;
      setBusy(false);
      onBusyChange(false);
    }
  };

  const blocked = busy || disabled || !authenticated || loading;
  const label = t(busy ? "settings.personal.working" : "settings.personal.sync.connect");
  return (
    <section aria-labelledby="personal-sync-title" className="mt-4 border-t border-border pt-4" aria-busy={busy}>
      <div className="flex items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <h3 id="personal-sync-title" className="flex items-center gap-2 text-sm font-medium">
            <Cloud aria-hidden="true" className="size-4 text-muted-foreground" />
            {t("settings.personal.sync.title")}
          </h3>
          {status === "verified" ? <BackgroundStatus /> : null}
          <p role="status" className="text-xs text-muted-foreground">
            {t(
              busy
                ? "settings.personal.sync.connecting"
                : status === "verified"
                  ? "settings.personal.sync.verified"
                  : status === "notConnected"
                    ? "settings.personal.sync.body"
                    : failed
                      ? "settings.personal.sync.unavailable"
                      : "settings.personal.sync.loading",
            )}
          </p>
        </div>
        {status === "verified" ? (
          <IconButton label={label} disabled={blocked} onClick={() => void connect()}>
            <KeyRound aria-hidden="true" className="size-4" />
          </IconButton>
        ) : null}
      </div>
      {failed ? (
        <p role="alert" className="mt-4 text-sm text-attention">
          {t(`settings.personal.error.${failed}`)}
        </p>
      ) : null}
      {!authenticated ? (
        <p className="mt-2 text-sm text-muted-foreground">{t("settings.personal.sync.authenticate")}</p>
      ) : null}
      {!loading && status !== "verified" ? (
        <Button className="mt-3" disabled={blocked} onClick={() => void connect()}>
          {label}
        </Button>
      ) : null}
      {status === "verified" ? (
        <PersonalInventorySettings
          authenticated={authenticated}
          disabled={busy || disabled}
          onBusyChange={onBusyChange}
        />
      ) : null}
      {authenticated ? <LocalSync /> : null}
    </section>
  );
}

function BackgroundStatus() {
  const commands = useProfileCommands();
  const generation = useProfile()?.snapshot.generation;
  const { t } = useI18n();
  const [status, setStatus] = useState<PersonalBackgroundStatus>("inactive");
  useEffect(() => {
    let active = true;
    let changed = false;
    let stop: (() => void) | undefined;
    void events.personalSyncChanged
      .listen((event) => {
        if (active && (generation === undefined || event.payload.profileGeneration === generation)) {
          changed = true;
          setStatus(event.payload.status);
        }
      })
      .then(async (unlisten) => {
        if (!active) {
          unlisten();
          return;
        }
        stop = unlisten;
        const saved = await commands.personalSyncBackgroundStatus();
        if (active && !changed) setStatus(saved);
      })
      .catch(() => {});
    return () => {
      active = false;
      stop?.();
    };
  }, [commands, generation]);
  const attention =
    status === "authenticationRequired" ||
    status === "rotationRequired" ||
    status === "permissionDenied" ||
    status === "failed";
  return (
    <p
      role={attention ? "alert" : "status"}
      className={attention ? "text-sm text-attention" : "text-xs text-muted-foreground"}
    >
      {t(`settings.personal.sync.background.${status}`)}
    </p>
  );
}
