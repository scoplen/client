// SPDX-License-Identifier: Apache-2.0
import { invoke } from "@tauri-apps/api/core";
import { Button, Dialog, Field, Select } from "@scoplen/ui";
import { Clock3, Cloud, CloudAlert, CloudCheck, CloudOff, CloudSync, Laptop, Plus } from "lucide-react";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useReducer,
  type ReactNode,
} from "react";
import { commands, events, makeCommands, type PersonalServerError, type ProfileSnapshot } from "./ipc/bindings";
import { useI18n } from "./i18n";
import { TerminalProfilesProvider } from "./terminal-profiles";

type ProfileContext = {
  offerLocal: boolean;
  snapshot: ProfileSnapshot;
  commands: typeof commands;
  accept: (snapshot: ProfileSnapshot) => void;
  organizationCapabilities: OrganizationCapabilitiesState;
  refreshOrganizationCapabilities: () => void;
};
const Context = createContext<ProfileContext | null>(null);

export type OrganizationCapabilitiesState =
  | { status: "disabled" }
  | { status: "loading" }
  | { status: "enabled"; allowCreation: boolean }
  | { status: "error"; error: PersonalServerError | string };

export function useProfile() {
  return useContext(Context);
}
export function useProfileCommands() {
  return useContext(Context)?.commands ?? commands;
}

/** Every view captures one immutable invoker; obsolete callbacks never borrow a newer profile. */
export function AccountProfilesBoundary({ children }: { children: ReactNode }) {
  const [{ snapshot, offerLocal }, setSnapshot] = useReducer(
    (prior: { snapshot: ProfileSnapshot | null; offerLocal: boolean }, next: ProfileSnapshot) => {
      if (prior.snapshot?.generation === next.generation) return { ...prior, snapshot: next };
      return {
        snapshot: next,
        offerLocal:
          !!next.selected &&
          next.accounts.some((entry) => entry.id === next.selected && entry.ready) &&
          prior.snapshot?.selected === null &&
          !prior.snapshot.accounts.some((entry) => entry.id === next.selected && entry.ready),
      };
    },
    { snapshot: null, offerLocal: false },
  );
  const [failed, setFailed] = useState(false);
  const [reload, setReload] = useState(0);
  const { t } = useI18n();
  useEffect(() => {
    let active = true;
    let stop: (() => void) | undefined;
    void events.profileChanged
      .listen((event) => {
        if (active) setSnapshot(event.payload.snapshot);
      })
      .then((unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      })
      .catch(() => {
        if (active) setFailed(true);
      });
    void commands
      .accountProfilesSnapshot()
      .then((result) => {
        if (!active) return;
        if (result.status === "ok") {
          setSnapshot(result.data);
          setFailed(false);
        } else setFailed(true);
      })
      .catch(() => {
        if (active) setFailed(true);
      });
    return () => {
      active = false;
      stop?.();
    };
  }, [reload]);
  if (!snapshot)
    return (
      <main id="main" className="mx-auto max-w-xl px-6 py-16" aria-busy={!failed}>
        <h1 className="ui-display text-xl">{t(failed ? "accounts.unavailable" : "accounts.loading")}</h1>
        {failed ? (
          <Button className="mt-4" onClick={() => setReload((value) => value + 1)}>
            {t("accounts.reload")}
          </Button>
        ) : null}
      </main>
    );
  return (
    <BoundProfile key={snapshot.generation} snapshot={snapshot} accept={setSnapshot} offerLocal={offerLocal}>
      {children}
    </BoundProfile>
  );
}

function BoundProfile({
  snapshot,
  accept,
  children,
  offerLocal,
}: {
  offerLocal: boolean;
  snapshot: ProfileSnapshot;
  accept: (snapshot: ProfileSnapshot) => void;
  children: ReactNode;
}) {
  const [binding] = useState(() => bindProfileCommands(snapshot.generation));
  const [offer] = useState(offerLocal);
  const [organizationCapabilities, setOrganizationCapabilities] = useState<OrganizationCapabilitiesState>(() =>
    snapshot.selected ? { status: "loading" } : { status: "disabled" },
  );
  const refreshOrganizationCapabilities = useCallback(() => {
    if (snapshot.selected) setOrganizationCapabilities({ status: "loading" });
  }, [snapshot.selected]);
  useEffect(() => {
    if (!snapshot.selected || organizationCapabilities.status !== "loading") return;
    let active = true;
    void binding.commands.teamCapabilities().then(
      (result) => {
        if (!active) return;
        if (result.status === "ok") {
          setOrganizationCapabilities(
            result.data?.enabled === true
              ? { status: "enabled", allowCreation: result.data.allowCreation }
              : { status: "disabled" },
          );
        } else if (result.error === "permissionDenied" || result.error === "invalidTeamResponse") {
          setOrganizationCapabilities({ status: "disabled" });
        } else {
          setOrganizationCapabilities({ status: "error", error: result.error });
        }
      },
      () => {
        if (active) setOrganizationCapabilities({ status: "error", error: "network" });
      },
    );
    return () => {
      active = false;
    };
  }, [binding.commands, snapshot.selected, organizationCapabilities.status]);
  useEffect(() => {
    if (organizationCapabilities.status !== "error") return;
    const retry = window.setTimeout(refreshOrganizationCapabilities, 30_000);
    return () => window.clearTimeout(retry);
  }, [organizationCapabilities.status, refreshOrganizationCapabilities]);
  useLayoutEffect(() => {
    binding.activate();
    return binding.deactivate;
  }, [binding]);
  return (
    <Context.Provider
      value={{
        snapshot,
        commands: binding.commands,
        accept,
        offerLocal: offer,
        organizationCapabilities,
        refreshOrganizationCapabilities,
      }}
    >
      <TerminalProfilesProvider>{children}</TerminalProfilesProvider>
    </Context.Provider>
  );
}

function bindProfileCommands(generation: string) {
  let active = true;
  const bound = makeCommands(
    async <T,>(command: string, args?: Parameters<typeof invoke>[1], options?: Parameters<typeof invoke>[2]) => {
      if (!active) throw new Error("profileChanged");
      const headers = new Headers(options?.headers);
      headers.set("x-scoplen-profile-generation", generation);
      try {
        const result = await invoke<T>(command, args, { ...options, headers });
        if (!active) throw new Error("profileChanged");
        return result;
      } catch (error) {
        if (!active) throw new Error("profileChanged", { cause: error });
        throw error;
      }
    },
  );
  return {
    commands: bound,
    activate: () => {
      active = true;
    },
    deactivate: () => {
      active = false;
    },
  };
}

const syncIcons = { pending: CloudSync, paused: CloudOff, synced: CloudCheck, attention: CloudAlert, offline: Clock3 };

function useSyncStatus(enabled: boolean) {
  const commands = useProfileCommands();
  const [status, setStatus] = useState<keyof typeof syncIcons>("pending");
  useEffect(() => {
    if (!enabled) return;
    let active = true;
    let running = false;
    const refresh = async () => {
      if (!active || running) return;
      running = true;
      try {
        const bg = await commands.personalSyncBackgroundStatus();
        if (!active) return;
        if (bg === "connecting") setStatus("pending");
        else if (bg === "inactive") setStatus("paused");
        else if (bg === "connected" || bg === "polling") {
          const state = await commands.personalInventoryStatus();
          if (!active) return;
          if (state.status === "error" || state.data.recovery.length) setStatus("attention");
          else if (bg === "polling") setStatus("offline");
          else
            setStatus(
              state.data.pending || state.data.appliedCursor !== state.data.acknowledgedCursor ? "pending" : "synced",
            );
        } else setStatus("attention");
      } catch {
        if (active) setStatus("attention");
      } finally {
        running = false;
      }
    };
    void refresh();
    const interval = window.setInterval(() => void refresh(), 15000);
    let stop: (() => void) | undefined;
    void events.personalSyncChanged
      .listen(() => void refresh())
      .then((unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      })
      .catch(() => undefined);
    return () => {
      active = false;
      window.clearInterval(interval);
      stop?.();
    };
  }, [commands, enabled]);
  return enabled ? status : null;
}

function profileChoices(snapshot: ProfileSnapshot, personal: string) {
  const ready = snapshot.accounts.filter((account) => account.ready);
  const names = new Map<string, number>();
  const tails = new Map<string, number>();
  const choices = ready.map((account) => {
    const label = ready.length === 1 ? personal : account.origin.replace(/^https:\/\//, "");
    // Similar origins can truncate alike in the title bar.
    const prefix = label.slice(0, 12);
    const tail = account.accountId.slice(-6);
    const key = `${prefix} ${tail}`;
    names.set(prefix, (names.get(prefix) ?? 0) + 1);
    tails.set(key, (tails.get(key) ?? 0) + 1);
    return { account, label, prefix, tail, key };
  });
  return choices.map(({ account, label, prefix, tail, key }, index) => {
    const suffix = names.get(prefix) === 1 ? undefined : tails.get(key) === 1 ? tail : `#${index + 1}`;
    return { account, label, suffix };
  });
}

export function ProfileSwitcher({ onSync }: { onSync?: () => void } = {}) {
  const profile = useProfile();
  const { t } = useI18n();
  const [target, setTarget] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const form = useRef<HTMLFormElement>(null);
  const selector = useRef<HTMLButtonElement>(null);
  const sync = useSyncStatus(!!profile?.snapshot.selected && !profile.snapshot.retainedProfile && !!onSync);
  if (!profile) return null;
  const snapshot = profile.snapshot;
  if (snapshot.retainedProfile)
    return <span className="max-w-40 truncate text-xs text-muted-foreground">{t("accounts.retained")}</span>;
  const syncLabel = sync ? t(`sync.state.${sync}`) : undefined;
  const SyncIcon = sync ? syncIcons[sync] : Cloud;
  const accounts = profileChoices(snapshot, t("accounts.personal"));
  const destination = accounts.find(({ account }) => account.id === target);
  const select = async () => {
    if (busy || target === undefined) return;
    setBusy(true);
    setFailed(null);
    const input = form.current?.elements.namedItem("passphrase") as HTMLInputElement | null;
    const request = commands.selectAccountProfile(snapshot.generation, target || null, input?.value || null);
    if (input) input.value = "";
    try {
      const result = await request;
      if (result.status === "ok") profile.accept(result.data);
      else setFailed(result.error);
    } catch {
      setFailed("profileUnavailable");
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      {syncLabel && (
        <span role="status" className="sr-only">
          {syncLabel}
        </span>
      )}
      <Select
        ref={selector}
        label={t("accounts.selector")}
        value={snapshot.selected ?? ""}
        disabled={busy || target !== undefined}
        size="toolbar"
        className="max-w-52"
        options={[
          { value: "", label: t("accounts.local"), icon: <Laptop className="size-4" /> },
          ...accounts.map(({ account, label, suffix }) => ({
            value: account.id,
            label,
            suffix,
            description: `${account.origin} · ${account.accountId}`,
            icon:
              account.id === snapshot.selected ? (
                <SyncIcon
                  className={`size-4 ${sync === "attention" ? "text-attention" : sync === "synced" ? "text-primary" : ""}`}
                />
              ) : (
                <Cloud className="size-4" />
              ),
            hint: account.id === snapshot.selected ? syncLabel : undefined,
          })),
          ...(onSync && !snapshot.selected
            ? [{ value: "enable-sync", label: t("sync.enable"), icon: <Plus className="size-4" /> }]
            : []),
        ]}
        onValueChange={(value) => {
          if (value === "enable-sync" && onSync) {
            onSync();
            return;
          }
          setTarget(value);
          setFailed(null);
        }}
      />
      <Dialog
        open={target !== undefined}
        onOpenChange={(open) => {
          if (!open && !busy) setTarget(undefined);
        }}
        title={t("accounts.switchTitle")}
        description={t("accounts.switchBody")}
        closeLabel={t("accounts.keep")}
        finalFocus={selector}
        footer={
          <>
            <Button disabled={busy} onClick={() => setTarget(undefined)}>
              {t("accounts.keep")}
            </Button>
            <Button variant="primary" disabled={busy} onClick={() => void select()}>
              {t(busy ? "accounts.switching" : "accounts.switch")}
            </Button>
          </>
        }
      >
        <form
          ref={form}
          onSubmit={(event) => {
            event.preventDefault();
            void select();
          }}
          aria-busy={busy}
        >
          {destination && (
            <details className="mb-4 text-xs text-muted-foreground">
              <summary className="cursor-pointer text-sm font-medium wrap-anywhere text-foreground">
                {destination.label} {destination.suffix}
              </summary>
              <dl className="mt-2 grid gap-1">
                <dt>{t("accounts.origin")}</dt>
                <dd className="font-mono wrap-anywhere text-foreground select-text">{destination.account.origin}</dd>
                <dt className="mt-1">{t("settings.personal.account.id")}</dt>
                <dd className="font-mono wrap-anywhere text-foreground select-text">{destination.account.accountId}</dd>
              </dl>
            </details>
          )}
          {target ? (
            <Field
              name="passphrase"
              type="password"
              autoComplete="off"
              label={t("accounts.passphrase")}
              hint={t("accounts.passphraseHint")}
              disabled={busy}
            />
          ) : null}
          {failed ? <AccountError code={failed} /> : null}
        </form>
      </Dialog>
    </>
  );
}

export function AccountError({ code }: { code: string }) {
  const { t } = useI18n();
  const known = [
    "invalidInput",
    "setupFile",
    "setupExpired",
    "setupRequired",
    "setupMismatch",
    "hostedPersonalUnavailable",
    "hostedPersonalBrowser",
    "activeWork",
    "syncInvalid",
    "syncExpired",
    "syncNetwork",
    "busy",
    "profileChanged",
    "profileChanging",
    "retainedProfile",
    "existingProfile",
    "notPrepared",
    "recoveryRequired",
    "recoverySave",
    "outcomeUnknown",
    "cancelled",
    "network",
    "unsupportedService",
    "policyDenied",
    "registrationDenied",
    "quotaExceeded",
    "retryDeferred",
    "explicitRetryRequired",
    "verification",
    "serviceUnavailable",
    "storage",
    "profileUnavailable",
    "profileUnlock",
    "installation",
    "passphraseRequired",
    "signInExisting",
    "signInAgain",
    "signInDenied",
    "signInPolicy",
    "deviceQuota",
  ] as const;
  const key = known.find((value) => value === code) ?? "storage";
  return (
    <p role="alert" className="mt-4 text-sm text-attention">
      {t(`accounts.error.${key}`)}
    </p>
  );
}
