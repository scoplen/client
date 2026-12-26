// SPDX-License-Identifier: Apache-2.0
import { ExternalLink, FileInput } from "lucide-react";
import { Button, Field, Segmented } from "@scoplen/ui";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  commands as applicationCommands,
  type RegistrationView,
  type PasswordSignInView,
  type RegistrationIntent,
  type RegistrationSetupView,
  type HostedWorkspace,
} from "./ipc/bindings";
import { AccountError, useProfile, useProfileCommands } from "./account-profiles";
import { useI18n } from "./i18n";

export function AccountRegistration({ setupRequest = 0 }: { setupRequest?: number } = {}) {
  const profile = useProfile();
  const retained = profile?.snapshot.retainedProfile ?? false;
  const commands = useProfileCommands();
  const { t, locale } = useI18n();
  const [mode, setMode] = useState<"registration" | "signIn">("signIn");
  const [pending, setPending] = useState<RegistrationView | PasswordSignInView | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const [manualOrigin, setManualOrigin] = useState("");
  const [setup, setSetup] = useState<{ preview: RegistrationSetupView; operationId: string | null } | null>(null);
  const [hosted, setHosted] = useState<"official" | "custom" | null>(null);
  const [connection, setConnection] = useState<"server" | "hosted">("server");
  const [discovered, setDiscovered] = useState<HostedWorkspace | null>(null);
  const [code, setCode] = useState<string | null>(null);
  const browser = useRef<string | null>(null);
  const mounted = useRef(false);
  const ticket = useRef<string | null>(null);
  const form = useRef<HTMLFormElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const handledSetup = useRef(0);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (browser.current) void commands.cancelHostedSync(browser.current).catch(() => undefined);
      browser.current = null;
      if (ticket.current) void applicationCommands.stopAccountOperation(ticket.current).catch(() => undefined);
    };
  }, [commands]);
  useEffect(() => {
    if (retained) return;
    let active = true;
    void Promise.all([commands.registrationStatus(), commands.passwordSignInStatus()])
      .then(([registration, signIn]) => {
        if (!active) return;
        if (registration.status === "error") setFailed(registration.error);
        else if (signIn.status === "error") setFailed(signIn.error);
        else {
          const resumed = signIn.data ?? registration.data;
          setPending(resumed);
          if (resumed) setMode(signIn.data ? "signIn" : "registration");
        }
        setLoading(false);
      })
      .catch(() => {
        if (active) {
          setFailed("storage");
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [commands, reload, retained]);
  useEffect(() => {
    if (retained) return;
    let active = true;
    void applicationCommands
      .hostedPersonalAvailable()
      .then(async (available) => {
        if (!active || !available) return;
        const official = await applicationCommands.hostedPersonalOfficial();
        if (active) setHosted(official ? "official" : "custom");
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [retained]);

  const run = useCallback(
    async (
      operation: (
        id: string,
      ) => Promise<
        { status: "ok"; data: RegistrationView | PasswordSignInView | null } | { status: "error"; error: string }
      >,
    ) => {
      if (ticket.current) return;
      const id = crypto.randomUUID();
      ticket.current = id;
      setBusy(true);
      setFailed(null);
      try {
        const result = await operation(id);
        if (!mounted.current) return;
        if (result.status === "ok") {
          if (result.data) setPending(result.data);
        } else setFailed(result.error);
      } catch {
        if (mounted.current) setFailed("storage");
      } finally {
        ticket.current = null;
        if (mounted.current) {
          setBusy(false);
          setReload((value) => value + 1);
        }
      }
    },
    [],
  );
  const cancelBrowser = useCallback(() => {
    const id = browser.current;
    browser.current = null;
    setCode(null);
    setConnection("server");
    if (id) void commands.cancelHostedSync(id).catch(() => undefined);
  }, [commands]);
  const connect = async () => {
    if (browser.current || ticket.current) return;
    const id = crypto.randomUUID();
    browser.current = id;
    setFailed(null);
    setCode("");
    const current = () => mounted.current && browser.current === id;
    try {
      const started = await commands.startHostedSync(id, locale === "zh-Hans");
      if (!current()) return;
      if (started.status === "error") {
        setFailed(started.error);
        return;
      }
      setCode(started.data);
      while (current()) {
        await new Promise<void>((resolve) => window.setTimeout(resolve, 3000));
        if (!current()) return;
        const result = await commands.pollHostedSync(id);
        if (!current()) return;
        if (result.status === "error") {
          setFailed(result.error);
          return;
        }
        if (!result.data) continue;
        const workspace = result.data;
        setDiscovered(workspace);
        setMode(workspace.setup ? "registration" : "signIn");
        setManualOrigin(workspace.origin);
        setSetup(workspace.setup ? { preview: workspace.setup, operationId: null } : null);
        break;
      }
    } catch {
      if (current()) setFailed("syncNetwork");
    } finally {
      if (current()) {
        browser.current = null;
        setCode(null);
      }
    }
  };
  useLayoutEffect(() => {
    // Focus before the first keystroke can land in the newly displayed form.
    if (discovered && code === null) heading.current?.focus();
  }, [discovered, code]);
  const openHostedSetup = () => {
    void run(async () => {
      const result = await applicationCommands.openHostedPersonal();
      return result.status === "ok" ? { status: "ok", data: null } : result;
    });
  };
  const prepare = () => {
    const current = form.current;
    if (!current || !current.reportValidity()) return;
    const value = (name: string) => (current.elements.namedItem(name) as HTMLInputElement).value;
    const input = current.elements.namedItem("password") as HTMLInputElement;
    const selectedSetup = mode === "registration" && setup?.operationId === null ? setup.preview : null;
    void run(async (id) => {
      const origin = value("origin");
      const username = value("username");
      const deviceName = value("deviceName");
      const result =
        mode === "signIn"
          ? commands.beginPasswordSignIn(id, origin, username, deviceName, input.value)
          : commands.prepareAccountRegistration(id, origin, username, deviceName, input.value, selectedSetup !== null);
      input.value = "";
      const prepared = await result;
      if (
        discovered &&
        mode === "signIn" &&
        prepared.status === "ok" &&
        prepared.data.phase === "ready" &&
        mounted.current
      ) {
        const admitted = await commands.exchangePasswordSignIn(id, prepared.data.operationId, "submit");
        if (admitted.status !== "ok" || !mounted.current || admitted.data.phase !== "committed") return admitted;
        setPending(admitted.data);
        return installProfile(id, admitted.data.operationId, null);
      }
      if (selectedSetup && prepared.status === "ok" && mounted.current) {
        setSetup({ preview: selectedSetup, operationId: prepared.data.operationId });
      }
      return prepared;
    });
  };
  const chooseSetup = (operationId: string | null, replace: boolean) => {
    void run(async (id) => {
      const result = await commands.chooseRegistrationSetup(id, operationId, replace);
      if (result.status === "error") return result;
      if (result.data && mounted.current) setSetup({ preview: result.data, operationId });
      return { status: "ok", data: null };
    });
  };
  const switchMode = (next: "registration" | "signIn") => {
    form.current?.reset();
    setConnection("server");
    setDiscovered(null);
    setManualOrigin("");
    setFailed(null);
    setMode(next);
    heading.current?.focus();
  };
  const clearSetup = (backToSignIn = false) => {
    if (!setup) {
      if (backToSignIn) switchMode("signIn");
      return;
    }
    void run(async () => {
      const result = await commands.clearRegistrationSetup(setup.operationId);
      if (result.status === "error") return result;
      if (mounted.current) {
        setSetup(null);
        if (backToSignIn) switchMode("signIn");
      }
      return { status: "ok", data: null };
    });
  };
  const installProfile = async (id: string, operationId: string, passphrase: string | null) => {
    if (!profile) return { status: "error", error: "profileChanged" } as const;
    const apply =
      mode === "signIn"
        ? applicationCommands.installPasswordSignInProfile
        : applicationCommands.installRegisteredProfile;
    const result = await apply(profile.snapshot.generation, id, operationId, passphrase);
    if (result.status === "error") return result;
    if (mounted.current) profile.accept(result.data);
    return { status: "ok", data: null } as const;
  };
  const install = () => {
    if (!pending) return;
    const input = form.current?.elements.namedItem("passphrase") as HTMLInputElement | null;
    void run((id) => {
      const request = installProfile(id, pending.operationId, input?.value || null);
      if (input) input.value = "";
      return request;
    });
  };
  const exchange = (intent: RegistrationIntent, confirmRecovery = false) => {
    if (!pending) return;
    void run(async (id) => {
      const usingSetup = intent !== "confirm" && setup?.operationId === pending.operationId;
      if (mode === "registration" && setup?.operationId === pending.operationId) setSetup(null);
      const result =
        mode === "signIn"
          ? await commands.exchangePasswordSignIn(id, pending.operationId, intent)
          : await commands.exchangeAccountRegistration(id, pending.operationId, intent, usingSetup, confirmRecovery);
      if (result.status !== "ok" || !mounted.current || result.data.phase !== "committed") return result;
      setPending(result.data);
      return installProfile(id, pending.operationId, null);
    });
  };
  const discard = () => {
    if (!pending) return;
    void run(async () => {
      const cancel = mode === "signIn" ? commands.discardPasswordSignIn : commands.discardRegistrationPreparation;
      const result = await cancel(pending.operationId);
      if (result.status === "ok" && mounted.current) {
        setSetup(null);
        setDiscovered(null);
        setConnection("server");
        setManualOrigin("");
      }
      return result.status === "ok" ? { status: "ok", data: null } : result;
    });
  };
  const entrySetup = mode === "registration" && setup?.operationId === null ? setup.preview : null;
  const pendingSetup = setup && setup.operationId === pending?.operationId ? setup.preview : null;
  const requiresSetup =
    mode === "registration" && pending !== null && "setupRequired" in pending && pending.setupRequired;
  const canChoosePendingSetup =
    requiresSetup &&
    (pending.phase === "recoveryRequired" || pending.phase === "ready" || pending.phase === "retryAvailable");
  useEffect(() => {
    if (
      !setupRequest ||
      handledSetup.current === setupRequest ||
      loading ||
      busy ||
      retained ||
      (pending && !canChoosePendingSetup)
    )
      return;
    handledSetup.current = setupRequest;
    cancelBrowser();
    const operationId = pending?.operationId ?? null;
    void run(async (id) => {
      const result = await commands.stageRegistrationSetup(id, operationId, setupRequest);
      if (result.status === "error") return result;
      if (result.data && mounted.current) {
        form.current?.reset();
        setDiscovered(null);
        setMode("registration");
        setSetup({ preview: result.data, operationId });
      }
      return { status: "ok", data: null };
    });
  }, [busy, cancelBrowser, canChoosePendingSetup, commands, loading, pending, retained, run, setupRequest]);
  const expiry = (selection: RegistrationSetupView) =>
    t("accounts.setupExpiry", { time: new Date(Number(selection.expiresAtMs)).toLocaleString(locale) });
  const setupFileActions = canChoosePendingSetup ? (
    <div className="flex flex-wrap gap-2">
      <Button disabled={busy} onClick={() => chooseSetup(pending.operationId, false)}>
        {t("accounts.setupOriginal")}
      </Button>
      <Button disabled={busy} onClick={() => chooseSetup(pending.operationId, true)}>
        {t("accounts.setupReplace")}
      </Button>
    </div>
  ) : null;
  if (profile?.snapshot.retainedProfile)
    return <p className="mt-4 text-sm text-muted-foreground">{t("accounts.retainedBody")}</p>;
  const choosing = !loading && !pending && !discovered && mode === "signIn";
  const showHosted = choosing && hosted === "official" && connection === "hosted";
  const hostedLabel = t("sync.continue");
  const [beforeBrand, afterBrand] = hostedLabel.split(t("sync.airilyio"));
  return (
    <section
      className="mt-6 max-w-lg"
      aria-labelledby={showHosted ? undefined : "registration-title"}
      aria-label={showHosted ? t("sync.title") : undefined}
      aria-busy={busy || loading}
    >
      {choosing && hosted === "official" ? (
        <div className="mb-5" inert={busy || code !== null}>
          <Segmented<"server" | "hosted">
            legend={t("sync.title")}
            value={connection}
            options={[
              { value: "server", label: t("sync.selfHosted") },
              { value: "hosted", label: t("sync.airilyio") },
            ]}
            onChange={(value) => {
              setFailed(null);
              setConnection(value);
            }}
          />
        </div>
      ) : null}
      {showHosted ? (
        <div className="scoplen-reveal grid justify-items-start gap-3 text-sm">
          {code === null ? (
            <>
              <p>{t("sync.hostedBody")}</p>
              <p id="hosted-limit" className="text-muted-foreground">
                {t("accounts.hostedLimit")}
              </p>
              <Button
                variant="primary"
                aria-label={hostedLabel}
                aria-describedby="hosted-limit"
                className="h-10! max-w-full gap-2 border-white/20! bg-[#181c26]! px-3! text-white! hover:bg-[#2a3140]!"
                disabled={busy}
                onClick={() => void connect()}
              >
                {beforeBrand}
                <img
                  src="/airilyio-wordmark.svg"
                  alt=""
                  width={125}
                  height={30}
                  className="h-auto w-[125px] shrink-0 forced-colors:hidden"
                />
                <span className="hidden forced-colors:inline">{t("sync.airilyio")}</span>
                {afterBrand}
                <ExternalLink aria-hidden="true" className="size-3.5" />
              </Button>
            </>
          ) : (
            <>
              <p role="status">{code ? t("sync.compare", { code }) : t("sync.starting")}</p>
              <Button onClick={cancelBrowser}>{t("sync.cancel")}</Button>
            </>
          )}
        </div>
      ) : null}
      <h2 hidden={showHosted} id="registration-title" ref={heading} tabIndex={-1} className="text-base font-medium">
        {t(mode === "signIn" ? "accounts.signInTitle" : "accounts.createTitle")}
      </h2>
      {loading ? (
        <p role="status" className="mt-3 text-sm">
          {t("accounts.loading")}
        </p>
      ) : null}
      {failed ? <AccountError code={failed} /> : null}
      {!pending && !loading && !showHosted ? (
        <form
          key={entrySetup?.origin ?? discovered?.origin ?? mode}
          ref={form}
          className="mt-2 grid gap-4"
          onSubmit={(event) => {
            event.preventDefault();
            prepare();
          }}
        >
          <p className="text-sm text-muted-foreground">
            {t(
              discovered
                ? discovered.setup
                  ? "sync.choosePassword"
                  : "sync.credentials"
                : mode === "signIn"
                  ? "accounts.signInBody"
                  : "accounts.createBody",
            )}
          </p>
          <Field
            name="origin"
            type="url"
            required
            label={t("accounts.origin")}
            placeholder="https://"
            disabled={busy}
            readOnly={entrySetup !== null || !!discovered}
            value={entrySetup?.origin ?? manualOrigin}
            onChange={(event) => setManualOrigin(event.currentTarget.value)}
            autoComplete="url"
          />
          {mode === "registration" && !discovered ? (
            <div className="grid gap-2">
              {entrySetup ? (
                <p role="status" className="text-sm text-muted-foreground">
                  {expiry(entrySetup)}
                </p>
              ) : null}
              <div className="flex flex-wrap gap-2">
                <Button className="gap-1.5" disabled={busy} onClick={() => chooseSetup(null, false)}>
                  <FileInput aria-hidden="true" className="size-4" />
                  {t(entrySetup ? "accounts.setupReplace" : "accounts.setupChoose")}
                </Button>
                {entrySetup ? (
                  <Button variant="ghost" disabled={busy} onClick={() => clearSetup()}>
                    {t("accounts.setupManual")}
                  </Button>
                ) : null}
              </div>
            </div>
          ) : null}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field
              className="min-w-0"
              name="username"
              defaultValue={mode === "registration" ? discovered?.suggestedName : undefined}
              required
              minLength={3}
              maxLength={64}
              label={t("accounts.username")}
              hint={mode === "registration" ? t("accounts.usernameHint") : undefined}
              disabled={busy}
              autoComplete="username"
            />
            <Field
              className="min-w-0"
              name="deviceName"
              defaultValue={discovered?.deviceName}
              required
              maxLength={128}
              label={t("accounts.deviceName")}
              disabled={busy}
              autoComplete="off"
            />
          </div>
          <Field
            name="password"
            type="password"
            required
            minLength={15}
            maxLength={256}
            label={t("accounts.password")}
            hint={mode === "registration" ? t("accounts.passwordHint") : undefined}
            disabled={busy}
            autoComplete={mode === "signIn" ? "current-password" : "new-password"}
          />
          <div className="flex flex-wrap gap-3">
            <Button variant="primary" type="submit" disabled={busy}>
              {t(
                busy
                  ? "accounts.preparing"
                  : discovered
                    ? mode === "signIn"
                      ? "sync.trust"
                      : "sync.create"
                    : mode === "signIn"
                      ? "accounts.signIn"
                      : "accounts.prepare",
              )}
            </Button>
            {mode === "registration" || discovered ? (
              <Button disabled={busy} onClick={() => clearSetup(true)}>
                {t("accounts.backToSignIn")}
              </Button>
            ) : null}
          </div>
        </form>
      ) : null}
      {choosing && !showHosted ? (
        <div className="mt-5 grid justify-items-start gap-3 border-t border-border pt-4 text-sm">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="text-muted-foreground">{t("accounts.existingServer")}</span>
            <Button variant="ghost" disabled={busy} onClick={() => switchMode("registration")}>
              {t("accounts.create")}
            </Button>
          </div>
          {hosted === "custom" ? (
            <Button className="gap-1.5" disabled={busy} onClick={openHostedSetup}>
              <ExternalLink aria-hidden="true" className="size-4" />
              {t("accounts.hostedCustom")}
            </Button>
          ) : null}
        </div>
      ) : null}
      {pending ? (
        <div className="mt-5 max-w-lg">
          <p className="break-all text-sm font-medium">
            {pending.username} · {pending.origin}
          </p>
          <p role="status" className="mt-3 text-sm text-muted-foreground">
            {pending.phase === "recoveryRequired"
              ? t("accounts.phase.recoveryRequired")
              : pending.phase === "signInRequired"
                ? t("accounts.signIn.phase.signInRequired")
                : t(mode === "signIn" ? `accounts.signIn.phase.${pending.phase}` : `accounts.phase.${pending.phase}`)}
          </p>
          {pending.retryNotBeforeMs ? (
            <p className="mt-2 text-sm">
              {t("accounts.retryAt", { time: new Date(Number(pending.retryNotBeforeMs)).toLocaleTimeString(locale) })}
            </p>
          ) : null}
          {canChoosePendingSetup && discovered && pendingSetup ? (
            <p role="status" className="mt-3 text-sm text-muted-foreground">
              {t("sync.expires", { time: new Date(Number(pendingSetup.expiresAtMs)).toLocaleString(locale) })}
            </p>
          ) : canChoosePendingSetup ? (
            <div className="mt-3 grid gap-2">
              <p role="status" className="text-sm text-muted-foreground">
                {pendingSetup ? expiry(pendingSetup) : t("accounts.setupPending")}
              </p>
              {pendingSetup ? (
                <details className="text-sm">
                  <summary className="cursor-pointer font-medium">{t("accounts.setupOptions")}</summary>
                  <div className="mt-2">{setupFileActions}</div>
                </details>
              ) : (
                setupFileActions
              )}
            </div>
          ) : null}
          <div className="mt-4 flex flex-wrap gap-3">
            {pending.phase === "recoveryRequired" ? (
              <>
                <Button
                  disabled={busy}
                  onClick={() => void run((id) => commands.saveRegistrationRecovery(pending.operationId, id))}
                >
                  {t("accounts.saveRecovery")}
                </Button>
                {pending.recoverySaved ? (
                  <Button
                    variant="primary"
                    disabled={busy || (requiresSetup && !pendingSetup)}
                    onClick={() => exchange("submit", true)}
                  >
                    {t("accounts.confirmRecovery")}
                  </Button>
                ) : null}
              </>
            ) : null}
            {pending.phase === "ready" ? (
              <Button
                variant="primary"
                disabled={busy || (requiresSetup && !pendingSetup)}
                onClick={() => exchange("submit")}
              >
                {t(mode === "signIn" ? "accounts.signIn.submit" : "accounts.submit")}
              </Button>
            ) : null}
            {pending.phase === "outcomeUnknown" ? (
              <Button variant="primary" disabled={busy} onClick={() => exchange("confirm")}>
                {t("accounts.confirmResult")}
              </Button>
            ) : null}
            {pending.phase === "retryAvailable" ? (
              <Button
                variant="primary"
                disabled={busy || (requiresSetup && !pendingSetup)}
                onClick={() => exchange("retry")}
              >
                {t(mode === "signIn" ? "accounts.signIn.retry" : "accounts.retry")}
              </Button>
            ) : null}
            {pending.phase === "recoveryRequired" ||
            pending.phase === "ready" ||
            (mode === "signIn" && (pending.phase === "retryAvailable" || pending.phase === "signInRequired")) ? (
              <Button disabled={busy} onClick={discard}>
                {t(mode === "signIn" ? "accounts.signIn.discard" : "accounts.discard")}
              </Button>
            ) : null}
          </div>
          {pending.phase === "committed" ? (
            <form
              ref={form}
              className="mt-4 grid gap-4"
              onSubmit={(event) => {
                event.preventDefault();
                install();
              }}
            >
              <Field
                name="passphrase"
                type="password"
                autoComplete="off"
                label={t("accounts.passphrase")}
                hint={t("accounts.installPassphraseHint")}
                disabled={busy}
              />
              <Button variant="primary" type="submit" disabled={busy}>
                {t(busy ? "accounts.installing" : "accounts.install")}
              </Button>
            </form>
          ) : null}
        </div>
      ) : null}
      {busy ? (
        <div className="mt-4 flex items-center gap-3">
          <p role="status" className="text-sm">
            {t("accounts.working")}
          </p>
          <Button
            onClick={() => {
              if (ticket.current) void applicationCommands.stopAccountOperation(ticket.current).catch(() => undefined);
            }}
          >
            {t("accounts.stop")}
          </Button>
        </div>
      ) : null}
    </section>
  );
}
