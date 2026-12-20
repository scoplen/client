// SPDX-License-Identifier: Apache-2.0
//
// The interface gallery: every screen and state with sample data, for
// reviewing the design during development (`pnpm --dir web/app dev`, then
// /gallery.html). It is not part of the application and is never built into it.

import "@scoplen/ui/styles.css";
import {
  AppearanceProvider,
  applyStoredAppearance,
  Select,
  themes,
  useAppearance,
  type SchemeChoice,
} from "@scoplen/ui";
import { mockIPC } from "@tauri-apps/api/mocks";
import { StrictMode, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { Frame } from "../frame";
import { I18nProvider, useI18n } from "../i18n";
import { HostsHome } from "../inventory/home";
import { ConnectionPalette } from "../inventory/connection-palette";
import { InventoryContext } from "../inventory/api";
import type {
  DesktopUpdateAction,
  DesktopUpdateStatus,
  HostSample,
  Locale,
  Platform,
  SessionEvent,
  Status,
  RegistrationView,
  ProfileSnapshot,
  PasswordSignInView,
  SessionTarget,
} from "../ipc/bindings";
import { AccountProfilesBoundary } from "../account-profiles";
import { CreatePassphraseScreen, UnlockScreen, UnreadableScreen } from "../local-data";
import { Menus } from "../menus";
import { SettingsView } from "../settings";
import { SessionTerminal, type SessionState } from "../session";
import { TerminalColorsProvider } from "../terminal-colors";
import { sampleHosts, sampleInventory } from "./sample-inventory";

const remotePath = (path: string) => Array.from(new TextEncoder().encode(path));
const comparisonPath = "/etc/gateway/upstream.toml";
let interactivePreview: { sessionId: string; transportId: string; emit: (event: SessionEvent) => void } | null = null;
const registrationFixture: RegistrationView = {
  phase: "recoveryRequired",
  operationId: "01900000-0000-7000-8000-000000000001",
  origin: "https://personal.example.test",
  username: "alex",
  recoverySaved: false,
  recoveryConfirmed: false,
  retryNotBeforeMs: null,
  setupRequired: false,
};
let registrationPreview: RegistrationView | null = null;
const signInFixture: PasswordSignInView = {
  phase: "ready",
  operationId: "01900000-0000-7000-8000-000000000004",
  origin: registrationFixture.origin,
  username: registrationFixture.username,
  retryNotBeforeMs: null,
};
let signInPreview: PasswordSignInView | null = null;
let profilePreview: ProfileSnapshot = {
  generation: "1",
  selected: null,
  retainedProfile: false,
  accounts: [
    {
      id: "01900000-0000-7000-8000-000000000002",
      origin: registrationFixture.origin,
      accountId: "01900000-0000-7000-8000-000000000003",
      ready: true,
    },
  ],
};

function previewChallenge(transportId: string, informational: boolean): SessionEvent {
  return {
    kind: "preparation",
    transportId,
    event: {
      kind: "keyboardInteractive",
      context: {
        source: null,
        terminalProfile: null,
        profileId: "gallery-interactive",
        hostId: "gallery-api-01",
        login: "deploy",
        host: "api-01",
        username: "deploy",
        address: "api.example.com",
        port: 22,
        position: 2,
        total: 2,
        target: true,
      },
      promptId: informational ? "gallery-continue" : "gallery-answers",
      name: "Example PAM service",
      instruction: informational
        ? "Your authentication request is ready to continue."
        : "Confirm the account and enter this connection's one-time code.",
      prompts: informational
        ? []
        : [
            { text: "Account", echo: true },
            { text: "One-time code", echo: false },
          ],
    },
  };
}

const updatePreview: DesktopUpdateStatus = {
  currentVersion: "0.1.0",
  nextVersion: null,
  phase: "idle",
  automatic: false,
  issue: null,
};

// The local-data screens call the core; answer them as a core would.
mockIPC(
  (cmd, args) => {
    const payload = (args ?? {}) as {
      action?: DesktopUpdateAction;
      passphrase?: string;
      localPassphrase?: string;
      origin?: string;
      username?: string;
      intent?: string;
      useSetup?: boolean;
      profileId?: string;
      target?: SessionTarget;
      sessionId?: string;
      transportId?: string;
      promptId?: string;
      path?: number[];
      messages?: { onmessage: (event: SessionEvent | ArrayBuffer) => void };
    };
    if (cmd === "account_profiles_snapshot") return profilePreview;
    if (cmd === "team_capabilities") {
      return { enabled: true, allowCreation: true };
    }
    if (cmd === "teams_page") return { teams: [], nextCursor: null };
    if (cmd === "retained_team_inventory_imports") return { organizationIds: [], nextCursor: null };
    if (cmd === "desktop_update_status") return { ...updatePreview };
    if (cmd === "desktop_update" && payload.action) {
      const action = payload.action;
      updatePreview.issue = null;
      if (action.kind === "automatic") updatePreview.automatic = action.enabled;
      if (action.kind === "check" || (action.kind === "automatic" && action.enabled)) {
        updatePreview.nextVersion = "0.1.1";
        updatePreview.phase = updatePreview.automatic ? "ready" : "available";
      }
      if (action.kind === "download") updatePreview.phase = "ready";
      if (action.kind === "install") updatePreview.issue = "inUse";
      return { ...updatePreview };
    }
    if (cmd === "hosted_personal_available" || cmd === "hosted_personal_official") return true;
    if (cmd === "start_hosted_sync") return Promise.reject("syncNetwork");
    if (cmd === "personal_server_status")
      return {
        phase: "not_configured",
        origin: null,
        accountId: null,
        deviceId: null,
        personalVaultId: null,
        deviceName: null,
        recoveryKeySaved: false,
        recoveryKeyConfirmed: false,
      };
    if (cmd === "registration_status") return registrationPreview;
    if (cmd === "choose_registration_setup")
      return {
        origin: registrationPreview?.origin ?? registrationFixture.origin,
        expiresAtMs: String(Date.now() + 10 * 60 * 1000),
      };
    if (cmd === "clear_registration_setup") return null;
    if (cmd === "password_sign_in_status") return signInPreview;
    if (cmd === "begin_password_sign_in")
      return (signInPreview = { ...signInFixture, origin: payload.origin!, username: payload.username! });
    if (cmd === "exchange_password_sign_in")
      return (signInPreview = {
        ...signInFixture,
        phase: payload.intent === "confirm" ? "signInRequired" : "committed",
      });
    if (cmd === "discard_password_sign_in") {
      signInPreview = null;
      return null;
    }
    if (cmd === "prepare_account_registration")
      return (registrationPreview = {
        ...registrationFixture,
        origin: payload.origin!,
        username: payload.username!,
        setupRequired: !!payload.useSetup,
      });
    if (cmd === "save_registration_recovery")
      return (registrationPreview = { ...(registrationPreview ?? registrationFixture), recoverySaved: true });
    if (cmd === "exchange_account_registration")
      return (registrationPreview = {
        ...(registrationPreview ?? registrationFixture),
        recoverySaved: true,
        recoveryConfirmed: true,
        phase: payload.intent === "confirm" ? "retryAvailable" : "committed",
      });
    if (cmd === "discard_registration_preparation") {
      registrationPreview = null;
      return null;
    }
    if (
      cmd === "install_registered_profile" ||
      cmd === "install_password_sign_in_profile" ||
      cmd === "select_account_profile"
    )
      return (profilePreview = {
        ...profilePreview,
        generation: String(Number(profilePreview.generation) + 1),
        selected: payload.profileId ?? (cmd !== "select_account_profile" ? profilePreview.accounts[0]!.id : null),
      });
    if (cmd === "unlock_local_data") {
      return payload.passphrase === "scoplen"
        ? { state: "open", protection: "keystoreAndPassphrase" }
        : Promise.reject({ kind: "wrongPassphrase" });
    }
    if (cmd === "create_local_passphrase" || cmd === "set_local_passphrase")
      return { state: "open", protection: "keystoreAndPassphrase" };
    if (cmd === "remove_local_passphrase" || cmd === "start_with_empty_local_data")
      return { state: "open", protection: "keystore" };
    if (cmd === "session_forward_list") return [];
    if (cmd === "snippets_list") return [];
    if (cmd === "session_transfer_queue")
      return {
        sessionId: payload.sessionId,
        queueId: "gallery-queue",
        revision: "1",
        capacity: 16,
        outstanding: 0,
        pickerBusy: false,
        blocksFileOperations: false,
        items: [],
        recent: [],
      };
    if (cmd === "session_connect") {
      const transportId = crypto.randomUUID();
      queueMicrotask(() => {
        payload.messages?.onmessage({ kind: "starting", transportId, automatic: false });
        if (payload.target?.profileId === "gallery-interactive" && payload.messages) {
          interactivePreview = { sessionId: payload.sessionId!, transportId, emit: payload.messages.onmessage };
          payload.messages.onmessage(previewChallenge(transportId, false));
        } else {
          payload.messages?.onmessage({
            kind: "preparation",
            transportId,
            event: {
              kind: "progress",
              phase: "authenticating",
              context: {
                terminalProfile: null,
                source: null,
                profileId: "gallery-api-01",
                hostId: "gallery-host-01",
                login: "ops",
                host: "api-01",
                username: "ops",
                address: "192.0.2.11",
                port: 22,
                target: true,
                position: 1,
                total: 1,
              },
            },
          });
          payload.messages?.onmessage({ kind: "ready", transportId, historyId: crypto.randomUUID() });
          const output = new TextEncoder().encode(
            `09:42:03  ERROR  GET /v1/catalog 504\r\n${comparisonPath}\r\nops@api-01:~$ `,
          );
          const prefix = transportId.replaceAll("-", "");
          const frame = Uint8Array.from([
            ...Array.from({ length: 16 }, (_, i) => parseInt(prefix.slice(i * 2, i * 2 + 2), 16)),
            ...output,
          ]);
          payload.messages?.onmessage(frame.buffer);
        }
      });
      return new Promise(() => undefined);
    }
    const preview = interactivePreview;
    if (cmd === "session_respond" && preview && preview.transportId === payload.transportId) {
      preview.emit(
        payload.promptId === "gallery-answers"
          ? previewChallenge(preview.transportId, true)
          : { kind: "ready", transportId: preview.transportId, historyId: crypto.randomUUID() },
      );
      return null;
    }
    if (
      (cmd === "session_close_transport" || cmd === "session_stop_reconnecting") &&
      preview &&
      preview.sessionId === payload.sessionId
    ) {
      interactivePreview = null;
      preview.emit({ kind: "closed" });
      return null;
    }
    if (cmd === "session_host_sample") {
      const elapsed = performance.now() / 1000;
      return {
        cpuTotal: 84000 + Math.floor(400 * elapsed),
        cpuIdle: 56000 + Math.floor(300 * elapsed),
        uptimeSeconds: 96832 + elapsed,
        loadOne: 0.42,
        rxBytes: 120000 + Math.floor(73400 * elapsed),
        txBytes: 65000 + Math.floor(12800 * elapsed),
        memoryTotalKiB: 8388608,
        memoryAvailableKiB: 5150720,
        swapTotalKiB: 0,
        swapFreeKiB: 0,
        rootTotalKiB: 67108864,
        rootUsedKiB: 18153472,
      } satisfies HostSample;
    }
    if (cmd === "session_list_files") {
      const root = remotePath(".");
      const logs = remotePath("./logs");
      return {
        entries:
          payload.path?.length === root.length
            ? [
                { name: "logs", path: logs, kind: "directory", sizeBytes: null },
                { name: "upstream.toml", path: remotePath("./upstream.toml"), kind: "file", sizeBytes: "17" },
                { name: "deploy.log", path: remotePath("./deploy.log"), kind: "file", sizeBytes: "1280" },
              ]
            : [{ name: "today.log", path: remotePath("./logs/today.log"), kind: "file", sizeBytes: "896" }],
      };
    }
    if (cmd === "session_preview_file")
      return {
        text: "timeout_ms = 250\n",
        sizeBytes: 17,
        comparisonPath:
          payload.path?.[0] === 46
            ? remotePath("/home/ops/" + new TextDecoder().decode(Uint8Array.from(payload.path)).slice(2))
            : null,
      };
    if (cmd === "session_compare_files")
      return {
        identical: false,
        alignmentLimited: false,
        omittedRows: 0,
        differences: 1,
        blocks: [
          { leftStart: 5, rightStart: 5, left: "retries = 1\n", right: "retries = 1\n", count: 1, changed: false },
          {
            leftStart: 6,
            rightStart: 6,
            left: "timeout_ms = 250\n",
            right: "timeout_ms = 2500\n",
            count: 1,
            changed: true,
          },
          { leftStart: 7, rightStart: 7, left: "[pool]\n", right: "[pool]\n", count: 1, changed: false },
        ],
      };
    if (cmd === "session_download_file") return false;
    if (cmd === "session_upload_file") return { status: "unknown", message: null, stagingMayRemain: true };
    return null;
  },
  { shouldMockEvents: true },
);

const screens = {
  hosts: "Hosts",
  firstRun: "Hosts: first run",
  failed: "Hosts: failed to load",
  settings: "Settings",
  accountCreate: "Account: create",
  accountRecovery: "Account: recovery key",
  accountUnknown: "Account: unknown result",
  accountCommitted: "Account: install",
  accountSignIn: "Account: sign in",
  accountAdmissionUnknown: "Account: admission unknown",
  accountAdmissionExpired: "Account: fresh sign-in required",
  files: "Session: files",
  interactive: "Session: keyboard-interactive",
  unlock: "Unlock",
  create: "Choose a passphrase",
  unreadable: "Unreadable data",
} as const;
type Screen = keyof typeof screens;

function Gallery() {
  const [screen, setScreen] = useState<Screen>(() => {
    const requested = new URLSearchParams(location.search).get("screen");
    return requested && Object.hasOwn(screens, requested) ? (requested as Screen) : "hosts";
  });
  const [locale, setLocale] = useState<Locale>("en");
  const [platform, setPlatform] = useState<Platform>("macos");
  const [status, setStatus] = useState<Status>({ state: "open", protection: "keystore" });
  const inventory = useMemo(
    () => sampleInventory(screen === "firstRun" ? [] : sampleHosts(), { failHosts: screen === "failed" }),
    [screen],
  );

  return (
    <I18nProvider locale={locale}>
      <Menus>
        <InventoryContext.Provider value={inventory}>
          <LangAttribute locale={locale} />
          <Screen
            key={`${screen}-${locale}`}
            screen={screen}
            platform={platform}
            status={status}
            onStatus={setStatus}
            onSettings={setScreen}
          />
        </InventoryContext.Provider>
        <aside
          aria-label="Gallery controls"
          className="fixed right-3 bottom-3 z-50 flex flex-wrap items-center gap-2 rounded-lg border border-border bg-raised p-2 text-xs shadow-lg"
        >
          <Select
            label="Screen"
            value={screen}
            onValueChange={(next) => {
              signInPreview =
                next === "accountAdmissionUnknown"
                  ? { ...signInFixture, phase: "outcomeUnknown" }
                  : next === "accountAdmissionExpired"
                    ? { ...signInFixture, phase: "signInRequired" }
                    : null;
              registrationPreview =
                next === "accountCreate" || next === "accountSignIn" || signInPreview
                  ? null
                  : next === "accountUnknown"
                    ? { ...registrationFixture, phase: "outcomeUnknown" }
                    : next === "accountCommitted"
                      ? { ...registrationFixture, phase: "committed" }
                      : { ...registrationFixture };
              setScreen(next);
            }}
            options={Object.entries(screens).map(([value, label]) => ({ value: value as Screen, label }))}
          />
          <Select
            label="Language"
            value={locale}
            onValueChange={setLocale}
            options={[
              { value: "en", label: "English" },
              { value: "zh-Hans", label: "简体中文" },
            ]}
          />
          <ThemeControls />
          <Select
            label="Platform"
            value={platform}
            onValueChange={setPlatform}
            options={[
              { value: "macos", label: "macOS" },
              { value: "windows", label: "Windows" },
            ]}
          />
        </aside>
      </Menus>
    </I18nProvider>
  );
}

function ThemeControls() {
  const { appearance, setAppearance } = useAppearance();
  return (
    <>
      <Select
        label="Theme"
        value={appearance.theme}
        onValueChange={(theme) => setAppearance({ ...appearance, theme })}
        options={themes.map((theme) => ({ value: theme.id, label: theme.id }))}
      />
      <Select<SchemeChoice>
        label="Scheme"
        value={appearance.scheme}
        onValueChange={(scheme) => setAppearance({ ...appearance, scheme })}
        options={[
          { value: "system", label: "system" },
          { value: "light", label: "light" },
          { value: "dark", label: "dark" },
        ]}
      />
    </>
  );
}

function LangAttribute({ locale }: { locale: Locale }) {
  document.documentElement.lang = locale;
  return null;
}

function Screen({
  screen,
  platform,
  status,
  onStatus,
  onSettings,
}: {
  screen: Screen;
  platform: Platform;
  status: Status;
  onStatus: (status: Status) => void;
  onSettings: (screen: Screen) => void;
}) {
  const { t } = useI18n();
  const [filesState, setFilesState] = useState<SessionState>("connecting");
  const [paletteOpen, setPaletteOpen] = useState(false);
  if (screen === "unlock") return <UnlockScreen onStatus={onStatus} />;
  if (screen === "create") return <CreatePassphraseScreen onStatus={onStatus} />;
  if (screen === "unreadable") return <UnreadableScreen reason="keyMissing" onStatus={onStatus} />;
  const account = screen.startsWith("account");
  const settings = screen === "settings" || account;
  const files = screen === "files" || screen === "interactive";
  const content = (
    <Frame
      platform={platform}
      tabs={[
        { id: "hosts", label: t("frame.hosts") },
        ...(files ? [{ id: "files", label: "api-01", state: filesState, seed: "gallery-api-01" }] : []),
      ]}
      active={files ? "files" : "hosts"}
      onTab={(id) => onSettings(id === "files" ? screen : "hosts")}
      onSettings={() => onSettings(settings ? "hosts" : "settings")}
      onFind={() => setPaletteOpen(true)}
      settingsActive={settings}
    >
      {paletteOpen ? (
        <ConnectionPalette
          panes={[
            {
              id: "gallery-api-01",
              label: "prod-api-01 · deploy",
              identity: "deploy@10.0.1.24:22",
              revision: "l-1",
              hostId: "h-api-1",
              target: { kind: "personal", profileId: "l-1" },
              tab: 1,
              pane: 1,
              state: "connected",
            },
          ]}
          finalFocus={() => false}
          onDismiss={() => setPaletteOpen(false)}
          onFocusPane={() => {
            setPaletteOpen(false);
            onSettings("files");
          }}
          onConnect={() => {
            setPaletteOpen(false);
            onSettings("files");
          }}
          onReview={() => {
            setPaletteOpen(false);
            onSettings("firstRun");
          }}
          onTunnels={() => {
            setPaletteOpen(false);
            onSettings("hosts");
          }}
        />
      ) : null}
      {settings ? (
        <SettingsView
          section={account ? "personal" : undefined}
          status={status.state === "open" ? status : { state: "open", protection: "keystore" }}
          onStatus={onStatus}
        />
      ) : files ? (
        <SessionTerminal
          target={{ kind: "personal", profileId: screen === "interactive" ? "gallery-interactive" : "gallery-api-01" }}
          label="api-01"
          onClose={() => onSettings("hosts")}
          onStateChange={setFilesState}
          comparisonPeers={[
            {
              sessionId: "gallery-api-02",
              transportId: "gallery-transport-02",
              hostId: "gallery-host-02",
              host: "api-02",
              endpoint: "ops@192.0.2.12:22",
              route: "Current SSH connection",
            },
          ]}
        />
      ) : (
        <HostsHome manage onConnect={() => onSettings("files")} />
      )}
    </Frame>
  );
  return account ? <AccountProfilesBoundary>{content}</AccountProfilesBoundary> : content;
}

applyStoredAppearance();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <AppearanceProvider>
      <TerminalColorsProvider>
        <Gallery />
      </TerminalColorsProvider>
    </AppearanceProvider>
  </StrictMode>,
);
