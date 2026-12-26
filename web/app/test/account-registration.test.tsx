// SPDX-License-Identifier: Apache-2.0
import { invoke } from "@tauri-apps/api/core";
import { emit } from "@tauri-apps/api/event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { AppearanceProvider } from "@scoplen/ui";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { StrictMode } from "react";
import { AccountProfilesBoundary, ProfileSwitcher, useProfile, useProfileCommands } from "../src/account-profiles";
import { AccountRegistration } from "../src/account-registration";
import { LocalSync } from "../src/local-sync";
import { sampleHosts } from "../src/gallery/sample-inventory";
import { I18nProvider } from "../src/i18n";
import { commands, type ProfileSnapshot, type RegistrationView, type PasswordSignInView } from "../src/ipc/bindings";
import { InventoryContext } from "../src/inventory/api";
import { createInventoryApi } from "../src/inventory/core-api";
import { HostsHome } from "../src/inventory/home";
import { Menus } from "../src/menus";
import { violations } from "../../ui/test/axe";

afterEach(() => {
  cleanup();
  clearMocks();
  vi.restoreAllMocks();
});

const local: ProfileSnapshot = { generation: "1", selected: null, accounts: [], retainedProfile: false };
const preparation: RegistrationView = {
  phase: "recoveryRequired",
  operationId: "01900000-0000-7000-8000-000000000001",
  origin: "https://personal.example.test",
  username: "alex",
  recoverySaved: false,
  recoveryConfirmed: false,
  retryNotBeforeMs: null,
  setupRequired: false,
};

const signInPreparation: PasswordSignInView = {
  phase: "ready",
  operationId: "01900000-0000-7000-8000-000000000004",
  origin: preparation.origin,
  username: preparation.username,
  retryNotBeforeMs: null,
};

function fixture(initial: RegistrationView | null = null, initialSignIn: PasswordSignInView | null = null) {
  let pending = initial;
  let signIn = initialSignIn;
  const calls: { command: string; args: Record<string, unknown> }[] = [];
  const handlers = new Map<string, (args: Record<string, unknown>) => unknown>();
  mockIPC(
    (command, payload) => {
      const args = (payload ?? {}) as Record<string, unknown>;
      calls.push({ command, args });
      if (handlers.has(command)) return handlers.get(command)!(args);
      if (command === "account_profiles_snapshot") return local;
      if (command === "hosted_personal_available") return false;
      if (command === "registration_status") return pending;
      if (command === "password_sign_in_status") return signIn;
      if (command === "begin_password_sign_in") return (signIn = signInPreparation);
      if (command === "discard_password_sign_in") {
        signIn = null;
        return null;
      }
      if (command === "prepare_account_registration")
        return (pending = { ...preparation, setupRequired: !!args.useSetup });
      if (command === "save_registration_recovery")
        return (pending = { ...(pending ?? preparation), recoverySaved: true });
      if (command === "discard_registration_preparation") {
        pending = null;
        return null;
      }
      if (command === "stop_account_operation") return;
      throw new Error(`Unexpected command: ${command}`);
    },
    { shouldMockEvents: true },
  );
  return {
    calls,
    handlers,
    setSignIn: (next: PasswordSignInView) => {
      signIn = next;
    },
    set: (next: RegistrationView) => {
      pending = next;
    },
  };
}

function expectPersonalProfile(account: { origin: string; accountId: string }) {
  const trigger = screen.getByRole("combobox", { name: "Open profile" });
  expect(trigger.textContent).toBe("Personal");
  expect(trigger.getAttribute("aria-description")).toContain(`${account.origin} · ${account.accountId}`);
}

function view(setupRequest = 0) {
  return (
    <AppearanceProvider>
      <I18nProvider locale="en">
        <AccountProfilesBoundary>
          <ProfileSwitcher />
          <AccountRegistration setupRequest={setupRequest} />
        </AccountProfilesBoundary>
      </I18nProvider>
    </AppearanceProvider>
  );
}

it("keeps profile commands available during StrictMode effect replay", async () => {
  fixture();
  render(<StrictMode>{view()}</StrictMode>);
  expect(await screen.findByRole("button", { name: "Create account" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("compares the browser code and cancels discovery without disclosing credentials", async () => {
  const f = fixture();
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  f.handlers.set("start_hosted_sync", () => "0A23BCDF");
  f.handlers.set("cancel_hosted_sync", () => null);
  render(view());
  await userEvent.click(await screen.findByRole("radio", { name: "airily.io" }));
  const start = await screen.findByRole("button", { name: "Continue with airily.io" });
  expect(f.calls.some((call) => call.command === "start_hosted_sync")).toBe(false);
  await userEvent.click(start);
  expect(await screen.findByText(/0A23BCDF/)).toBeTruthy();
  const request = f.calls.find((call) => call.command === "start_hosted_sync")!;
  expect(request.args).toEqual({ ticket: expect.any(String), chinese: false });
  await userEvent.click(screen.getByRole("button", { name: "Cancel connection" }));
  expect(f.calls.some((call) => call.command === "cancel_hosted_sync")).toBe(true);
  expect(screen.getByLabelText("Server URL")).toBeTruthy();
  expect(screen.getByRole("radio", { name: "Self-hosted", checked: true })).toBeTruthy();
});

it("opens airily.io only on explicit intent without passing credentials or a destination", async () => {
  const f = fixture();
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  f.handlers.set("start_hosted_sync", () => Promise.reject("syncNetwork"));
  render(view());
  const direct = await screen.findByRole("radio", { name: "Self-hosted", checked: true });
  expect(screen.getByRole("button", { name: "Create account" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Sign in" })).toBeTruthy();
  await fillPasswordForm();
  direct.focus();
  await userEvent.keyboard("{ArrowRight}");
  const hosted = await screen.findByRole("button", { name: "Continue with airily.io" });
  expect(screen.getAllByRole("button", { name: /airily\.io/ })).toHaveLength(1);
  expect(hosted.querySelector("img")?.getAttribute("src")).toBe("/airilyio-wordmark.svg");
  const limit = screen.getByText("One free Personal Shared instance per airily.io user across all Spaces.");
  expect(hosted.getAttribute("aria-describedby")).toBe(limit.id);
  expect(screen.queryByLabelText("Account password")).toBeNull();
  expect(f.calls.some((call) => call.command === "start_hosted_sync")).toBe(false);
  expect(f.calls.some((call) => call.command === "open_hosted_personal")).toBe(false);
  await userEvent.click(hosted);
  expect((await screen.findByRole("alert")).textContent).toContain("Could not reach airily.io");
  expect(f.calls.filter((call) => call.command === "start_hosted_sync")).toEqual([
    { command: "start_hosted_sync", args: { ticket: expect.any(String), chinese: false } },
  ]);
  expect(f.calls.some((call) => call.command === "open_hosted_personal")).toBe(false);
  expect(f.calls.some((call) => call.command === "begin_password_sign_in")).toBe(false);
  await userEvent.click(direct);
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByLabelText("Server URL")).toHaveProperty("value", preparation.origin);
  expect(screen.getByLabelText("Account password")).toHaveProperty("value", "");
});

it("keeps an unresolved device admission ahead of both hosting choices", async () => {
  const f = fixture(null, { ...signInPreparation, phase: "outcomeUnknown" });
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  render(view());
  await screen.findByRole("button", { name: "Confirm original result" });
  expect(screen.queryByRole("radio", { name: "airily.io" })).toBeNull();
  expect(screen.queryByRole("button", { name: /airily\.io/ })).toBeNull();
  expect(screen.queryByLabelText("Account password")).toBeNull();
  expect(f.calls.some((call) => call.command === "start_hosted_sync")).toBe(false);
});

it("keeps a custom hosted setup available without claiming the airily.io offer", async () => {
  const f = fixture();
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => false);
  f.handlers.set("open_hosted_personal", () => Promise.reject("hostedPersonalBrowser"));
  render(view());
  const hosted = await screen.findByRole("button", { name: "Open hosted setup" });
  expect(screen.queryByText(/airily\.io|for free/)).toBeNull();
  await userEvent.click(hosted);
  expect((await screen.findByRole("alert")).textContent).toContain("Check your default browser");
  expect(screen.getByLabelText("Server URL")).toBeTruthy();
});

it("separates sign-in from registration and clears staged setup before returning", async () => {
  const f = fixture();
  f.handlers.set("choose_registration_setup", () => ({ origin: preparation.origin, expiresAtMs: "1893456000000" }));
  f.handlers.set("clear_registration_setup", () => null);
  render(view());
  await screen.findByLabelText("Server URL");
  await fillPasswordForm();
  await userEvent.click(screen.getByRole("button", { name: "Create account" }));
  expect(screen.getByLabelText("Account password")).toHaveProperty("value", "");
  expect(screen.getByLabelText("Account password").getAttribute("autocomplete")).toBe("new-password");
  await userEvent.click(screen.getByRole("button", { name: "Choose setup file…" }));
  await screen.findByText(/Setup file expires/);
  await userEvent.click(screen.getByRole("button", { name: "Back to sign in" }));
  await screen.findByRole("button", { name: "Sign in" });
  expect(screen.getByLabelText("Server URL")).toHaveProperty("value", "");
  expect(f.calls.filter((call) => call.command === "clear_registration_setup")).toHaveLength(1);
  expect(
    f.calls.some(
      (call) => call.command === "prepare_account_registration" || call.command === "begin_password_sign_in",
    ),
  ).toBe(false);
});

it("stages a file opened by the OS for native review without preparing or submitting registration", async () => {
  const f = fixture();
  f.handlers.set("stage_registration_setup", () => ({ origin: preparation.origin, expiresAtMs: "1893456000000" }));
  render(<StrictMode>{view(1)}</StrictMode>);
  await waitFor(() => expect(screen.getByLabelText("Server URL")).toHaveProperty("value", preparation.origin));
  expect(screen.getByLabelText("Server URL")).toHaveProperty("readOnly", true);
  expect(screen.getByText(/Setup file expires/)).toBeTruthy();
  expect(f.calls.filter((call) => call.command === "stage_registration_setup")).toEqual([
    { command: "stage_registration_setup", args: { ticket: expect.any(String), operationId: null, activation: 1 } },
  ]);
  expect(f.calls.some((call) => call.command === "prepare_account_registration")).toBe(false);
  expect(f.calls.some((call) => call.command === "exchange_account_registration")).toBe(false);
});

it("cancels the browser request when a setup file is opened and keeps direct entry usable on error", async () => {
  const f = fixture();
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  f.handlers.set("start_hosted_sync", () => "0A23BCDF");
  f.handlers.set("cancel_hosted_sync", () => null);
  f.handlers.set("stage_registration_setup", () => Promise.reject("setupFile"));
  const { rerender } = render(view());
  await userEvent.click(await screen.findByRole("radio", { name: "airily.io" }));
  await userEvent.click(screen.getByRole("button", { name: "Continue with airily.io" }));
  await screen.findByText(/0A23BCDF/);
  rerender(view(1));
  await screen.findByRole("alert");
  expect(f.calls.filter((call) => call.command === "cancel_hosted_sync")).toHaveLength(1);
  expect(f.calls.filter((call) => call.command === "start_hosted_sync")).toHaveLength(1);
  expect(screen.queryByText(/0A23BCDF/)).toBeNull();
  expect(screen.getByRole("radio", { name: "Self-hosted", checked: true })).toBeTruthy();
  expect(screen.getByLabelText("Server URL")).toHaveProperty("disabled", false);
});

it("prepares only on intent, clears the password, and requires native recovery export and explicit confirmation", async () => {
  const f = fixture();
  const account = { id: "new-profile", origin: preparation.origin, accountId: "new-account", ready: true };
  f.handlers.set("exchange_account_registration", () => {
    const next = { ...preparation, phase: "committed" as const, recoverySaved: true, recoveryConfirmed: true };
    f.set(next);
    return next;
  });
  f.handlers.set("install_registered_profile", () => ({
    ...local,
    selected: account.id,
    accounts: [account],
    generation: "2",
  }));
  const { container } = render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Create account" }));
  expect(screen.queryByRole("button", { name: /airily\.io/ })).toBeNull();
  expect(f.calls.some((call) => call.command === "prepare_account_registration")).toBe(false);
  await userEvent.type(screen.getByLabelText("Server URL"), preparation.origin);
  await userEvent.type(screen.getByLabelText("Username"), preparation.username);
  await userEvent.type(screen.getByLabelText("Name for this device"), "Work laptop");
  const password = screen.getByLabelText("Account password") as HTMLInputElement;
  await userEvent.type(password, "test-password-123456");
  await userEvent.click(screen.getByRole("button", { name: "Prepare account" }));
  expect(await screen.findByRole("button", { name: "Save recovery key…" })).toBeTruthy();
  expect(password.value).toBe("");
  expect(f.calls.filter((call) => call.command === "prepare_account_registration")).toHaveLength(1);
  const confirmName = "I saved the recovery key. Create workspace";
  expect(screen.queryByRole("button", { name: confirmName })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Save recovery key…" }));
  const confirm = await screen.findByRole("button", { name: confirmName });
  expect(f.calls.some((call) => call.command === "exchange_account_registration")).toBe(false);
  expect(await violations(container)).toEqual([]);
  await userEvent.click(confirm);
  await waitFor(() => expectPersonalProfile(account));
  const submissions = f.calls.filter((call) => call.command === "exchange_account_registration");
  expect(submissions).toHaveLength(1);
  expect(submissions[0]!.args).toMatchObject({
    operationId: preparation.operationId,
    intent: "submit",
    useSetup: false,
    confirmRecovery: true,
  });
  expect(f.calls.filter((call) => call.command === "install_registered_profile")).toEqual([
    {
      command: "install_registered_profile",
      args: {
        generation: "1",
        ticket: submissions[0]!.args.ticket,
        operationId: preparation.operationId,
        localPassphrase: null,
      },
    },
  ]);
});

it("keeps a preparation when the native recovery picker is cancelled and discards only on explicit intent", async () => {
  const f = fixture(preparation);
  f.handlers.set("save_registration_recovery", () => null);
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Save recovery key…" }));
  expect(await screen.findByText(/Save the recovery key somewhere safe/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "I saved the recovery key. Create workspace" })).toBeNull();
  expect(f.calls.some((call) => call.command === "exchange_account_registration")).toBe(false);
  expect(screen.queryByLabelText("Account password")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Discard preparation" }));
  expect(await screen.findByLabelText("Account password")).toBeTruthy();
  expect(f.calls.filter((call) => call.command === "discard_registration_preparation")).toHaveLength(1);
});

it("reviews a setup file, submits the original registration, and continues with explicit local protection", async () => {
  const f = fixture();
  const account = { id: "protected-profile", origin: preparation.origin, accountId: "protected-account", ready: true };
  const localPassphrase = "dedicated-test-local-passphrase";
  let selection = 0;
  f.handlers.set("choose_registration_setup", () =>
    selection++ === 0 ? null : { origin: preparation.origin, expiresAtMs: "1893456000000" },
  );
  f.handlers.set("exchange_account_registration", (args) => {
    expect(args).toMatchObject({
      operationId: preparation.operationId,
      intent: "submit",
      useSetup: true,
      confirmRecovery: true,
    });
    const next = { ...preparation, setupRequired: true, phase: "committed" as const };
    f.set(next);
    return next;
  });
  f.handlers.set("install_registered_profile", (args) =>
    args.localPassphrase === localPassphrase
      ? { ...local, generation: "2", selected: account.id, accounts: [account] }
      : Promise.reject("passphraseRequired"),
  );
  const { container } = render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Create account" }));
  const manualOrigin = "https://manual.example.test";
  await userEvent.type(screen.getByLabelText("Server URL"), manualOrigin);
  await userEvent.click(screen.getByRole("button", { name: "Choose setup file…" }));
  expect(screen.getByLabelText("Server URL")).toHaveProperty("value", manualOrigin);
  expect(screen.queryByText(/Setup file expires/)).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Choose setup file…" }));
  expect(await screen.findByLabelText("Server URL")).toHaveProperty("value", preparation.origin);
  expect(screen.getByLabelText("Server URL")).toHaveProperty("readOnly", true);
  expect(await screen.findByText(/Setup file expires/)).toBeTruthy();
  expect(f.calls.find((call) => call.command === "choose_registration_setup")?.args).toMatchObject({
    operationId: null,
    replace: false,
  });
  expect(f.calls.some((call) => call.command === "prepare_account_registration")).toBe(false);
  await userEvent.type(screen.getByLabelText("Username"), preparation.username);
  await userEvent.type(screen.getByLabelText("Name for this device"), "First laptop");
  await userEvent.type(screen.getByLabelText("Account password"), "test-password-123456");
  await userEvent.click(screen.getByRole("button", { name: "Prepare account" }));
  expect(f.calls.find((call) => call.command === "prepare_account_registration")?.args).toMatchObject({
    origin: preparation.origin,
    useSetup: true,
  });
  const options = await screen.findByText("Setup file options");
  const setupOptions = options.closest("details");
  expect(setupOptions).toHaveProperty("open", false);
  await userEvent.click(options);
  expect(setupOptions).toHaveProperty("open", true);
  await userEvent.click(options);
  await userEvent.click(await screen.findByRole("button", { name: "Save recovery key…" }));
  await userEvent.click(await screen.findByRole("button", { name: "I saved the recovery key. Create workspace" }));
  const continueInstall = await screen.findByRole("button", { name: "Install account profile" });
  expect((await screen.findByRole("alert")).textContent).toContain("Enter a local passphrase");
  const submissions = f.calls.filter((call) => call.command === "exchange_account_registration");
  expect(submissions).toHaveLength(1);
  expect(f.calls.filter((call) => call.command === "install_registered_profile")).toEqual([
    {
      command: "install_registered_profile",
      args: {
        generation: "1",
        ticket: submissions[0]!.args.ticket,
        operationId: preparation.operationId,
        localPassphrase: null,
      },
    },
  ]);
  expect(await violations(container)).toEqual([]);
  await userEvent.type(screen.getByLabelText("Profile local passphrase (if required)"), localPassphrase);
  await userEvent.click(continueInstall);
  await waitFor(() => expectPersonalProfile(account));
  expect(f.calls.filter((call) => call.command === "exchange_account_registration")).toHaveLength(1);
  const installs = f.calls.filter((call) => call.command === "install_registered_profile");
  expect(installs).toHaveLength(2);
  expect(installs[1]!.args).toMatchObject({ generation: "1", operationId: preparation.operationId, localPassphrase });
  expect(installs[1]!.args.ticket).not.toBe(submissions[0]!.args.ticket);
});

it("keeps an unknown setup registration receipt-only when another file is opened", async () => {
  const f = fixture({ ...preparation, phase: "outcomeUnknown", setupRequired: true });
  render(view(1));
  expect(await screen.findByRole("button", { name: "Confirm original result" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Replace setup file…" })).toBeNull();
  expect(f.calls.some((call) => call.command === "stage_registration_setup")).toBe(false);
  expect(f.calls.some((call) => call.command === "exchange_account_registration")).toBe(false);
  expect(f.calls.some((call) => call.command === "install_registered_profile")).toBe(false);
});

it("confirms an unknown setup registration without the file and blocks retry until another selection", async () => {
  const f = fixture({ ...preparation, phase: "outcomeUnknown", setupRequired: true });
  f.handlers.set("exchange_account_registration", (args) => {
    if (args.intent === "confirm") {
      expect(args.useSetup).toBe(false);
      expect(args.confirmRecovery).toBe(false);
      const next = { ...preparation, phase: "retryAvailable" as const, setupRequired: true };
      f.set(next);
      return next;
    }
    expect(args).toMatchObject({ operationId: preparation.operationId, intent: "retry", useSetup: true });
    const next = { ...preparation, phase: "committed" as const, setupRequired: true };
    f.set(next);
    return next;
  });
  f.handlers.set("install_registered_profile", () => Promise.reject("installation"));
  f.handlers.set("choose_registration_setup", (args) => {
    expect(args.operationId).toBe(preparation.operationId);
    return args.replace
      ? { origin: preparation.origin, expiresAtMs: "1893456000000" }
      : Promise.reject("setupMismatch");
  });
  render(view());
  const confirm = await screen.findByRole("button", { name: "Confirm original result" });
  expect(screen.queryByRole("button", { name: "Choose original setup file…" })).toBeNull();
  await userEvent.click(confirm);
  const retry = await screen.findByRole("button", { name: "Retry registration" });
  expect(retry).toHaveProperty("disabled", true);
  expect(f.calls.some((call) => call.command === "install_registered_profile")).toBe(false);
  await userEvent.click(screen.getByRole("button", { name: "Choose original setup file…" }));
  expect((await screen.findByRole("alert")).textContent).toContain("same server");
  expect(retry).toHaveProperty("disabled", true);
  await userEvent.click(screen.getByRole("button", { name: "Replace setup file…" }));
  await screen.findByText(/Setup file expires/);
  await userEvent.click(retry);
  expect(await screen.findByRole("button", { name: "Install account profile" })).toBeTruthy();
  expect(f.calls.filter((call) => call.command === "exchange_account_registration")).toHaveLength(2);
});

it("restores unknown work through remount and exposes only exact Confirm before a trusted explicit Retry", async () => {
  const f = fixture({ ...preparation, phase: "outcomeUnknown" });
  f.handlers.set("exchange_account_registration", (args) => {
    expect(args.intent).toBe("confirm");
    const next = { ...preparation, phase: "retryAvailable" as const };
    f.set(next);
    return next;
  });
  const first = render(view());
  expect(await screen.findByRole("button", { name: "Confirm original result" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Retry registration" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Discard preparation" })).toBeNull();
  first.unmount();
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Confirm original result" }));
  expect(await screen.findByRole("button", { name: "Retry registration" })).toBeTruthy();
  expect(f.calls.filter((call) => call.command === "exchange_account_registration")).toHaveLength(1);
});

it("retains committed work after installation failure and clears its independent local passphrase", async () => {
  const f = fixture({ ...preparation, phase: "committed" });
  f.handlers.set("install_registered_profile", () => Promise.reject("installation"));
  render(view());
  const passphrase = (await screen.findByLabelText("Profile local passphrase (if required)")) as HTMLInputElement;
  expect(f.calls.some((call) => call.command === "install_registered_profile")).toBe(false);
  expect(f.calls.some((call) => call.command === "exchange_account_registration")).toBe(false);
  await userEvent.type(passphrase, "independent-local-passphrase");
  await userEvent.click(screen.getByRole("button", { name: "Install account profile" }));
  expect((await screen.findByRole("alert")).textContent).toContain("confirmed registration and its keys are retained");
  expect(passphrase.value).toBe("");
  expect(screen.getByRole("button", { name: "Install account profile" })).toBeTruthy();
  const request = f.calls.find((call) => call.command === "install_registered_profile")!;
  expect(request.args.generation).toBe("1");
  expect(request.args.operationId).toBe(preparation.operationId);
});

it("Stop targets the pending ticket and unmount preserves the unknown operation", async () => {
  const f = fixture({ ...preparation, phase: "ready" });
  let finish!: (value: RegistrationView) => void;
  f.handlers.set(
    "exchange_account_registration",
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const rendered = render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Submit registration" }));
  await userEvent.click(screen.getByRole("button", { name: "Stop" }));
  const exchange = f.calls.find((call) => call.command === "exchange_account_registration")!;
  expect(f.calls.find((call) => call.command === "stop_account_operation")!.args.ticket).toBe(exchange.args.ticket);
  rendered.unmount();
  await act(async () => finish({ ...preparation, phase: "outcomeUnknown" }));
  expect(f.calls.some((call) => call.command === "discard_registration_preparation")).toBe(false);
});

it("remounts views on profile change and rejects old invokers before dispatch and after a late reply", async () => {
  const f = fixture();
  let current!: typeof commands;
  let finish!: (value: null) => void;
  f.handlers.set(
    "personal_account_snapshot",
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  function Probe() {
    current = useProfileCommands();
    return <span>Profile view</span>;
  }
  const internals = window as unknown as { __TAURI_INTERNALS__: { invoke: typeof invoke } };
  const spy = vi.spyOn(internals.__TAURI_INTERNALS__, "invoke");
  render(
    <I18nProvider locale="en">
      <AccountProfilesBoundary>
        <Probe />
      </AccountProfilesBoundary>
    </I18nProvider>,
  );
  await screen.findByText("Profile view");
  const old = current;
  const late = old.personalAccountSnapshot();
  const lateCheck = expect(late).rejects.toThrow("profileChanged");
  const invocation = spy.mock.calls.find((call) => call[0] === "personal_account_snapshot")!;
  expect(new Headers(invocation[2]?.headers).get("x-scoplen-profile-generation")).toBe("1");
  await act(async () => {
    await emit("profile-changed", { snapshot: { ...local, generation: "2" } });
  });
  expect(current).not.toBe(old);
  await expect(old.personalAccountSnapshot()).rejects.toThrow("profileChanged");
  await act(async () => finish(null));
  await lateCheck;
  expect(f.calls.filter((call) => call.command === "personal_account_snapshot")).toHaveLength(1);
});

it("ignores old-profile inventory and session events after switching", async () => {
  fixture();
  const listener = vi.fn();
  const stop = createInventoryApi(commands, "new").onChange(listener);
  await waitFor(async () => {
    await emit("store-changed", { profileGeneration: "new", recordType: "host", ids: [] });
    expect(listener).toHaveBeenCalled();
  });
  listener.mockClear();
  await emit("store-changed", { profileGeneration: "old", recordType: "host", ids: [] });
  await emit("session-changed", { profileGeneration: "old", sessionId: "old", change: "closed" });
  expect(listener).not.toHaveBeenCalled();
  await emit("session-changed", { profileGeneration: "new", sessionId: "new", change: "opened" });
  expect(listener).toHaveBeenCalledOnce();
  stop();
});

it("shows the Personal save destination and reloads the open Hosts list on a current Host change", async () => {
  const f = fixture();
  const account = { id: "saved-account", origin: preparation.origin, accountId: "saved-identity", ready: true };
  const host = sampleHosts()[0]!;
  let hosts: (typeof host)[] = [];
  f.handlers.set("account_profiles_snapshot", () => ({ ...local, selected: account.id, accounts: [account] }));
  f.handlers.set("terminal_profiles_list", () => []);
  f.handlers.set("inventory_areas", () => ({
    favorites: false,
    recent: false,
    groups: false,
    keys: false,
    routes: false,
  }));
  f.handlers.set("inventory_groups", () => []);
  f.handlers.set("inventory_recent_sessions", () => []);
  f.handlers.set("inventory_hosts", () => hosts);
  function InventoryView() {
    const profile = useProfile()!;
    const inventory = createInventoryApi(profile.commands, profile.snapshot.generation);
    return (
      <Menus>
        <InventoryContext.Provider value={inventory}>
          <HostsHome />
        </InventoryContext.Provider>
      </Menus>
    );
  }
  render(
    <I18nProvider locale="en">
      <AccountProfilesBoundary>
        <InventoryView />
      </AccountProfilesBoundary>
    </I18nProvider>,
  );
  await screen.findByText("0 hosts");
  await userEvent.click(screen.getAllByRole("button", { name: "Add host" })[0]!);
  const dialog = await screen.findByRole("dialog", { name: "Add host" });
  const destination = within(dialog).getByText(`Save to your account at ${account.origin}.`, { exact: false });
  expect(destination.textContent).toContain("shared SSH credentials");
  expect(within(dialog).getByText("Stored encrypted in your Personal vault.")).toBeTruthy();
  await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));

  hosts = [host];
  await act(async () => {
    await emit("store-changed", { profileGeneration: "old", recordType: "host", ids: [host.id] });
  });
  expect(screen.queryByText(host.name)).toBeNull();
  await act(async () => {
    await emit("store-changed", { profileGeneration: local.generation, recordType: "host", ids: [host.id] });
  });
  const list = await screen.findByRole("list", { name: "Hosts" });
  expect(await within(list).findByText(host.name)).toBeTruthy();
});

it("keeps long server addresses out of the single-account menu and reports sync changes in place", async () => {
  const f = fixture();
  const account = {
    id: "saved",
    origin: "https://i-spl-0123456789abcdef.sg-1a.scoplen.example.test",
    accountId: "01900000-0000-7000-8000-000000000003",
    ready: true,
  };
  f.handlers.set("account_profiles_snapshot", () => ({ ...local, selected: account.id, accounts: [account] }));
  f.handlers.set("personal_sync_background_status", () => "connected");
  f.handlers.set("personal_inventory_status", () => ({
    recovery: [],
    pending: 0,
    appliedCursor: "1",
    acknowledgedCursor: "1",
  }));
  render(
    <AppearanceProvider>
      <I18nProvider locale="en">
        <AccountProfilesBoundary>
          <ProfileSwitcher onSync={vi.fn()} />
        </AccountProfilesBoundary>
      </I18nProvider>
    </AppearanceProvider>,
  );
  const trigger = await screen.findByRole("combobox", { name: "Open profile" });
  await waitFor(() => expect(trigger.title).toBe("Personal · Synced"));
  expectPersonalProfile(account);
  expect(screen.getByRole("status").textContent).toBe("Synced");
  await userEvent.click(trigger);
  const list = await screen.findByRole("listbox");
  expect(list.textContent).not.toContain(account.origin);
  expect(list.textContent).not.toContain(account.accountId);
  const selected = within(list).getByRole("option", { selected: true });
  expect(selected.title).toBe(`${account.origin} · ${account.accountId}`);
  expect(selected.textContent).toContain("Synced");
  await act(async () => {
    expect(await violations(list)).toEqual([]);
  });
  f.handlers.set("personal_sync_background_status", () => "authenticationRequired");
  await act(async () => emit("personal-sync-changed", { profileGeneration: "1", status: "authenticationRequired" }));
  await waitFor(() => expect(selected.textContent).toContain("Check sync"));
  expect(trigger.title).toBe("Personal · Check sync");
  expect(f.calls.some((call) => call.command === "select_account_profile")).toBe(false);
});

it("distinguishes profiles with similar servers or matching ID tails and selects by local catalog ID", async () => {
  const f = fixture();
  const account = {
    id: "first",
    origin: "https://personal.example.test:8443",
    accountId: "01900000-0000-7000-8000-000000ab4893",
    ready: true,
  };
  const second = { ...account, id: "second", accountId: "01900000-0000-7000-8000-000000ad4893" };
  const third = { ...account, id: "third", origin: "https://personal.example.test:9443" };
  const before = { ...local, accounts: [account, second, third] };
  f.handlers.set("account_profiles_snapshot", () => before);
  f.handlers.set("select_account_profile", () => ({ ...before, selected: second.id, generation: "2" }));
  render(view());
  await userEvent.click(await screen.findByRole("combobox", { name: "Open profile" }));
  const list = await screen.findByRole("listbox");
  const options = within(list).getAllByRole("option");
  expect(options.map((o) => o.textContent)).toEqual([
    "Local",
    "personal.example.test:8443#1",
    "personal.example.test:8443ad4893",
    "personal.example.test:9443#3",
  ]);
  await userEvent.click(within(list).getByRole("option", { name: /ad4893/ }));
  const dialog = await screen.findByRole("dialog");
  const identity = `${second.origin} · ${second.accountId}`;
  await userEvent.click(within(dialog).getByText(/ad4893/, { selector: "summary" }));
  expect(within(dialog).getByText(second.origin).closest("details")?.open).toBe(true);
  expect(within(dialog).getByText(second.accountId).closest("details")?.open).toBe(true);
  await userEvent.click(within(dialog).getByRole("button", { name: "Switch profile" }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(f.calls.find((call) => call.command === "select_account_profile")?.args.profileId).toBe(second.id);
  expect(screen.getByRole("combobox", { name: "Open profile" }).getAttribute("aria-description")).toContain(identity);
});

it("selects a ready account only after an explicit switch confirmation", async () => {
  const f = fixture();
  const account = {
    id: "01900000-0000-7000-8000-000000000002",
    origin: preparation.origin,
    accountId: "01900000-0000-7000-8000-000000000003",
    ready: true,
  };
  const before = { ...local, accounts: [account] };
  f.handlers.set("account_profiles_snapshot", () => before);
  f.handlers.set("select_account_profile", () => ({ ...before, generation: "2", selected: account.id }));
  render(view());
  await userEvent.click(await screen.findByRole("combobox", { name: "Open profile" }));
  const option = await screen.findByRole("option", { name: "Personal" });
  expect(option.getAttribute("aria-description")).toBe(`${account.origin} · ${account.accountId}`);
  await userEvent.click(option);
  expect(f.calls.some((call) => call.command === "select_account_profile")).toBe(false);
  expect(await screen.findByRole("dialog")).toBeTruthy();
  expect(screen.getByText(/stop tunnels before switching/)).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: "Switch profile" }));
  await waitFor(() => expectPersonalProfile(account));
  const selection = f.calls.find((call) => call.command === "select_account_profile")!;
  expect(selection.args).toEqual({ generation: "1", profileId: account.id, localPassphrase: null });
});

it("cancels profile selection with focus return and leaves the current profile unchanged", async () => {
  const f = fixture();
  const account = { id: "saved-account", origin: preparation.origin, accountId: "saved-identity", ready: true };
  f.handlers.set("account_profiles_snapshot", () => ({
    ...local,
    accounts: [account, { ...account, id: "pending", origin: "https://pending.example.test", ready: false }],
  }));
  render(view());
  const trigger = await screen.findByRole("combobox", { name: "Open profile" });
  await userEvent.click(trigger);
  await screen.findByRole("listbox");
  expect(screen.getAllByRole("option")).toHaveLength(2);
  expect(screen.queryByTitle(/pending.example.test/)).toBeNull();
  await userEvent.click(await screen.findByRole("option", { name: "Local" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  await userEvent.click(trigger);
  await userEvent.click(await screen.findByRole("option", { name: "Personal" }));
  await screen.findByRole("dialog");
  expect(trigger.textContent).toBe("Local");
  await userEvent.type(screen.getByLabelText("Profile local passphrase (if required)"), "transient passphrase");
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await waitFor(() => expect(document.activeElement).toBe(trigger));
  expect(trigger.textContent).toBe("Local");
  expect(f.calls.some((call) => call.command === "select_account_profile")).toBe(false);
  await userEvent.click(trigger);
  await userEvent.click(await screen.findByRole("option", { name: "Personal" }));
  expect(screen.getByLabelText("Profile local passphrase (if required)")).toHaveProperty("value", "");
});

it("clears the passphrase on submit and keeps profile switching busy until the captured request finishes", async () => {
  const f = fixture();
  const account = { id: "saved-account", origin: preparation.origin, accountId: "saved-identity", ready: true };
  const before = { ...local, accounts: [account] };
  f.handlers.set("account_profiles_snapshot", () => before);
  let finish!: (snapshot: ProfileSnapshot) => void;
  f.handlers.set(
    "select_account_profile",
    () =>
      new Promise<ProfileSnapshot>((resolve) => {
        finish = resolve;
      }),
  );
  render(view());
  const trigger = await screen.findByRole("combobox", { name: "Open profile" });
  await userEvent.click(trigger);
  await userEvent.click(await screen.findByRole("option", { name: "Personal" }));
  const passphrase = screen.getByLabelText("Profile local passphrase (if required)");
  await userEvent.type(passphrase, "transient passphrase");
  await userEvent.click(screen.getByRole("button", { name: "Switch profile" }));
  expect(passphrase).toHaveProperty("value", "");
  expect(passphrase).toHaveProperty("disabled", true);
  expect(trigger).toHaveProperty("disabled", true);
  expect(screen.getByRole("button", { name: "Switching…" })).toHaveProperty("disabled", true);
  await userEvent.keyboard("{Escape}");
  expect(screen.getByRole("dialog")).toBeTruthy();
  expect(f.calls.filter((call) => call.command === "select_account_profile")).toHaveLength(1);
  expect(f.calls.find((call) => call.command === "select_account_profile")!.args).toEqual({
    generation: "1",
    profileId: account.id,
    localPassphrase: "transient passphrase",
  });
  await act(async () => finish({ ...before, generation: "2", selected: account.id }));
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expectPersonalProfile(account);
});

it("switches to Local only after confirmation without asking for a profile passphrase", async () => {
  const f = fixture();
  const account = { id: "saved-account", origin: preparation.origin, accountId: "saved-identity", ready: true };
  const before = { ...local, selected: account.id, accounts: [account] };
  f.handlers.set("account_profiles_snapshot", () => before);
  f.handlers.set("select_account_profile", () => ({ ...before, generation: "2", selected: null }));
  render(view());
  await userEvent.click(await screen.findByRole("combobox", { name: "Open profile" }));
  await userEvent.click(await screen.findByRole("option", { name: "Local" }));
  await screen.findByRole("dialog");
  expect(screen.queryByLabelText("Profile local passphrase (if required)")).toBeNull();
  expect(f.calls.some((call) => call.command === "select_account_profile")).toBe(false);
  await userEvent.click(screen.getByRole("button", { name: "Switch profile" }));
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Open profile" }).textContent).toBe("Local"));
  expect(f.calls.find((call) => call.command === "select_account_profile")!.args).toEqual({
    generation: "1",
    profileId: null,
    localPassphrase: null,
  });
});

it("keeps a retained root accessible without requesting registration state or relabeling it Local", async () => {
  const f = fixture();
  f.handlers.set("account_profiles_snapshot", () => ({ ...local, retainedProfile: true }));
  render(view());
  expect(await screen.findByText("Retained account profile")).toBeTruthy();
  expect(screen.getByText(/This retained account remains available/)).toBeTruthy();
  expect(screen.queryByLabelText("Open profile")).toBeNull();
  expect(f.calls.map((call) => call.command)).toEqual(["account_profiles_snapshot", "terminal_profiles_list"]);
});

async function fillPasswordForm() {
  await userEvent.type(screen.getByLabelText("Server URL"), preparation.origin);
  await userEvent.type(screen.getByLabelText("Username"), preparation.username);
  await userEvent.type(screen.getByLabelText("Name for this device"), "Second laptop");
  await userEvent.type(screen.getByLabelText("Account password"), "test-password-123456");
}

it("uses the approved server and a single explicit trust action without interrupting active work", async () => {
  const f = fixture();
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  f.handlers.set("start_hosted_sync", () => "1D24BE2A");
  f.handlers.set("poll_hosted_sync", () => ({
    origin: preparation.origin,
    setup: null,
    deviceName: "Office",
    suggestedName: "owner",
  }));
  f.handlers.set("exchange_password_sign_in", () => {
    const next = { ...signInPreparation, phase: "committed" as const };
    f.setSignIn(next);
    return next;
  });
  f.handlers.set("install_password_sign_in_profile", () => Promise.reject("activeWork"));
  render(view());
  await userEvent.click(await screen.findByRole("radio", { name: "airily.io" }));
  await userEvent.click(await screen.findByRole("button", { name: "Continue with airily.io" }));
  const trust = await screen.findByRole("button", { name: "Sign in and trust this device" }, { timeout: 5000 });
  expect(document.activeElement).toBe(document.getElementById("registration-title"));
  expect((screen.getByLabelText("Server URL") as HTMLInputElement).readOnly).toBe(true);
  await userEvent.type(screen.getByLabelText("Username"), "alex");
  expect(screen.getByLabelText("Username")).toHaveProperty("value", "alex");
  await userEvent.type(screen.getByLabelText("Account password"), "test-password-123456");
  await userEvent.click(trust);
  expect((await screen.findByRole("alert")).textContent).toContain("Your work is still running");
  expect(f.calls.filter((call) => call.command === "exchange_password_sign_in")).toHaveLength(1);
  expect(f.calls.find((call) => call.command === "begin_password_sign_in")!.args).toMatchObject({
    origin: preparation.origin,
    deviceName: "Office",
    username: "alex",
  });
  expect(f.calls.some((call) => call.command === "select_account_profile")).toBe(false);
}, 12000);

it("sends explicit independent secret and host trust selections when copying Local", async () => {
  const f = fixture();
  const account = { id: "new", origin: preparation.origin, accountId: "account", ready: true };
  f.handlers.set("account_profiles_snapshot", () => ({ ...local, selected: "new", accounts: [account] }));
  f.handlers.set("review_local_sync", () => ({
    token: "review",
    origin: account.origin,
    accountId: account.accountId,
    items: [
      { id: "secret", name: "Login key", category: "credential", sharedSecret: true, softwareKey: true, requires: [] },
      { id: "login", name: "Build", category: "login", requires: ["secret"] },
      {
        id: "trust",
        name: "Build server",
        category: "trust",
        trust: { algorithm: "ssh-ed25519", fingerprint: "SHA256:fixture" },
        requires: [],
      },
    ],
  }));
  f.handlers.set("apply_local_sync", () => 2);
  render(
    <AppearanceProvider>
      <I18nProvider locale="en">
        <AccountProfilesBoundary>
          <LocalSync />
        </AccountProfilesBoundary>
      </I18nProvider>
    </AppearanceProvider>,
  );
  await userEvent.click(await screen.findByRole("button", { name: /Sync data from Local/ }));
  const submit = (await screen.findByRole("button", { name: /Sync selected items/ })) as HTMLButtonElement;
  expect(submit.disabled).toBe(true);
  await userEvent.click(screen.getByRole("checkbox", { name: /I agree/ }));
  await userEvent.click(submit);
  expect(await screen.findByText(/Sync will continue/)).toBeTruthy();
  expect(f.calls.find((call) => call.command === "apply_local_sync")!.args).toEqual({
    token: "review",
    ids: ["secret", "login"],
    trustIds: [],
    secretIds: ["secret"],
  });
});

it("signs in only on explicit intent and requires device admission before installation without recovery export", async () => {
  const f = fixture();
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  const account = { id: "joined-profile", origin: preparation.origin, accountId: "joined-account", ready: true };
  f.handlers.set("exchange_password_sign_in", () => {
    const next = { ...signInPreparation, phase: "committed" as const };
    f.setSignIn(next);
    return next;
  });
  f.handlers.set("install_password_sign_in_profile", () => ({
    ...local,
    selected: account.id,
    accounts: [account],
    generation: "2",
  }));
  render(view());
  await screen.findByLabelText("Server URL");
  expect(f.calls.some((call) => call.command === "begin_password_sign_in")).toBe(false);
  expect(screen.queryByRole("button", { name: "Choose setup file…" })).toBeNull();
  await fillPasswordForm();
  const input = screen.getByLabelText("Account password") as HTMLInputElement;
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  const admit = await screen.findByRole("button", { name: "Admit this device" });
  expect(input.value).toBe("");
  expect(screen.queryByRole("button", { name: "Save recovery key…" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Install account profile" })).toBeNull();
  expect(f.calls.filter((call) => call.command === "begin_password_sign_in")).toHaveLength(1);
  expect(f.calls.some((call) => call.command === "exchange_password_sign_in")).toBe(false);
  expect(f.calls.some((call) => call.command === "install_password_sign_in_profile")).toBe(false);
  await userEvent.click(admit);
  await waitFor(() => expectPersonalProfile(account));
  const exchanges = f.calls.filter((call) => call.command === "exchange_password_sign_in");
  expect(exchanges).toHaveLength(1);
  expect(exchanges[0]!.args).toMatchObject({ operationId: signInPreparation.operationId, intent: "submit" });
  expect(f.calls.filter((call) => call.command === "install_password_sign_in_profile")).toEqual([
    {
      command: "install_password_sign_in_profile",
      args: {
        generation: "1",
        ticket: exchanges[0]!.args.ticket,
        operationId: signInPreparation.operationId,
        localPassphrase: null,
      },
    },
  ]);
  expect(f.calls.some((call) => call.command === "save_registration_recovery")).toBe(false);
  expect(f.calls.some((call) => call.command === "start_hosted_sync" || call.command === "open_hosted_personal")).toBe(
    false,
  );
});

it("restores unknown sign-in with Confirm only, then safely restarts a known unchanged expired capability", async () => {
  const f = fixture(null, { ...signInPreparation, phase: "outcomeUnknown" });
  f.handlers.set("exchange_password_sign_in", (args) => {
    expect(args.intent).toBe("confirm");
    const next = { ...signInPreparation, phase: "signInRequired" as const };
    f.setSignIn(next);
    return next;
  });
  render(view());
  expect(await screen.findByRole("button", { name: "Confirm original result" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Admit this device" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Cancel and sign in again" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Retry device admission" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Confirm original result" }));
  expect(await screen.findByText(/needs fresh sign-in/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Retry device admission" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Cancel and sign in again" }));
  expect(await screen.findByLabelText("Account password")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Sign in" })).toBeTruthy();
  expect(f.calls.filter((call) => call.command === "discard_password_sign_in")).toHaveLength(1);
  expect(f.calls.some((call) => call.command === "begin_password_sign_in")).toBe(false);
});

it("guides an existing catalog account to its saved profile without offering replacement", async () => {
  const f = fixture();
  f.handlers.set("begin_password_sign_in", () => Promise.reject("signInExisting"));
  const { container } = render(view());
  await screen.findByLabelText("Server URL");
  await fillPasswordForm();
  await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Open its saved profile in the selector");
  expect(screen.queryByRole("button", { name: /replace/i })).toBeNull();
  expect(await violations(container)).toEqual([]);
});

it("installs a confirmed sign-in using its exact original admission and captured generation", async () => {
  const f = fixture(null, { ...signInPreparation, phase: "committed" });
  f.handlers.set("install_password_sign_in_profile", () => Promise.reject("installation"));
  render(view());
  const installButton = await screen.findByRole("button", { name: "Install account profile" });
  expect(f.calls.some((call) => call.command === "exchange_password_sign_in")).toBe(false);
  expect(f.calls.some((call) => call.command === "install_password_sign_in_profile")).toBe(false);
  await userEvent.click(installButton);
  expect(await screen.findByRole("alert")).toBeTruthy();
  const install = f.calls.find((call) => call.command === "install_password_sign_in_profile")!;
  expect(install.args.generation).toBe("1");
  expect(install.args.operationId).toBe(signInPreparation.operationId);
  expect(f.calls.some((call) => call.command === "install_registered_profile")).toBe(false);
});
