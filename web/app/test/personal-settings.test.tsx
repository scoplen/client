// SPDX-License-Identifier: Apache-2.0
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { AppearanceProvider } from "@scoplen/ui";
import { StrictMode } from "react";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider } from "../src/i18n";
import type { PersonalServerError, PersonalServerStatus } from "../src/ipc/bindings";
import { PersonalSettings } from "../src/personal-settings";
import { SettingsView } from "../src/settings";
import { TerminalColorsProvider } from "../src/terminal-colors";
import { violations } from "../../ui/test/axe";

afterEach(() => {
  cleanup();
  clearMocks();
});

const empty: PersonalServerStatus = {
  phase: "not_configured",
  origin: null,
  accountId: null,
  deviceId: null,
  personalVaultId: null,
  deviceName: null,
  recoveryKeySaved: false,
  recoveryKeyConfirmed: false,
};
const confirmed: PersonalServerStatus = {
  ...empty,
  phase: "authentication_required",
  origin: "https://ssh.example.test",
  accountId: "account",
  deviceId: "device",
  personalVaultId: "vault",
  deviceName: "Work laptop",
};

function fixture(initial = empty) {
  let status = initial;
  const calls: string[] = [];
  const handlers = new Map<string, () => unknown>();
  mockIPC(
    (command) => {
      calls.push(command);
      if (handlers.has(command)) return handlers.get(command)!();
      if (command === "personal_server_status") return status;
      if (command === "hosted_personal_available") return false;
      if (command === "registration_status" || command === "password_sign_in_status") return null;
      if (command === "authenticate_personal_server") {
        status = { ...status, phase: "authenticated" };
        return status;
      }
      if (command === "revalidate_retained_device") {
        status = { ...status, phase: "authenticated" };
        return status;
      }
      if (command === "personal_account_snapshot" || command === "password_change_status") return null;
      if (command === "pending_team_creation") return null;
      if (command === "personal_sync_key_status") return "notConnected";
      if (command === "personal_sync_background_status") return "inactive";
      throw new Error(`Unexpected command: ${command}`);
    },
    { shouldMockEvents: true },
  );
  return {
    calls,
    handlers,
    set: (next: PersonalServerStatus) => {
      status = next;
    },
    matching: (name: string) => calls.filter((call) => call === name),
  };
}

function view(locale: "en" | "zh-Hans" = "en") {
  return (
    <I18nProvider locale={locale}>
      <PersonalSettings />
    </I18nProvider>
  );
}

it.each(["en", "zh-Hans"] as const)(
  "opens a single sign-in form with optional registration and no account type selection (%s)",
  async (locale) => {
    const f = fixture();
    const { container } = render(view(locale));
    expect(await screen.findByLabelText(locale === "en" ? "Server URL" : "服务器地址")).toBeTruthy();
    expect(screen.getByLabelText(locale === "en" ? "Account password" : "账号密码").getAttribute("autocomplete")).toBe(
      "current-password",
    );
    expect(screen.queryByRole("button", { name: /airily\.io/i })).toBeNull();
    expect(screen.queryByRole("heading", { name: /Teams|团队|Personal account|个人账号/ })).toBeNull();
    expect(await screen.findByRole("button", { name: locale === "en" ? "Create account" : "创建账号" })).toBeTruthy();
    expect(screen.getByRole("button", { name: locale === "en" ? "Sign in" : "登录" })).toBeTruthy();
    expect(f.calls).toEqual([
      "personal_server_status",
      "registration_status",
      "password_sign_in_status",
      "hosted_personal_available",
    ]);
    expect(await violations(container)).toEqual([]);
  },
);

it("describes the free hosted instance and opens setup only on request in Chinese", async () => {
  const f = fixture();
  f.handlers.set("hosted_personal_available", () => true);
  f.handlers.set("hosted_personal_official", () => true);
  f.handlers.set("start_hosted_sync", () => "0A23BCDF");
  const { container } = render(view("zh-Hans"));
  expect(await screen.findByRole("radio", { name: "自托管", checked: true })).toBeTruthy();
  expect(screen.getByLabelText("服务器地址")).toBeTruthy();
  await userEvent.click(screen.getByRole("radio", { name: "airily.io" }));
  const hosted = await screen.findByRole("button", { name: "通过 airily.io 继续" });
  expect(screen.getAllByRole("button", { name: /airily\.io/ })).toHaveLength(1);
  const limit = screen.getByText("每位 airily.io 用户在所有空间合计可免费使用一个 Personal 共享实例。");
  expect(hosted.getAttribute("aria-describedby")).toBe(limit.id);
  expect(f.matching("start_hosted_sync")).toHaveLength(0);
  expect(f.matching("open_hosted_personal")).toHaveLength(0);
  expect(await violations(container)).toEqual([]);
  hosted.focus();
  await userEvent.keyboard("{Enter}");
  expect(f.matching("start_hosted_sync")).toHaveLength(1);
  expect(f.matching("open_hosted_personal")).toHaveLength(0);
});

it("copies the server URL for signing in on another device", async () => {
  const user = userEvent.setup();
  const copy = vi.spyOn(navigator.clipboard, "writeText");
  fixture({ ...confirmed, phase: "authenticated" });
  const { container } = render(view());
  const button = await screen.findByRole("button", { name: "Copy server URL" });
  expect(screen.queryByText(/Settings → Account → Sign in/)).toBeNull();
  button.focus();
  await user.keyboard("{Enter}");
  expect(copy).toHaveBeenCalledExactlyOnceWith(confirmed.origin);
  expect(await screen.findByText("Server URL copied.")).toBeTruthy();
  expect(screen.getByText(/Settings → Account → Sign in/)).toBeTruthy();
  expect(await violations(container)).toEqual([]);
});

it("keeps everyday controls available without opening sensitive actions or querying account details", async () => {
  const f = fixture({ ...confirmed, phase: "authenticated" });
  f.handlers.set("personal_sync_key_status", () => "verified");
  f.handlers.set("personal_inventory_status", () => ({
    vaultId: "vault",
    objects: [],
    backups: [],
    recovery: [],
    pending: 0,
    lastSuccessMs: "1792713600000",
    appliedCursor: "0",
    acknowledgedCursor: "0",
  }));
  render(view());
  const sync = await screen.findByRole("button", { name: "Sync now" });
  const password = screen.getByRole("button", { name: "Change account password", expanded: false });
  expect(sync.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.queryByLabelText("Current account password")).toBeNull();
  expect(screen.getByText("account").closest("details")?.open).toBe(false);
  await userEvent.click(screen.getByText("Account ID"));
  expect(screen.getByText("account").closest("details")?.open).toBe(true);
  expect(screen.getByRole("button", { name: "Verify device access" }).getAttribute("title")).toBe(
    "Verify device access",
  );
  expect(screen.getByRole("button", { name: "Verify sync keys" }).getAttribute("title")).toBe("Verify sync keys");
  expect(screen.getByRole("button", { name: "Refresh account and devices" }).getAttribute("title")).toBe(
    "Refresh account and devices",
  );
  for (const command of [
    "query_personal_account",
    "authenticate_personal_server",
    "connect_personal_sync",
    "synchronize_personal_inventory",
    "begin_password_change",
  ]) {
    expect(f.matching(command)).toHaveLength(0);
  }
});

it("keeps the server URL available for manual copying after a clipboard error", async () => {
  const user = userEvent.setup();
  vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("Clipboard unavailable"));
  fixture(confirmed);
  render(view("zh-Hans"));
  const button = await screen.findByRole("button", { name: "复制服务器地址" });
  await user.click(button);
  expect(await screen.findByText("复制失败。请选中上方的服务器地址并复制。")).toBeTruthy();
  expect(screen.getByText(confirmed.origin!)).toBeTruthy();
  await user.click(button);
  expect(await screen.findByText("已复制服务器地址。")).toBeTruthy();
});

it("preserves a retired pending profile without attempting account access", async () => {
  const f = fixture({ ...confirmed, phase: "retired_entry" });
  const { container } = render(view());
  expect(await screen.findByText(/This unfinished setup uses a retired invitation or pairing protocol/)).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(f.calls).toEqual(["personal_server_status"]);
  expect(await violations(container)).toEqual([]);
});

it.each(["en", "zh-Hans"] as const)(
  "explicitly revalidates retained keys before enabling sync (%s)",
  async (locale) => {
    const f = fixture({ ...confirmed, phase: "revalidation_required" });
    const { container } = render(view(locale));
    const revalidate = await screen.findByRole("button", {
      name: locale === "en" ? "Verify device access again" : "再次验证设备访问",
    });
    expect(screen.getByText(confirmed.origin!)).toBeTruthy();
    expect(f.calls).toEqual(["personal_server_status"]);
    expect(screen.queryByRole("button", { name: "Verify sync keys" })).toBeNull();
    revalidate.focus();
    await userEvent.keyboard("{Enter}");
    expect(
      await screen.findByRole("button", { name: locale === "en" ? "Verify device access" : "验证设备访问权限" }),
    ).toBeTruthy();
    expect(f.matching("revalidate_retained_device")).toHaveLength(1);
    expect(f.matching("authenticate_personal_server")).toHaveLength(0);
    expect(await violations(container)).toEqual([]);
  },
);

it("retains revalidation context after failure and ignores a late closed-view result", async () => {
  const f = fixture({ ...confirmed, phase: "revalidation_required" });
  f.handlers.set("revalidate_retained_device", () => Promise.reject("admissionUnverified"));
  const rendered = render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Verify device access again" }));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.getByText(confirmed.origin!)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Verify sync keys" })).toBeNull();
  let finish!: (status: PersonalServerStatus) => void;
  f.handlers.set(
    "revalidate_retained_device",
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  await userEvent.dblClick(screen.getByRole("button", { name: "Verify device access again" }));
  expect(f.matching("revalidate_retained_device")).toHaveLength(2);
  expect(screen.getByRole("button", { name: "Working…" }).hasAttribute("disabled")).toBe(true);
  rendered.unmount();
  const reads = f.matching("personal_server_status").length;
  await act(async () => finish({ ...confirmed, phase: "authenticated" }));
  expect(f.matching("personal_server_status")).toHaveLength(reads);
});

it.each<PersonalServerError>(["admissionUnverified", "storage"])(
  "allows a failed local status read to be retried safely (%s)",
  async (error) => {
    const f = fixture();
    f.handlers.set("personal_server_status", () => Promise.reject(error));
    render(view());
    expect(await screen.findByRole("alert")).toBeTruthy();
    const retry = screen.getByRole("button", { name: "Reload account status" });
    f.handlers.delete("personal_server_status");
    await userEvent.click(retry);
    expect(await screen.findByRole("button", { name: "Create account" })).toBeTruthy();
    expect(f.calls).toEqual([
      "personal_server_status",
      "personal_server_status",
      "registration_status",
      "password_sign_in_status",
      "hosted_personal_available",
    ]);
  },
);

it("retains confirmed metadata and authenticates only on explicit keyboard intent", async () => {
  const f = fixture(confirmed);
  const { container } = render(view());
  const authenticate = await screen.findByRole("button", { name: "Verify device access" });
  expect(screen.getByText("https://ssh.example.test")).toBeTruthy();
  expect(screen.getByText("account")).toBeTruthy();
  expect(screen.getByText("Work laptop")).toBeTruthy();
  expect(f.matching("authenticate_personal_server")).toHaveLength(0);
  expect(f.matching("pending_team_creation")).toHaveLength(0);
  expect(screen.queryByRole("heading", { name: "Teams" })).toBeNull();
  const connect = await screen.findByRole("button", { name: "Verify sync keys" });
  expect(connect.hasAttribute("disabled")).toBe(true);
  authenticate.focus();
  await userEvent.keyboard("{Enter}");
  await waitFor(() => expect(connect.hasAttribute("disabled")).toBe(false));
  expect(await screen.findByRole("heading", { name: "Teams" })).toBeTruthy();
  expect(f.matching("authenticate_personal_server")).toHaveLength(1);
  expect(await violations(container)).toEqual([]);
});

it("blocks repeated authentication and parallel child actions while the core is busy", async () => {
  const f = fixture({ ...confirmed, phase: "authenticated" });
  let finish!: (value: PersonalServerStatus) => void;
  f.handlers.set(
    "authenticate_personal_server",
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  render(view());
  await userEvent.dblClick(await screen.findByRole("button", { name: "Verify device access" }));
  expect(f.matching("authenticate_personal_server")).toHaveLength(1);
  expect(screen.getByRole("button", { name: "Working…" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByRole("button", { name: "Verify sync keys" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByRole("button", { name: "Refresh account and devices" }).hasAttribute("disabled")).toBe(true);
  await act(async () => finish({ ...confirmed, phase: "authenticated" }));
});

it("localizes authentication failure without displaying arbitrary diagnostics", async () => {
  const f = fixture(confirmed);
  f.handlers.set("authenticate_personal_server", () => Promise.reject("authentication"));
  const { container } = render(view("zh-Hans"));
  await userEvent.click(await screen.findByRole("button", { name: "验证设备访问权限" }));
  expect((await screen.findByRole("alert")).textContent).toContain("服务器未能验证设备访问权限");
  expect(screen.getByText("Work laptop")).toBeTruthy();
  expect(await violations(container)).toEqual([]);
});

it("drops late completions after the account view closes", async () => {
  const f = fixture(confirmed);
  let finish!: (value: PersonalServerStatus) => void;
  f.handlers.set(
    "authenticate_personal_server",
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const rendered = render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Verify device access" }));
  rendered.unmount();
  await act(async () => finish({ ...confirmed, phase: "authenticated" }));
  expect(f.matching("personal_server_status")).toHaveLength(1);
});

it("ignores a stale initial read after a StrictMode effect restart", async () => {
  const f = fixture(confirmed);
  const pending: ((value: PersonalServerStatus) => void)[] = [];
  f.handlers.set("personal_server_status", () => new Promise((resolve) => pending.push(resolve)));
  render(<StrictMode>{view()}</StrictMode>);
  await waitFor(() => expect(pending).toHaveLength(2));
  await act(async () => pending[1]!(confirmed));
  expect(await screen.findByText("Work laptop")).toBeTruthy();
  await act(async () => pending[0]!(empty));
  expect(screen.getByText("Work laptop")).toBeTruthy();
  expect(screen.queryByText(/Account registration and password sign-in are not available/)).toBeNull();
});

it("refreshes safe account state after an uncertain child refresh without automatic authentication", async () => {
  const f = fixture({ ...confirmed, phase: "authenticated" });
  f.handlers.set("connect_personal_sync", () => {
    f.set(confirmed);
    return Promise.reject("authenticationRequired");
  });
  render(view());
  await userEvent.click(await screen.findByRole("button", { name: "Verify sync keys" }));
  expect(await screen.findByText(/This session expired or could not be safely renewed/)).toBeTruthy();
  expect(f.matching("connect_personal_sync")).toHaveLength(1);
  expect(f.matching("authenticate_personal_server")).toHaveLength(0);
});

it("discards an older child status read after a new authentication completes", async () => {
  const f = fixture({ ...confirmed, phase: "authenticated" });
  f.handlers.set("connect_personal_sync", () => Promise.reject("authenticationRequired"));
  render(view());
  await screen.findByRole("button", { name: "Verify device access" });
  let stale!: (value: PersonalServerStatus) => void;
  f.handlers.set("personal_server_status", () => new Promise((resolve) => (stale = resolve)));
  await userEvent.click(await screen.findByRole("button", { name: "Verify sync keys" }));
  await waitFor(() => expect(f.matching("personal_server_status")).toHaveLength(2));
  f.handlers.delete("personal_server_status");
  await userEvent.click(screen.getByRole("button", { name: "Verify device access" }));
  expect(await screen.findByText("Device access verified")).toBeTruthy();
  await act(async () => stale(empty));
  expect(screen.getByText("Work laptop")).toBeTruthy();
  expect(screen.queryByText(/Account registration and password sign-in are not available/)).toBeNull();
});

it("reaches Account with keyboard tab navigation and one tab stop", async () => {
  fixture();
  const { container } = render(
    <AppearanceProvider>
      <TerminalColorsProvider>
        <I18nProvider locale="en">
          <SettingsView status={{ state: "open", protection: "keystore" }} onStatus={() => undefined} />
        </I18nProvider>
      </TerminalColorsProvider>
    </AppearanceProvider>,
  );
  const appearance = screen.getByRole("tab", { name: "Appearance" });
  appearance.focus();
  await userEvent.keyboard("{End}");
  const account = screen.getByRole("tab", { name: "Account" });
  expect(document.activeElement).toBe(account);
  expect(account.getAttribute("aria-selected")).toBe("true");
  expect(await screen.findByRole("button", { name: "Create account" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Sign in" })).toBeTruthy();
  expect(screen.getAllByRole("tab").filter((tab) => tab.tabIndex === 0)).toEqual([account]);
  expect(await violations(container)).toEqual([]);
  await userEvent.keyboard("{ArrowRight}");
  expect(document.activeElement).toBe(appearance);
});

it("reveals Account when a setup file arrives while Settings is already open", async () => {
  const f = fixture();
  const origin = "https://personal.example.test";
  f.handlers.set("stage_registration_setup", () => ({ origin, expiresAtMs: "1893456000000" }));
  const settings = (setupRequest: number) => (
    <AppearanceProvider>
      <TerminalColorsProvider>
        <I18nProvider locale="en">
          <SettingsView
            status={{ state: "open", protection: "keystore" }}
            onStatus={() => undefined}
            section={setupRequest ? "personal" : "appearance"}
            setupRequest={setupRequest}
          />
        </I18nProvider>
      </TerminalColorsProvider>
    </AppearanceProvider>
  );
  const { rerender } = render(settings(0));
  expect(screen.getByRole("tab", { name: "Appearance", selected: true })).toBeTruthy();
  expect(f.matching("stage_registration_setup")).toHaveLength(0);
  rerender(settings(1));
  expect(screen.getByRole("tab", { name: "Account", selected: true })).toBeTruthy();
  await waitFor(() => expect(screen.getByLabelText("Server URL")).toHaveProperty("value", origin));
  expect(f.matching("stage_registration_setup")).toHaveLength(1);
  expect(f.matching("prepare_account_registration")).toHaveLength(0);
});
