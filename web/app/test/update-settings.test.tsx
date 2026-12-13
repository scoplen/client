// SPDX-License-Identifier: Apache-2.0
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider } from "../src/i18n";
import type { DesktopUpdateAction, DesktopUpdateStatus } from "../src/ipc/bindings";
import { UpdateSettings } from "../src/update-settings";

afterEach(() => {
  cleanup();
  clearMocks();
});

function fixture(issue: DesktopUpdateStatus["issue"] = null) {
  const actions: DesktopUpdateAction[] = [];
  const status: DesktopUpdateStatus = {
    currentVersion: "0.1.0",
    nextVersion: null,
    phase: "idle",
    automatic: false,
    issue,
  };
  mockIPC((command, args) => {
    if (command === "desktop_update_status") return { ...status };
    if (command !== "desktop_update") throw new Error(command);
    const { action } = args as { action: DesktopUpdateAction };
    actions.push(action);
    switch (action.kind) {
      case "check":
        status.nextVersion = "0.1.1";
        status.phase = "available";
        break;
      case "download":
        status.phase = "ready";
        break;
      case "install":
        status.issue = "inUse";
        break;
      case "automatic":
        status.automatic = action.enabled;
        break;
    }
    return { ...status };
  });
  render(
    <I18nProvider locale="en">
      <UpdateSettings />
    </I18nProvider>,
  );
  return actions;
}

it("does not check on view, separates installation from download, and preserves a staged release while busy", async () => {
  const actions = fixture();
  const click = async (name: string) => userEvent.click(await screen.findByRole("button", { name }));
  await screen.findByText("Scoplen 0.1.0");
  expect(actions).toEqual([]);
  await click("Check for updates");
  expect(screen.queryByRole("button", { name: "Install and restart" })).toBeNull();
  await click("Download update");
  await screen.findByText(/verified and ready/);
  expect(actions).toEqual([{ kind: "check" }, { kind: "download", version: "0.1.1" }]);
  await click("Install and restart");
  expect(actions.at(-1)).toEqual({ kind: "install", version: "0.1.1" });
  await screen.findByText(/Close all sessions/);
  expect(screen.getByRole("button", { name: "Install and restart" })).toBeTruthy();
});

it("requires an explicit opt-in for automatic downloads", async () => {
  const actions = fixture();
  const checkbox = await screen.findByRole("checkbox");
  await userEvent.click(checkbox);
  await userEvent.click(checkbox);
  expect(actions).toEqual([
    { kind: "automatic", enabled: true },
    { kind: "automatic", enabled: false },
  ]);
});

it.each(["policy", "disabled", "unconfigured"] as const)("cannot bypass %s in settings", async (issue) => {
  const actions = fixture(issue);
  await screen.findByText("Scoplen 0.1.0");
  expect(screen.queryByRole("button")).toBeNull();
  expect(screen.queryByRole("checkbox")).toBeNull();
  expect(actions).toEqual([]);
});
