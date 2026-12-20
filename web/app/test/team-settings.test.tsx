// SPDX-License-Identifier: Apache-2.0
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider } from "../src/i18n";
import type { SessionTarget, TeamCreationView, TeamPageView, TeamSummary } from "../src/ipc/bindings";
import { TeamSettings } from "../src/team-settings";
import { violations } from "../../ui/test/axe";

const commands = vi.hoisted(() => ({
  pendingTeamCreation: vi.fn(),
  teamCapabilities: vi.fn(),
  teamsPage: vi.fn(),
  teamSettings: vi.fn(),
  updateTeamName: vi.fn(),
  prepareTeamCreation: vi.fn(),
  submitTeamCreation: vi.fn(),
  discardTeamCreation: vi.fn(),
  pendingTeamAccessRequest: vi.fn(),
  teamAccessRequestPage: vi.fn(),
  pendingTeamOperations: vi.fn(),
  previewTeamInvitation: vi.fn(),
  prepareTeamAcceptance: vi.fn(),
  submitTeamOperation: vi.fn(),
  refreshTeamAssets: vi.fn(),
  teamAssets: vi.fn(),
  sharedVaultsForReview: vi.fn(),
  teamMembers: vi.fn(),
  prepareSharedVaultRecipientReview: vi.fn(),
  confirmSharedVaultRecipientReview: vi.fn(),
  confirmSharedVaultDeploymentKey: vi.fn(),
  prepareTeammateKeyReview: vi.fn(),
  chooseTeammateSafetyQr: vi.fn(),
  confirmTeammateKeyReview: vi.fn(),
}));
vi.mock("../src/account-profiles", () => ({ useProfileCommands: () => commands }));

const team: TeamSummary = { id: "0199a653-8392-7355-8b91-70ab85182e3a", name: "Operations", roles: ["owner"] };
const pending: TeamCreationView = {
  operationId: "0199a653-8392-7355-8b91-70ab85182e3b",
  name: team.name,
  phase: "prepared",
  organization: null,
  retryUntil: null,
};
const confirmed: TeamCreationView = { ...pending, phase: "confirmed", organization: team };
const unknown: TeamCreationView = { ...pending, phase: "unknown", retryUntil: "1792886400000" };

beforeEach(() => {
  vi.resetAllMocks();
  commands.pendingTeamCreation.mockResolvedValue({ status: "ok", data: null });
  commands.teamCapabilities.mockResolvedValue({
    status: "ok",
    data: { enabled: true, allowCreation: true },
  });
  commands.teamsPage.mockResolvedValue({ status: "ok", data: { teams: [team], nextCursor: null } });
  commands.teamSettings.mockResolvedValue({ status: "ok", data: { team, etag: '"captured"' } });
  commands.updateTeamName.mockResolvedValue({
    status: "ok",
    data: { team: { ...team, name: "Platform" }, etag: '"updated"' },
  });
  commands.prepareTeamCreation.mockResolvedValue({ status: "ok", data: pending });
  commands.submitTeamCreation.mockResolvedValue({ status: "ok", data: confirmed });
  commands.discardTeamCreation.mockResolvedValue({ status: "ok", data: null });
  commands.pendingTeamAccessRequest.mockResolvedValue({ status: "ok", data: null });
  commands.teamAccessRequestPage.mockResolvedValue({
    status: "ok",
    data: { view: "mine", items: [], nextCursor: null },
  });
  commands.sharedVaultsForReview.mockResolvedValue({ status: "ok", data: [] });
});
afterEach(() => cleanup());

function fixture(authenticated = true, locale: "en" | "zh-Hans" = "en", onConnect?: (target: SessionTarget) => void) {
  const busy = vi.fn();
  const rendered = render(
    <I18nProvider locale={locale}>
      <TeamSettings authenticated={authenticated} disabled={false} onBusyChange={busy} onConnect={onConnect} />
    </I18nProvider>,
  );
  return { ...rendered, busy };
}

async function ready() {
  await waitFor(() =>
    expect((screen.getByRole("button", { name: "Refresh teams" }) as HTMLButtonElement).disabled).toBe(false),
  );
}

it("does not render Team controls when the deployment disables Organizations", async () => {
  commands.teamCapabilities.mockResolvedValue({
    status: "ok",
    data: { enabled: false, allowCreation: false },
  });
  fixture();
  await waitFor(() => expect(commands.teamCapabilities).toHaveBeenCalledExactlyOnceWith());
  expect(screen.queryByRole("button", { name: "Refresh teams" })).toBeNull();
  expect(screen.queryByRole("heading", { name: "Teams" })).toBeNull();
  expect(commands.pendingTeamCreation).not.toHaveBeenCalled();
});

it("compares teammate keys before vault admission and confirms only on explicit action", async () => {
  const user = userEvent.setup();
  const ownId = "0199a653-8392-7355-8b91-70ab85182e40";
  const peerId = "0199a653-8392-7355-8b91-70ab85182e41";
  const safetyNumber = "01234".repeat(12);
  const proof = `splsafety2:${"0123456789abcdef".repeat(8)}`;
  commands.teamSettings.mockResolvedValue({ status: "ok", data: { team, membershipId: ownId } });
  commands.prepareTeammateKeyReview
    .mockResolvedValueOnce({ status: "ok", data: { reviewId: "old", safetyNumber, qrImage: "data:image/png;base64," } })
    .mockResolvedValueOnce({
      status: "ok",
      data: { reviewId: "new", safetyNumber, qrImage: "data:image/png;base64," },
    });
  commands.chooseTeammateSafetyQr
    .mockResolvedValueOnce({ status: "error", error: "invalidImage" })
    .mockResolvedValueOnce({ status: "ok", data: proof });
  commands.confirmTeammateKeyReview
    .mockResolvedValueOnce({ status: "error", error: "reviewChanged" })
    .mockResolvedValueOnce({ status: "ok", data: null });

  fixture();
  await ready();
  await user.click(screen.getByRole("button", { name: "Refresh teams" }));
  const opener = await screen.findByRole("button", { name: "Verify teammate keys" });
  await user.click(opener);
  const dialog = screen.getByRole("dialog", { name: "Verify teammate keys" });
  const find = within(dialog);
  await user.click(find.getByRole("button", { name: "Show my membership ID" }));
  expect(await find.findByText(ownId)).toBeTruthy();
  await user.type(find.getByRole("textbox", { name: "Teammate membership ID" }), peerId);
  await user.click(find.getByRole("button", { name: "Show safety number and QR" }));
  expect(await find.findByRole("img", { name: "Safety QR code for this pair of accounts" })).toBeTruthy();
  expect(commands.prepareTeammateKeyReview).toHaveBeenCalledWith(team.id, peerId);
  expect(commands.teamMembers).not.toHaveBeenCalled();
  expect(commands.sharedVaultsForReview).not.toHaveBeenCalled();

  const scan = find.getByRole("button", { name: "Scan teammate’s QR from PNG" });
  const confirm = find.getByRole<HTMLButtonElement>("button", { name: "Confirm and save keys" });
  expect(confirm.disabled).toBe(true);
  await user.click(scan);
  expect((await find.findByRole("alert")).textContent).toContain("Choose a readable PNG");
  expect(confirm.disabled).toBe(true);
  await user.click(scan);
  expect(await find.findByText("QR read. Confirm to check it and save the keys.")).toBeTruthy();
  expect(commands.chooseTeammateSafetyQr).toHaveBeenLastCalledWith("en");
  expect(commands.confirmTeammateKeyReview).not.toHaveBeenCalled();
  expect(confirm.disabled).toBe(false);
  await user.click(confirm);
  expect(commands.confirmTeammateKeyReview).toHaveBeenLastCalledWith(team.id, peerId, "old", proof);
  expect((await find.findByRole("alert")).textContent).toContain("The teammate’s keys changed");
  expect(find.queryByRole("img")).toBeNull();

  await user.click(find.getByRole("button", { name: "Show safety number and QR" }));
  await user.type(await find.findByRole("textbox", { name: "Teammate’s safety number" }), safetyNumber);
  await user.click(find.getByRole("button", { name: "Confirm and save keys" }));
  expect(commands.confirmTeammateKeyReview).toHaveBeenLastCalledWith(team.id, peerId, "new", safetyNumber);
  expect(await find.findByText("Member keys confirmed on this device.")).toBeTruthy();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  await waitFor(() => expect(document.activeElement).toBe(opener));
});

it("confirms the selected member from Shared folders and requires a new review after a change", async () => {
  const user = userEvent.setup();
  const folder = "0199a653-8392-7355-8b91-70ab85182e40";
  const member = "0199a653-8392-7355-8b91-70ab85182e41";
  const safety = "01234".repeat(12);
  commands.sharedVaultsForReview.mockResolvedValue({ status: "ok", data: [folder] });
  commands.teamMembers.mockResolvedValue({
    status: "ok",
    data: {
      items: [
        { id: member, organizationId: team.id, username: "ana", status: "active", roles: ["member"], isSelf: false },
        {
          id: "suspended",
          organizationId: team.id,
          username: "bob",
          status: "suspended",
          roles: ["member"],
          isSelf: false,
        },
      ],
      nextCursor: null,
    },
  });
  commands.prepareSharedVaultRecipientReview
    .mockResolvedValueOnce({ status: "ok", data: { reviewId: "stale", safetyNumber: safety } })
    .mockResolvedValueOnce({ status: "ok", data: { reviewId: "current", safetyNumber: safety } });
  commands.confirmSharedVaultRecipientReview
    .mockResolvedValueOnce({ status: "error", error: "reviewChanged" })
    .mockResolvedValueOnce({ status: "ok", data: null });
  fixture();
  await ready();
  await user.click(screen.getByRole("button", { name: "Refresh teams" }));
  const opener = await screen.findByRole("button", { name: "Shared folders" });
  await user.click(opener);
  const dialog = await screen.findByRole("dialog", { name: "Shared folders" });
  const chooser = await within(dialog).findByRole("combobox", { name: "Team member" });
  await waitFor(() => expect((chooser as HTMLButtonElement).disabled).toBe(false));
  await user.click(chooser);
  expect(screen.queryByRole("option", { name: "bob" })).toBeNull();
  await user.click(await screen.findByRole("option", { name: "ana" }));
  await user.click(within(dialog).getByRole("button", { name: "Read member keys" }));
  expect(await within(dialog).findByText(Array.from({ length: 12 }, () => "01234").join(" "))).toBeTruthy();
  expect(commands.confirmSharedVaultRecipientReview).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole("textbox", { name: "Safety value from the member" }));
  await user.paste(safety);
  await user.click(within(dialog).getByRole("button", { name: "Confirm member keys" }));
  expect((await within(dialog).findByRole("alert")).textContent).toContain("Read their keys again.");
  expect(within(dialog).queryByRole("textbox", { name: "Safety value from the member" })).toBeNull();
  await user.click(within(dialog).getByRole("button", { name: "Read member keys" }));
  const confirmation = await within(dialog).findByRole("textbox", { name: "Safety value from the member" });
  expect((confirmation as HTMLInputElement).value).toBe("");
  await user.click(confirmation);
  await user.paste(safety);
  await user.click(within(dialog).getByRole("button", { name: "Confirm member keys" }));
  expect(await within(dialog).findByText("Member keys confirmed on this device.")).toBeTruthy();
  expect(commands.prepareSharedVaultRecipientReview).toHaveBeenNthCalledWith(2, team.id, folder, member);
  expect(commands.confirmSharedVaultRecipientReview).toHaveBeenNthCalledWith(
    2,
    team.id,
    folder,
    member,
    "current",
    safety,
  );
  await user.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(opener));
});

it("leaves teams without available shared folders on the native empty state", async () => {
  fixture();
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  await userEvent.click(await screen.findByRole("button", { name: "Shared folders" }));
  expect(await screen.findByText("This team has no shared folders available to this device.")).toBeTruthy();
  expect(commands.teamMembers).not.toHaveBeenCalled();
});

it("confirms a deployment key only on explicit submission and reports a conflicting pin", async () => {
  const user = userEvent.setup();
  const origin = "https://sharing.example.test:8443";
  const key = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
  commands.confirmSharedVaultDeploymentKey
    .mockResolvedValueOnce({ status: "error", error: "trustMismatch" })
    .mockResolvedValueOnce({ status: "ok", data: null });
  fixture();
  await ready();
  await user.click(screen.getByRole("button", { name: "Refresh teams" }));
  const opener = await screen.findByRole("button", { name: "Shared folders" });
  await user.click(opener);
  const dialog = await screen.findByRole("dialog", { name: "Shared folders" });
  await within(dialog).findByText("This team has no shared folders available to this device.");
  await user.click(within(dialog).getByText("Deployment audit key", { selector: "summary" }));
  await user.type(within(dialog).getByRole("textbox", { name: "Deployment origin" }), origin);
  const field = within(dialog).getByRole("textbox", { name: "Public verification key" });
  await user.type(field, `${key}a`);
  const confirm = within(dialog).getByRole<HTMLButtonElement>("button", { name: "Confirm deployment key" });
  expect(confirm.disabled).toBe(true);
  await user.type(field, "{Backspace}");
  expect(commands.confirmSharedVaultDeploymentKey).not.toHaveBeenCalled();
  await user.click(confirm);
  expect((await within(dialog).findByRole("alert")).textContent).toContain("Check both with your operator.");
  await user.click(confirm);
  expect(await within(dialog).findByText("Deployment key saved for this account on this device.")).toBeTruthy();
  expect(commands.confirmSharedVaultDeploymentKey).toHaveBeenCalledTimes(2);
  expect(commands.confirmSharedVaultDeploymentKey).toHaveBeenNthCalledWith(2, origin, key);
  await user.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(opener));
});

it("opens the selected team's request surface only from its settings action and returns keyboard focus", async () => {
  fixture();
  await ready();
  expect(commands.teamAccessRequestPage).not.toHaveBeenCalled();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  const opener = await screen.findByRole("button", { name: "Access requests" });
  opener.focus();
  await userEvent.keyboard("{Enter}");
  await screen.findByRole("dialog", { name: "Access requests" });
  await screen.findByText(/No requests yet/);
  expect(commands.teamAccessRequestPage).toHaveBeenCalledExactlyOnceWith(team.id, "mine", null);
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  await waitFor(() => expect(document.activeElement).toBe(opener));
});

it("joins a team outside the first discovery page and connects from its current assets", async () => {
  const joined = { id: "0199a653-8392-7355-8b91-70ab85182e3c", name: "New team", roles: ["member"] };
  const invitationId = "0199a653-8392-7355-8b91-70ab85182e3d";
  const link = `https://sync.example/join-team#organization=${joined.id}&invitation=${invitationId}`;
  const acceptance = {
    operationId: "0199a653-8392-7355-8b91-70ab85182e3e",
    kind: "acceptance",
    organizationId: joined.id,
    invitationId,
    recipientUsername: null,
    roles: [],
    phase: "prepared",
    retryUntil: null,
    link: null,
  };
  const confirmedAcceptance = { ...acceptance, phase: "confirmed" };
  const source = {
    origin: "https://sync.example",
    organizationId: joined.id,
    accountId: "0199a653-8392-7355-8b91-70ab85182e3f",
    deviceId: "0199a653-8392-7355-8b91-70ab85182e40",
  };
  const login = { id: "0199a653-8392-7355-8b91-70ab85182e41", kind: "AccessProfile", name: "deploy", address: null };
  commands.pendingTeamOperations.mockResolvedValueOnce({ status: "ok", data: [] });
  commands.pendingTeamOperations.mockResolvedValue({ status: "ok", data: [confirmedAcceptance] });
  commands.previewTeamInvitation.mockResolvedValue({
    status: "ok",
    data: {
      id: invitationId,
      etag: '"invitation"',
      organizationId: joined.id,
      organizationName: joined.name,
      recipientUsername: "teammate",
      roles: ["member"],
      status: "pending",
      expiresAt: "2026-11-02T00:00:00Z",
    },
  });
  commands.prepareTeamAcceptance.mockResolvedValue({ status: "ok", data: acceptance });
  commands.submitTeamOperation.mockResolvedValue({ status: "ok", data: confirmedAcceptance });
  commands.teamsPage.mockResolvedValue({ status: "ok", data: { teams: [team], nextCursor: "next" } });
  commands.teamSettings.mockResolvedValue({ status: "ok", data: { team: joined } });
  commands.refreshTeamAssets.mockResolvedValue({
    status: "ok",
    data: {
      ...source,
      vaultId: "0199a653-8392-7355-8b91-70ab85182e42",
      revision: "1",
      phase: "ready",
      acknowledged: true,
      assets: [login],
    },
  });
  const connect = vi.fn();
  fixture(true, "en", connect);
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Join team" }));
  const join = within(screen.getByRole("region", { name: "Join team" }));
  await userEvent.type(join.getByRole("textbox", { name: "Public invitation link" }), link);
  await userEvent.click(join.getByRole("button", { name: "Review invitation" }));
  await userEvent.type(await join.findByLabelText("Separate invitation password"), "01234567");
  expect(join.queryByRole("button", { name: "View assets" })).toBeNull();
  await userEvent.click(join.getByRole("button", { name: "Accept invitation" }));
  const opener = await join.findByRole("button", { name: "View assets" });
  expect(join.queryByLabelText("Separate invitation password")).toBeNull();
  expect(join.getByText("Accepted")).toBeTruthy();
  expect(commands.submitTeamOperation).toHaveBeenCalledExactlyOnceWith("acceptance", acceptance.operationId);
  expect(commands.teamsPage).toHaveBeenCalledExactlyOnceWith(null);
  expect(commands.teamSettings).not.toHaveBeenCalled();
  expect(commands.refreshTeamAssets).not.toHaveBeenCalled();
  opener.focus();
  await userEvent.keyboard("{Enter}");
  const assets = within(await screen.findByRole("dialog", { name: "Assets · New team" }));
  expect(commands.teamSettings).toHaveBeenNthCalledWith(1, joined.id);
  expect(commands.refreshTeamAssets).toHaveBeenNthCalledWith(1, joined.id);
  expect(await assets.findByText(login.name)).toBeTruthy();
  expect(connect).not.toHaveBeenCalled();
  await userEvent.keyboard("{Escape}");
  await waitFor(() => expect(document.activeElement).toBe(opener));
  await userEvent.keyboard("{Enter}");
  await userEvent.click(await screen.findByRole("button", { name: "Connect" }));
  expect(connect).toHaveBeenCalledExactlyOnceWith({ kind: "organization", source, profileId: login.id });
});

it("only reads local pending state until membership discovery is explicitly requested by keyboard", async () => {
  const { container, busy } = fixture();
  await ready();
  expect(commands.pendingTeamCreation).toHaveBeenCalledTimes(1);
  expect(commands.teamsPage).not.toHaveBeenCalled();
  expect(commands.prepareTeamCreation).not.toHaveBeenCalled();
  const refresh = screen.getByRole("button", { name: "Refresh teams" });
  refresh.focus();
  await userEvent.keyboard("{Enter}");
  const list = await screen.findByRole("list", { name: "Your teams" });
  expect(within(list).getByText(team.name)).toBeTruthy();
  expect(within(list).getByText("Your roles: Owner")).toBeTruthy();
  expect(commands.teamsPage).toHaveBeenCalledExactlyOnceWith(null);
  expect(busy.mock.calls).toEqual([[true], [false]]);
  expect(document.activeElement).toBe(refresh);
  expect(await violations(container)).toEqual([]);
});

it("creates with one explicit intent, submitting only the original Rust preparation", async () => {
  fixture();
  await ready();
  await userEvent.type(screen.getByRole("textbox", { name: "Team name" }), team.name);
  await userEvent.click(screen.getByRole("button", { name: "Create team" }));
  expect(await screen.findByText(/Team creation confirmed/)).toBeTruthy();
  expect(commands.prepareTeamCreation).toHaveBeenCalledExactlyOnceWith(team.name);
  expect(commands.submitTeamCreation).toHaveBeenCalledExactlyOnceWith(pending.operationId);
  expect(commands.teamsPage).not.toHaveBeenCalled();
  expect(screen.queryByRole("textbox")).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Done" }));
  expect(commands.discardTeamCreation).toHaveBeenCalledExactlyOnceWith(pending.operationId);
  expect(((await screen.findByRole("textbox", { name: "Team name" })) as HTMLInputElement).value).toBe("");
});

it("preserves an invalid name, localizes the field failure and never submits it", async () => {
  commands.prepareTeamCreation.mockResolvedValue({ status: "error", error: "invalidName" });
  fixture();
  await ready();
  const input = screen.getByRole("textbox", { name: "Team name" }) as HTMLInputElement;
  await userEvent.type(input, " Team ");
  await userEvent.click(screen.getByRole("button", { name: "Create team" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Shorten the team name");
  expect(input.value).toBe(" Team ");
  expect(input.getAttribute("aria-invalid")).toBe("true");
  expect(commands.submitTeamCreation).not.toHaveBeenCalled();
});

it("retains an unknown creation and only explicitly retries its original operation", async () => {
  commands.pendingTeamCreation.mockResolvedValue({ status: "ok", data: unknown });
  let finish!: (value: unknown) => void;
  commands.submitTeamCreation.mockImplementation(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  fixture();
  await ready();
  expect(screen.getByText(/result is unconfirmed/)).toBeTruthy();
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(screen.queryByRole("button", { name: "Clear this preparation" })).toBeNull();
  expect(commands.submitTeamCreation).not.toHaveBeenCalled();
  await userEvent.dblClick(screen.getByRole("button", { name: "Retry original creation" }));
  expect(commands.submitTeamCreation).toHaveBeenCalledExactlyOnceWith(pending.operationId);
  await act(async () => finish({ status: "ok", data: confirmed }));
  expect(await screen.findByText(/Team creation confirmed/)).toBeTruthy();
  expect(commands.prepareTeamCreation).not.toHaveBeenCalled();
});

it("rereads retained state after an uncertain first submission instead of allowing a second creation", async () => {
  commands.submitTeamCreation.mockResolvedValue({ status: "error", error: "outcomeUnknown" });
  commands.pendingTeamCreation
    .mockResolvedValueOnce({ status: "ok", data: null })
    .mockResolvedValue({ status: "ok", data: unknown });
  fixture();
  await ready();
  await userEvent.type(screen.getByRole("textbox", { name: "Team name" }), team.name);
  await userEvent.click(screen.getByRole("button", { name: "Create team" }));
  expect(await screen.findByRole("button", { name: "Retry original creation" })).toBeTruthy();
  expect(screen.queryByRole("textbox")).toBeNull();
  expect(commands.prepareTeamCreation).toHaveBeenCalledTimes(1);
  expect(commands.submitTeamCreation).toHaveBeenCalledTimes(1);
});

it("requires fresh discovery before clearing an expired creation and does not resubmit it", async () => {
  commands.pendingTeamCreation.mockResolvedValue({ status: "ok", data: { ...unknown, phase: "expired" } });
  fixture();
  await ready();
  const clear = screen.getByRole("button", { name: "Clear this preparation" }) as HTMLButtonElement;
  expect(clear.disabled).toBe(true);
  expect(screen.queryByRole("button", { name: "Retry original creation" })).toBeNull();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  await screen.findByRole("list", { name: "Your teams" });
  expect(clear.disabled).toBe(false);
  await userEvent.click(clear);
  expect(commands.discardTeamCreation).toHaveBeenCalledExactlyOnceWith(pending.operationId);
  expect(commands.submitTeamCreation).not.toHaveBeenCalled();
  expect(await screen.findByRole("textbox", { name: "Team name" })).toBeTruthy();
});

it("appends only an explicitly requested next page and preserves the last results after failure", async () => {
  const second = { ...team, id: "0199a653-8392-7355-8b91-70ab85182e3c", name: "Platform", roles: ["member"] };
  const first: TeamPageView = { teams: [team], nextCursor: team.id };
  commands.teamsPage
    .mockResolvedValueOnce({ status: "ok", data: first })
    .mockResolvedValueOnce({ status: "ok", data: { teams: [second], nextCursor: null } })
    .mockResolvedValue({ status: "error", error: "network" });
  fixture();
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  await userEvent.click(await screen.findByRole("button", { name: "Load more teams" }));
  expect(await screen.findByText(second.name)).toBeTruthy();
  expect(commands.teamsPage.mock.calls).toEqual([[null], [team.id]]);
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.getByText(team.name)).toBeTruthy();
  expect(screen.getByText(second.name)).toBeTruthy();
});

it("renders remote names and unknown roles literally without exposing administration actions", async () => {
  commands.teamsPage.mockResolvedValue({
    status: "ok",
    data: { teams: [{ ...team, name: "<script>team</script>", roles: ["owner", "custom_role"] }], nextCursor: null },
  });
  const { container } = fixture();
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  expect(await screen.findByText("<script>team</script>")).toBeTruthy();
  expect(screen.getByText("Your roles: Owner, custom_role")).toBeTruthy();
  expect(container.querySelector("script")).toBeNull();
  expect(screen.queryByRole("button", { name: /admin|invite/i })).toBeNull();
});

it("shows an empty discovery with a visible creation action", async () => {
  commands.teamsPage.mockResolvedValue({ status: "ok", data: { teams: [], nextCursor: null } });
  fixture();
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  expect(await screen.findByText("You do not belong to any teams. Create one to become its owner.")).toBeTruthy();
  expect(screen.queryByRole("list", { name: "Your teams" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Load more teams" })).toBeNull();
  expect(screen.getByRole("button", { name: "Create team" })).toBeTruthy();
  expect(commands.prepareTeamCreation).not.toHaveBeenCalled();
});

it("localizes a refused creation and keeps the name for an explicit retry", async () => {
  commands.prepareTeamCreation.mockResolvedValue({ status: "error", error: "permissionDenied" });
  fixture(true, "zh-Hans");
  await waitFor(() => expect(screen.getByRole("button", { name: "刷新团队" }).hasAttribute("disabled")).toBe(false));
  const input = screen.getByRole("textbox", { name: "团队名称" }) as HTMLInputElement;
  await userEvent.type(input, team.name);
  await userEvent.click(screen.getByRole("button", { name: "创建团队" }));
  expect((await screen.findByRole("alert")).textContent).toContain("重新认证此设备");
  expect(input.value).toBe(team.name);
  expect(commands.submitTeamCreation).not.toHaveBeenCalled();
  expect(commands.prepareTeamCreation).toHaveBeenCalledTimes(1);
});

it("reads retained state offline in Chinese and keeps all network intents disabled", async () => {
  commands.pendingTeamCreation.mockResolvedValue({ status: "ok", data: unknown });
  fixture(false, "zh-Hans");
  expect(await screen.findByText(/创建结果尚未确认/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "刷新团队" }).hasAttribute("disabled")).toBe(true);
  expect(screen.getByRole("button", { name: "重试原创建请求" }).hasAttribute("disabled")).toBe(true);
  expect(commands.teamsPage).not.toHaveBeenCalled();
  expect(commands.submitTeamCreation).not.toHaveBeenCalled();
});

it("does not dispatch after the captured view closes during preparation", async () => {
  let finish!: (value: unknown) => void;
  commands.prepareTeamCreation.mockImplementation(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const rendered = fixture();
  await ready();
  await userEvent.type(screen.getByRole("textbox", { name: "Team name" }), team.name);
  await userEvent.click(screen.getByRole("button", { name: "Create team" }));
  rendered.unmount();
  await act(async () => finish({ status: "ok", data: pending }));
  expect(commands.submitTeamCreation).not.toHaveBeenCalled();
});

it("redacts unexpected diagnostics and reloads the original pending operation", async () => {
  commands.submitTeamCreation.mockRejectedValue(new Error("private diagnostic and credentials"));
  commands.pendingTeamCreation
    .mockResolvedValueOnce({ status: "ok", data: null })
    .mockResolvedValue({ status: "ok", data: unknown });
  const { container } = fixture();
  await ready();
  await userEvent.type(screen.getByRole("textbox", { name: "Team name" }), team.name);
  await userEvent.click(screen.getByRole("button", { name: "Create team" }));
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(await screen.findByRole("button", { name: "Retry original creation" })).toBeTruthy();
  expect(container.textContent).not.toContain("private diagnostic");
});

async function openNameEditor() {
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  await userEvent.click(await screen.findByRole("button", { name: "Edit Operations" }));
  return screen.findByRole("textbox", { name: "New team name" });
}

it("captures current settings on explicit Edit and saves only the selected team's exact ETag once", async () => {
  const other = { ...team, id: "0199a653-8392-7355-8b91-70ab85182e3c", name: "Other team", roles: ["member"] };
  commands.teamsPage.mockResolvedValue({ status: "ok", data: { teams: [team, other], nextCursor: null } });
  const { container } = fixture();
  expect(commands.teamSettings).not.toHaveBeenCalled();
  const input = await openNameEditor();
  expect(commands.teamSettings).toHaveBeenCalledExactlyOnceWith(team.id);
  expect(commands.updateTeamName).not.toHaveBeenCalled();
  await userEvent.clear(input);
  await userEvent.type(input, "Platform");
  const save = screen.getByRole("button", { name: "Save team name" });
  await act(async () => {
    save.click();
    save.click();
  });
  await screen.findByText("Team name saved.");
  expect(commands.updateTeamName).toHaveBeenCalledExactlyOnceWith(team.id, '"captured"', "Platform");
  const list = screen.getByRole("list", { name: "Your teams" });
  expect(within(list).getByText("Platform")).toBeTruthy();
  expect(within(list).getByText("Other team")).toBeTruthy();
  expect(commands.teamSettings).toHaveBeenCalledTimes(1);
  expect(commands.prepareTeamCreation).not.toHaveBeenCalled();
  expect(commands.pendingTeamCreation).toHaveBeenCalledTimes(1);
  expect(await violations(container)).toEqual([]);
});

it.each(["settingsConflict", "settingsUnknown", "rejection"] as const)(
  "requires explicit settings refresh and another reviewed Save after %s",
  async (failure) => {
    if (failure === "rejection") commands.updateTeamName.mockRejectedValueOnce(new Error("private network diagnostic"));
    else commands.updateTeamName.mockResolvedValueOnce({ status: "error", error: failure });
    fixture();
    const input = await openNameEditor();
    await userEvent.clear(input);
    await userEvent.type(input, "First edit");
    await userEvent.click(screen.getByRole("button", { name: "Save team name" }));
    const error = await screen.findByRole("alert");
    expect(error.textContent).toContain(failure === "settingsConflict" ? "team changed" : "name may have changed");
    expect(document.body.textContent).not.toContain("private network diagnostic");
    expect(screen.getByRole("button", { name: "Save team name" }).hasAttribute("disabled")).toBe(true);
    expect(commands.updateTeamName).toHaveBeenCalledTimes(1);
    expect(commands.teamSettings).toHaveBeenCalledTimes(1);
    commands.teamSettings.mockResolvedValueOnce({
      status: "ok",
      data: { team: { ...team, name: "Current name" }, etag: '"refreshed"' },
    });
    await userEvent.click(screen.getByRole("button", { name: "Refresh team settings" }));
    const refreshed = await screen.findByRole("textbox", { name: "New team name" });
    expect((refreshed as HTMLInputElement).value).toBe("Current name");
    expect(commands.updateTeamName).toHaveBeenCalledTimes(1);
    await userEvent.clear(refreshed);
    await userEvent.type(refreshed, "Platform");
    await userEvent.click(screen.getByRole("button", { name: "Save team name" }));
    await screen.findByText("Team name saved.");
    expect(commands.updateTeamName.mock.calls).toEqual([
      [team.id, '"captured"', "First edit"],
      [team.id, '"refreshed"', "Platform"],
    ]);
  },
);

it.each(["permissionDenied", "updateScopeRequired", "teamNotFound", "invalidName"] as const)(
  "shows fixed localized name-setting failure %s without retrying or touching creation recovery",
  async (error) => {
    commands.updateTeamName.mockResolvedValue({ status: "error", error });
    commands.pendingTeamCreation.mockResolvedValue({ status: "ok", data: unknown });
    fixture(true, "zh-Hans");
    await waitFor(() => expect(screen.getByRole("button", { name: "刷新团队" }).hasAttribute("disabled")).toBe(false));
    await userEvent.click(screen.getByRole("button", { name: "刷新团队" }));
    await userEvent.click(await screen.findByRole("button", { name: "编辑 Operations" }));
    const input = await screen.findByRole("textbox", { name: "新的团队名称" });
    input.focus();
    await userEvent.keyboard("{Control>}a{/Control}团队名称");
    await userEvent.click(screen.getByRole("button", { name: "保存团队名称" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      error === "permissionDenied"
        ? "无权修改"
        : error === "updateScopeRequired"
          ? "请在上方重新验证此设备"
          : error === "teamNotFound"
            ? "无法供您的账号访问"
            : "缩短团队名称",
    );
    expect(commands.updateTeamName).toHaveBeenCalledTimes(1);
    expect(commands.submitTeamCreation).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "重试原创建请求" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "刷新团队" }).hasAttribute("disabled")).toBe(false);
  },
);

it.each(["read", "save"] as const)("ignores late %s results after the name editor closes", async (phase) => {
  let finish!: (value: unknown) => void;
  const operation = new Promise((resolve) => {
    finish = resolve;
  });
  if (phase === "read") commands.teamSettings.mockReturnValueOnce(operation);
  fixture();
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  await userEvent.click(await screen.findByRole("button", { name: "Edit Operations" }));
  if (phase === "save") {
    await screen.findByRole("textbox", { name: "New team name" });
    commands.updateTeamName.mockReturnValueOnce(operation);
    await userEvent.click(screen.getByRole("button", { name: "Save team name" }));
  }
  await userEvent.click(screen.getByRole("button", { name: "Close name editor" }));
  await act(async () => finish({ status: "ok", data: { team: { ...team, name: "Late name" }, etag: '"late"' } }));
  expect(screen.queryByRole("form", { name: "Team name settings" })).toBeNull();
  expect(screen.queryByText("Team name saved.")).toBeNull();
  expect(screen.queryByText("Late name")).toBeNull();
  expect(within(screen.getByRole("list", { name: "Your teams" })).getByText("Operations")).toBeTruthy();
});

it("focuses the name field from a team's keyboard action and returns focus after close and save", async () => {
  commands.teamsPage.mockResolvedValue({
    status: "ok",
    data: {
      teams: [
        team,
        ...Array.from({ length: 8 }, (_, index) => ({ ...team, id: `other-${index}`, name: `Other team ${index}` })),
      ],
      nextCursor: null,
    },
  });
  fixture();
  await ready();
  await userEvent.click(screen.getByRole("button", { name: "Refresh teams" }));
  const opener = await screen.findByRole("button", { name: "Edit Operations" });
  opener.focus();
  await userEvent.keyboard("{Enter}");
  const input = await screen.findByRole("textbox", { name: "New team name" });
  await waitFor(() => expect(document.activeElement).toBe(input));
  await userEvent.click(screen.getByRole("button", { name: "Close name editor" }));
  await waitFor(() => expect(document.activeElement).toBe(opener));
  await userEvent.keyboard("{Enter}");
  await screen.findByRole("textbox", { name: "New team name" });
  await userEvent.click(screen.getByRole("button", { name: "Save team name" }));
  await screen.findByText("Team name saved.");
  await waitFor(() => expect(document.activeElement).toBe(screen.getByRole("button", { name: "Edit Platform" })));
});
