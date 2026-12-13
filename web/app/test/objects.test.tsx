// SPDX-License-Identifier: Apache-2.0
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { selectOption } from "./select-option";
import { sampleHosts, sampleInventory } from "../src/gallery/sample-inventory";
import { I18nProvider } from "../src/i18n";
import { InventoryContext, type InventoryApi, type RouteInput } from "../src/inventory/api";
import { InventoryObjects, type ObjectSection } from "../src/inventory/objects";
import { violations } from "../../ui/test/axe";

function show(api: InventoryApi, section: ObjectSection = "logins", locale: "en" | "zh-Hans" = "en") {
  return render(
    <I18nProvider locale={locale}>
      <InventoryContext.Provider value={api}>
        <InventoryObjects section={section} onBack={() => undefined} />
      </InventoryContext.Provider>
    </I18nProvider>,
  );
}

describe("independent inventory objects", () => {
  it.each(["en", "zh-Hans"] as const)(
    "reports unavailable security keys without exposing platform details in %s",
    async (locale) => {
      const api = sampleInventory(sampleHosts());
      const create = vi.spyOn(api, "createCredential").mockResolvedValue({
        status: "error",
        error: { kind: "platformCredential", reference: "internal provider details" },
      });
      show(api, "keys", locale);
      const english = locale === "en";
      await screen.findByText("laptop");
      await userEvent.click(screen.getByRole("button", { name: english ? "Add key" : "添加密钥" }));
      const dialog = within(await screen.findByRole("dialog"));
      await userEvent.type(dialog.getByLabelText(english ? "Public key" : "公钥"), "fixture-public");
      await selectOption(dialog.getByLabelText(english ? "Kind" : "类型"), english ? "Security key" : "安全密钥");
      expect(dialog.queryByText(/platform keystore|平台密钥库/)).toBeNull();
      await userEvent.click(dialog.getByRole("button", { name: english ? "Save changes" : "保存修改" }));
      expect(create).toHaveBeenCalledWith(
        expect.objectContaining({
          kind: "securityKey",
          secret: null,
          deviceSecret: null,
          publicKey: null,
          provider: {},
          certificateScope: null,
        }),
      );
      expect((await dialog.findByRole("alert")).textContent).toMatch(
        english ? /Security keys are unavailable/ : /不支持安全密钥/,
      );
      expect(dialog.queryByText(/internal provider details/)).toBeNull();
      await selectOption(dialog.getByLabelText(english ? "Kind" : "类型"), english ? "Device-bound key" : "设备密钥");
      expect(dialog.queryByRole("alert")).toBeNull();
      expect(dialog.getByText(/platform keystore|平台密钥库/)).toBeTruthy();
    },
  );

  it("discards incompatible drafts when changing a credential kind or storage", async () => {
    const api = sampleInventory(sampleHosts());
    const create = vi.spyOn(api, "createCredential");
    show(api, "keys");
    await screen.findByText("laptop");
    await userEvent.click(screen.getByRole("button", { name: "Add key" }));
    const dialog = within(await screen.findByRole("dialog"));
    const kind = dialog.getByLabelText("Kind");
    await userEvent.type(dialog.getByLabelText("Secret material"), "unused");
    await selectOption(kind, "Password");
    expect(dialog.getByLabelText("Secret material")).toHaveProperty("value", "");
    await userEvent.type(dialog.getByLabelText("Secret material"), "shared");
    await selectOption(dialog.getByLabelText("Storage"), "This device only");
    await userEvent.type(dialog.getByLabelText("Device-only material"), "local");
    await selectOption(dialog.getByLabelText("Storage"), "Shared encrypted material");
    expect(dialog.getByLabelText("Secret material")).toHaveProperty("value", "");
    await selectOption(kind, "External provider");
    await userEvent.type(dialog.getByLabelText("Provider details"), "name=provider");
    await selectOption(kind, "Certificate");
    await userEvent.type(dialog.getByLabelText("Organization scope"), "previous");
    await selectOption(kind, "SSH agent");
    await userEvent.click(dialog.getByRole("button", { name: "Save changes" }));
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "agent",
        binding: "none",
        secret: null,
        deviceSecret: null,
        publicKey: null,
        provider: {},
        certificateScope: null,
      }),
    );
  });

  it("keeps an unconfirmed credential save closed to retries and clears write-only text", async () => {
    const api = sampleInventory(sampleHosts());
    const create = vi.spyOn(api, "createCredential").mockRejectedValue(new Error("private failure"));
    show(api, "keys");
    await screen.findByText("laptop");
    await userEvent.click(screen.getByRole("button", { name: "Add key" }));
    const dialog = within(await screen.findByRole("dialog"));
    const secret = dialog.getByLabelText("Secret material");
    await userEvent.type(secret, "fixture");
    const save = dialog.getByRole("button", { name: "Save changes" });
    await userEvent.click(save);
    expect((await dialog.findByRole("alert")).textContent).toContain("Save could not be confirmed");
    expect(dialog.queryByText(/private failure/)).toBeNull();
    expect(secret).toHaveProperty("value", "");
    expect(save).toHaveProperty("disabled", true);
    await userEvent.click(save);
    expect(create).toHaveBeenCalledOnce();
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("clears hidden credential fields when changing to secretless Interactive", async () => {
    const api = sampleInventory(sampleHosts());
    const create = vi.spyOn(api, "createCredential");
    show(api, "keys");
    await screen.findByText("laptop");
    await userEvent.click(screen.getByRole("button", { name: "Add key" }));
    const dialog = await screen.findByRole("dialog", { name: "New key" });
    await userEvent.type(within(dialog).getByLabelText("Secret material"), "discard-secret");
    await userEvent.type(within(dialog).getByLabelText("Public key"), "discard-public-key");
    await selectOption(within(dialog).getByLabelText("Kind"), "Interactive (OTP/PAM)");
    expect(within(dialog).queryByLabelText("Secret material")).toBeNull();
    expect(within(dialog).queryByLabelText("Public key")).toBeNull();
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    expect(create).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "keyboardInteractive",
        binding: "none",
        secret: null,
        deviceSecret: null,
        publicKey: null,
        provider: {},
        certificateScope: null,
      }),
    );
  });
  it("lists access profiles and keeps the screen accessible", async () => {
    const { container } = show(sampleInventory(sampleHosts()));
    expect((await screen.findAllByText("deploy@prod-api-01")).length).toBeGreaterThan(0);
    expect(screen.getByRole("tab", { name: "Keys" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Routes" })).toBeTruthy();
    expect(await violations(container)).toEqual([]);
  });

  it("shows empty and failed states for each independent object list", async () => {
    const api = sampleInventory([]);
    api.accessProfiles = async () => ({ status: "ok", data: [] });
    api.credentials = async () => ({ status: "ok", data: [] });
    api.routes = async () => ({ status: "ok", data: [] });
    const { unmount } = show(api);
    expect(await screen.findByText("No saved logins yet. Add one when a host needs another account.")).toBeTruthy();
    unmount();

    const failed = sampleInventory(sampleHosts());
    failed.credentials = async () => ({
      status: "error",
      error: { kind: "failed", reference: "credential store unavailable" },
    });
    show(failed, "keys");
    expect((await screen.findByRole("alert")).textContent).toContain("credential store unavailable");
  });

  it("writes credential secrets without putting them in the rendered DTO", async () => {
    const api = sampleInventory(sampleHosts());
    show(api, "keys");
    expect(await screen.findByText("laptop")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Add key" }));
    const dialog = await screen.findByRole("dialog", { name: "New key" });
    await userEvent.type(within(dialog).getByLabelText("Name"), "one-time deploy");
    await userEvent.type(within(dialog).getByLabelText("Secret material"), "never-render-this-secret");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("one-time deploy")).toBeTruthy();
    expect(screen.queryByText("never-render-this-secret")).toBeNull();
    expect(screen.getAllByText(/Secret stored/).length).toBeGreaterThan(0);
  });

  it("offers unresolved device-key binding without a pasteable secret field", async () => {
    const api = sampleInventory(sampleHosts());
    show(api, "keys");
    await screen.findByText("laptop");
    await userEvent.click(screen.getByRole("button", { name: "Add key" }));
    const dialog = await screen.findByRole("dialog", { name: "New key" });
    await selectOption(within(dialog).getByLabelText("Kind"), "Device-bound key");

    const binding = within(dialog).getByLabelText("Storage");
    await userEvent.click(binding);
    const storage = await screen.findByRole("listbox");
    expect(within(storage).getByRole("option", { name: "This device only" })).toBeTruthy();
    expect(within(storage).getByRole("option", { name: "Resolved at connect time" })).toBeTruthy();
    expect(within(dialog).queryByLabelText("Device-only material")).toBeNull();
    await userEvent.click(within(storage).getByRole("option", { name: "Resolved at connect time" }));
    await userEvent.type(within(dialog).getByLabelText("Name"), "platform key");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("platform key")).toBeTruthy();
  });

  it("keeps an in-use route and managed routes read-only", async () => {
    const api = sampleInventory(sampleHosts());
    show(api, "routes");
    expect(await screen.findByText("prod-jump")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Delete prod-jump" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete prod-jump?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete prod-jump" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain("Remove the references");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.getByText("staging-net")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Edit staging-net" }).hasAttribute("disabled")).toBe(true);
    expect(screen.getByRole("button", { name: "Delete staging-net" }).hasAttribute("disabled")).toBe(true);
  });

  it("edits a proxy username with only password credentials and clears the pair", async () => {
    const api = sampleInventory(sampleHosts());
    const routes = api.routes;
    const create = api.createRoute;
    const update = api.updateRoute;
    const created: RouteInput[] = [];
    const updated: RouteInput[] = [];
    let holdReload = false;
    let releaseReload!: () => void;
    const reload = new Promise<void>((resolve) => {
      releaseReload = resolve;
    });
    api.routes = async () => {
      const result = await routes();
      if (holdReload) await reload;
      return result;
    };
    api.createRoute = (input) => {
      created.push(input);
      return create(input);
    };
    api.updateRoute = (id, input) => {
      updated.push(input);
      return update(id, input);
    };
    show(api, "routes");
    await screen.findByText("prod-jump");
    await userEvent.click(screen.getByRole("button", { name: "Add route" }));
    const dialog = await screen.findByRole("dialog", { name: "New route" });
    await userEvent.type(within(dialog).getByLabelText("Name"), "office proxy");
    await selectOption(within(dialog).getByLabelText("Kind"), "HTTP CONNECT proxy");
    await userEvent.type(within(dialog).getByLabelText("Proxy endpoint"), "proxy.example:8080");
    const credential = within(dialog).getByLabelText("Proxy credential");
    await userEvent.click(credential);
    const passwords = await screen.findByRole("listbox");
    expect(
      within(passwords)
        .getAllByRole("option")
        .map((option) => option.textContent),
    ).toEqual(["No proxy credential", "Password"]);
    await userEvent.click(within(passwords).getByRole("option", { name: "Password" }));
    expect(within(dialog).getByText(/plain TCP/)).toBeTruthy();
    await userEvent.type(within(dialog).getByLabelText("Proxy username"), "proxy-user");
    expect(await violations(dialog)).toEqual([]);
    holdReload = true;
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(created).toHaveLength(1));
    expect(created[0]?.definition).toEqual({
      kind: "httpConnect",
      proxy: "proxy.example:8080",
      credential: "c-nas",
      username: "proxy-user",
    });
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "New route" })).toBeNull());
    expect(screen.queryByRole("button", { name: "Edit office proxy" })).toBeNull();
    releaseReload();
    await userEvent.click(await screen.findByRole("button", { name: "Edit office proxy" }));
    const edit = await screen.findByRole("dialog", { name: "Edit office proxy" });
    expect((within(edit).getByLabelText("Proxy username") as HTMLInputElement).value).toBe("proxy-user");
    await selectOption(within(edit).getByLabelText("Proxy credential"), "No proxy credential");
    expect(within(edit).queryByLabelText("Proxy username")).toBeNull();
    await userEvent.click(within(edit).getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(updated).toHaveLength(1));
    expect(updated[0]?.definition).toEqual({
      kind: "httpConnect",
      proxy: "proxy.example:8080",
      credential: null,
      username: null,
    });
  });

  it("presents orphaned logins with restore and delete actions", async () => {
    const api = sampleInventory(sampleHosts());
    const accessProfiles = api.accessProfiles;
    let holdReload = false;
    let releaseReload!: () => void;
    const reload = new Promise<void>((resolve) => {
      releaseReload = resolve;
    });
    api.accessProfiles = async () => {
      const result = await accessProfiles();
      if (holdReload) await reload;
      return result;
    };
    await api.deleteHost("h-api-1");
    show(api, "logins");
    expect(await screen.findByRole("heading", { name: "Orphaned items" })).toBeTruthy();
    expect(screen.getAllByText(/Host no longer available/).length).toBeGreaterThan(0);
    const restore = screen.getAllByRole("button", { name: "Restore reference" })[0]!;
    holdReload = true;
    await userEvent.click(restore);
    expect(await screen.findByText("Referenced object restored")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Orphaned items" })).toBeTruthy();
    releaseReload();
    await waitFor(() => expect(screen.queryByRole("heading", { name: "Orphaned items" })).toBeNull());
    expect((await screen.findAllByText("deploy@prod-api-01")).length).toBeGreaterThan(0);
  });

  it("edits the tunnels attached to a login and preserves the selection", async () => {
    const api = sampleInventory(sampleHosts());
    show(api, "logins");
    expect((await screen.findAllByText("dba@prod-db-01")).length).toBeGreaterThan(0);
    await userEvent.click(screen.getByRole("button", { name: "Edit dba@prod-db-01" }));
    const dialog = await screen.findByRole("dialog", { name: "Edit dba" });
    const postgres = within(dialog).getByRole("checkbox", { name: /postgres-prod/ });
    const socks = within(dialog).getByRole("checkbox", { name: /staging-socks/ });
    expect((postgres as HTMLInputElement).checked).toBe(true);
    expect((socks as HTMLInputElement).checked).toBe(false);
    await userEvent.click(postgres);
    await userEvent.click(socks);
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await userEvent.click(screen.getByRole("button", { name: "Edit dba@prod-db-01" }));
    const reopened = await screen.findByRole("dialog", { name: "Edit dba" });
    expect((within(reopened).getByRole("checkbox", { name: /postgres-prod/ }) as HTMLInputElement).checked).toBe(false);
    expect((within(reopened).getByRole("checkbox", { name: /staging-socks/ }) as HTMLInputElement).checked).toBe(true);
  });

  it("requires an explicit Agent identity and preserves saved forwarding consent", async () => {
    const api = sampleInventory(sampleHosts());
    await api.createCredential({
      name: "Selected Agent",
      kind: "agent",
      binding: "none",
      publicKey: "public test identity",
      secret: null,
      deviceSecret: null,
      provider: {},
      certificateScope: null,
    });
    const save = vi.spyOn(api, "updateAccessProfile");
    show(api, "logins");
    await screen.findAllByText("dba@prod-db-01");
    await userEvent.click(screen.getByRole("button", { name: "Edit dba@prod-db-01" }));
    const dialog = await screen.findByRole("dialog", { name: "Edit dba" });
    const forwarding = within(dialog).getByRole("checkbox", { name: "Allow agent forwarding" }) as HTMLInputElement;
    expect(forwarding.checked).toBe(false);
    expect(forwarding.disabled).toBe(true);
    expect(within(dialog).getByText(/Select an Agent credential with its public key/)).toBeTruthy();
    await selectOption(within(dialog).getByLabelText("Credential"), "Selected Agent");
    expect(forwarding.disabled).toBe(false);
    expect(forwarding.checked).toBe(false);
    expect(within(dialog).getByText(/This remote host can request signatures/)).toBeTruthy();
    await userEvent.click(forwarding);
    expect(await violations(dialog)).toEqual([]);
    await userEvent.click(within(dialog).getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(save).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({ agentForwarding: true }));
    await userEvent.click(screen.getByRole("button", { name: "Edit dba@prod-db-01" }));
    const reopened = await screen.findByRole("dialog", { name: "Edit dba" });
    const retained = within(reopened).getByRole("checkbox", { name: "Allow agent forwarding" }) as HTMLInputElement;
    expect(retained.checked).toBe(true);
    await selectOption(within(reopened).getByLabelText("Credential"), "Any usable credential on this device");
    expect(retained.checked).toBe(true);
    expect(within(reopened).getByRole("button", { name: "Save changes" }).hasAttribute("disabled")).toBe(true);
    await userEvent.click(retained);
    expect(within(reopened).getByRole("button", { name: "Save changes" }).hasAttribute("disabled")).toBe(false);
  });

  it("keeps profile editing blocked when tunnel inventory cannot be loaded", async () => {
    const api = sampleInventory(sampleHosts());
    api.forwards = async () => ({
      status: "error",
      error: { kind: "failed", reference: "forward store unavailable" },
    });
    show(api, "logins");
    expect((await screen.findAllByText("dba@prod-db-01")).length).toBeGreaterThan(0);
    await userEvent.click(screen.getByRole("button", { name: "Edit dba@prod-db-01" }));
    const dialog = await screen.findByRole("dialog", { name: "Edit dba" });
    expect((await within(dialog).findByRole("alert")).textContent).toContain("forward store unavailable");
    expect(within(dialog).getByRole("button", { name: "Save changes" }).hasAttribute("disabled")).toBe(true);
  });
});
