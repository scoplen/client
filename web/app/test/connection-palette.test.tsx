// SPDX-License-Identifier: Apache-2.0
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { sampleHosts, sampleInventory } from "../src/gallery/sample-inventory";
import { I18nProvider } from "../src/i18n";
import { InventoryContext, type HostDetails } from "../src/inventory/api";
import { ConnectionPalette, type PalettePane } from "../src/inventory/connection-palette";
import { createPaletteActions } from "../src/inventory/palette-actions";
import { QuickConnectForm } from "../src/inventory/quick-connect";

function show(hosts: HostDetails[] = [], panes: PalettePane[] = []) {
  const inventory = sampleInventory(hosts);
  const parse = vi.spyOn(inventory, "parseQuickConnect");
  const lookup = vi.spyOn(inventory, "hosts");
  const review = vi.fn();
  const settings = vi.fn();
  const tunnels = vi.fn();
  const focus = vi.fn();
  const connect = vi.fn();
  const actions = createPaletteActions({
    labels: {
      addHost: "Add host",
      settings: "Settings",
      workspaces: "Workspaces",
      tunnels: "Tunnels",
      importOpenSsh: "Import OpenSSH",
    },
    onSettings: settings,
    onTunnels: tunnels,
    details: { tunnels: "Tunnels", settings: "SSH settings" },
  });
  render(
    <I18nProvider locale="en">
      <InventoryContext.Provider value={inventory}>
        <ConnectionPalette
          panes={panes}
          actions={actions}
          finalFocus={() => false}
          onDismiss={vi.fn()}
          onFocusPane={focus}
          onConnect={connect}
          onReview={review}
          onTunnels={vi.fn()}
        />
      </InventoryContext.Provider>
    </I18nProvider>,
  );
  const field = screen.getByRole("searchbox");
  const search = async (value: string) => {
    fireEvent.change(field, { target: { value } });
    await waitFor(() => expect(screen.queryByText("Searching hosts…")).toBeNull());
  };
  const enter = () => fireEvent.keyDown(field, { key: "Enter" });
  return { field, search, enter, settings, tunnels, focus, connect, parse, lookup, review };
}

it("reviews an SSH URI unchanged and searches only the parsed address", async () => {
  const { search, enter, parse, lookup, review, connect } = show();
  const text = "ssh://ops@[2001:db8::12]:2222";
  const target = { address: "2001:db8::12", username: "ops", port: 2222 };
  parse.mockResolvedValue({ status: "ok", data: target });
  await search(text);
  expect(parse).not.toHaveBeenCalled();
  expect(screen.queryByText(text)).toBeNull();
  enter();
  await waitFor(() => expect(review).toHaveBeenCalledExactlyOnceWith(target));
  expect(parse).toHaveBeenCalledExactlyOnceWith(text);
  expect(lookup).toHaveBeenLastCalledWith({ kind: "all" }, target.address);
  expect(lookup.mock.calls.some(([, value]) => value.includes("://"))).toBe(false);
  expect(connect).not.toHaveBeenCalled();
});

it("blocks credentials before linking a search, typing or pasting", async () => {
  const { field, search, enter, parse, lookup, review, connect } = show();
  await search("Settings");
  lookup.mockClear();
  const text = "ssh://user:placeholder@host:2222";
  expect(fireEvent.paste(field, { clipboardData: { getData: () => text } })).toBe(false);
  expect(screen.getByRole("alert").textContent).toMatch(/Remove passwords/);
  await search(text);
  expect(field).toHaveProperty("value", "");
  enter();
  expect(lookup).not.toHaveBeenCalled();
  expect(parse).not.toHaveBeenCalled();
  expect(review).not.toHaveBeenCalled();
  expect(connect).not.toHaveBeenCalled();
});

it("keeps unsafe text out of the first-host form and reviews only after a fresh entry", async () => {
  const inventory = sampleInventory([]);
  const target = { address: "test.example", username: "ops", port: 2222 };
  const parse = vi.spyOn(inventory, "parseQuickConnect").mockResolvedValue({ status: "ok", data: target });
  const review = vi.fn();
  render(
    <I18nProvider locale="en">
      <InventoryContext.Provider value={inventory}>
        <QuickConnectForm onReview={review} />
      </InventoryContext.Provider>
    </I18nProvider>,
  );
  const field = screen.getByRole("textbox");
  const submit = screen.getByRole("button", { name: "Review connection" });
  for (const value of [
    "ssh://ops:placeholder@host",
    "ssh://ops%3Aplaceholder@host",
    "ops:placeholder@host",
    "ssh://host?cmd=whoami",
    "ssh://host/path",
    "ssh://host\u202e",
  ]) {
    expect(fireEvent.paste(field, { clipboardData: { getData: () => value } })).toBe(false);
    expect(submit).toHaveProperty("disabled", true);
    expect(field).toHaveProperty("value", "");
  }
  expect(parse).not.toHaveBeenCalled();
  const entry = "ops@test.example:2222";
  fireEvent.change(field, { target: { value: entry } });
  expect(review).not.toHaveBeenCalled();
  fireEvent.click(submit);
  await waitFor(() => expect(review).toHaveBeenCalledExactlyOnceWith(target));
  expect(parse).toHaveBeenCalledExactlyOnceWith(entry);
});

it("shows one Tunnels shortcut and selects exact actions before quick connection review", async () => {
  const { search, enter, settings, tunnels, parse } = show();
  const matching = screen.getAllByRole("button", { name: /Tunnels/ });
  expect(matching).toHaveLength(1);
  expect(matching[0]!.textContent).toBe("Tunnels");
  await search("Tunnels");
  enter();
  expect(tunnels).toHaveBeenCalledOnce();
  await search(" settings ");
  enter();
  expect(settings).toHaveBeenCalledOnce();
  expect(parse).not.toHaveBeenCalled();
});

it("keeps a matching connected terminal ahead of an identically named action", async () => {
  const { search, enter, focus, settings, field } = show(
    [],
    [
      {
        id: "pane",
        target: { kind: "personal", profileId: "existing" },
        label: "Settings",
        state: "connected",
        tab: 1,
        pane: 1,
      },
    ],
  );
  fireEvent.keyDown(field, { key: "ArrowDown" });
  enter();
  await search("Settings");
  enter();
  expect(focus).toHaveBeenCalledTimes(2);
  expect(focus).toHaveBeenCalledWith("pane", false);
  expect(settings).not.toHaveBeenCalled();
});

it("uses the saved login ahead of a matching action and hides unrelated actions during review", async () => {
  const host = { ...sampleHosts()[1]!, name: "Settings", address: "settings" };
  const { search, enter, connect, settings } = show([host]);
  await search("Settings");
  enter();
  await waitFor(() => expect(connect).toHaveBeenCalledOnce());
  expect(settings).not.toHaveBeenCalled();
  await search("ssh settings");
  enter();
  await screen.findByRole("button", { name: /Connect.*Settings/ });
  expect(screen.queryByRole("button", { name: /Action.*Settings/ })).toBeNull();
});

it("keeps actions unavailable after rejecting a multiline paste", async () => {
  const { search, enter, settings, field, parse } = show();
  await search("Settings");
  fireEvent.paste(field, { clipboardData: { getData: () => "settings\nextra" } });
  expect(screen.getByRole("alert").textContent).toMatch(/single line/);
  expect(screen.queryByRole("button", { name: /Settings/ })).toBeNull();
  enter();
  expect(settings).not.toHaveBeenCalled();
  expect(parse).not.toHaveBeenCalled();
});
