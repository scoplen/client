// SPDX-License-Identifier: Apache-2.0
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { sampleHosts, sampleInventory } from "../src/gallery/sample-inventory";
import { I18nProvider } from "../src/i18n";
import { InventoryContext, type HostDetails } from "../src/inventory/api";
import { ConnectionPalette, type PalettePane } from "../src/inventory/connection-palette";
import { createPaletteActions } from "../src/inventory/palette-actions";

function show(hosts: HostDetails[] = [], panes: PalettePane[] = []) {
  const inventory = sampleInventory(hosts);
  const parse = vi.spyOn(inventory, "parseQuickConnect");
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
          onReview={vi.fn()}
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
  return { field, search, enter, settings, tunnels, focus, connect, parse };
}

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
