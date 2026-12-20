// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from "vitest";
import { createPaletteActions } from "../src/inventory/palette-actions";

describe("createPaletteActions", () => {
  const labels = {
    addHost: "Add host",
    settings: "Settings",
    workspaces: "Workspaces",
    tunnels: "Tunnels",
    importOpenSsh: "Import OpenSSH",
  };

  it("keeps the declared order and invokes the matching callbacks", () => {
    const calls: string[] = [];
    const actions = createPaletteActions({
      labels,
      onAddHost: () => calls.push("add"),
      onSettings: () => calls.push("settings"),
      onWorkspaces: () => calls.push("workspaces"),
      onTunnels: () => calls.push("tunnels"),
      onImportOpenSsh: () => calls.push("import"),
    });

    expect(actions.map((action) => action.id)).toEqual([
      "action:addHost",
      "action:settings",
      "action:workspaces",
      "action:tunnels",
      "action:importOpenSsh",
    ]);
    actions.forEach((action) => action.run());
    expect(calls).toEqual(["add", "settings", "workspaces", "tunnels", "import"]);
  });

  it("omits actions that are unavailable", () => {
    const run = vi.fn();
    const actions = createPaletteActions({ labels, onSettings: run });
    expect(actions).toHaveLength(1);
    expect(actions[0]).toMatchObject({ id: "action:settings", label: "Settings" });
  });

  it("keeps optional detail text without changing action identity", () => {
    const actions = createPaletteActions({
      labels,
      details: { tunnels: "Manage saved forwards" },
      onTunnels: () => undefined,
    });
    expect(actions).toEqual([
      expect.objectContaining({ id: "action:tunnels", label: "Tunnels", detail: "Manage saved forwards" }),
    ]);
  });
});
