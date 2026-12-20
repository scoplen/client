// SPDX-License-Identifier: Apache-2.0
import type { LucideIcon } from "lucide-react";
import { FileInput, FolderKanban, Plus, Route, Settings } from "lucide-react";

/** A keyboard-selectable command that can be rendered by ConnectionPalette. */
export interface PaletteAction {
  id: string;
  label: string;
  detail?: string;
  icon: LucideIcon;
  run: () => void;
}

/**
 * Actions are deliberately kept separate from inventory search results. This
 * makes the palette useful even when the inventory is empty and keeps action
 * availability in the caller, where permissions and feature flags are known.
 */
export interface PaletteActionInput {
  labels: {
    addHost: string;
    settings: string;
    workspaces: string;
    tunnels: string;
    importOpenSsh: string;
  };
  details?: Partial<Record<keyof PaletteActionInput["labels"], string>>;
  onAddHost?: () => void;
  onSettings?: () => void;
  onWorkspaces?: () => void;
  onTunnels?: () => void;
  onImportOpenSsh?: () => void;
}

/**
 * Builds the small set of app actions shown by the command palette.
 *
 * The function has no UI or inventory dependencies. Undefined callbacks omit
 * actions, so callers can hide operations that are unavailable in the current
 * profile or server capability set.
 */
export function createPaletteActions(input: PaletteActionInput): PaletteAction[] {
  const actions: PaletteAction[] = [];
  const add = (id: keyof PaletteActionInput["labels"], icon: LucideIcon, run: (() => void) | undefined) => {
    if (!run) return;
    actions.push({ id: `action:${id}`, label: input.labels[id], detail: input.details?.[id], icon, run });
  };
  add("addHost", Plus, input.onAddHost);
  add("settings", Settings, input.onSettings);
  add("workspaces", FolderKanban, input.onWorkspaces);
  add("tunnels", Route, input.onTunnels);
  add("importOpenSsh", FileInput, input.onImportOpenSsh);
  return actions;
}
