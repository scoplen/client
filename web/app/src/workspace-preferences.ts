// SPDX-License-Identifier: Apache-2.0
import { appearanceStorageKey, readAppearance, themes } from "@scoplen/ui";
import { languageChoices, languageStorageKey, readChoice } from "./language";
import { isColors, readStored, terminalSchemes, terminalStorageKey } from "./terminal-colors";

const schemes = ["system", "light", "dark"];

// Only the private CLI page installs this adapter. Never accept a storage key.
export function preferences(args: Record<string, unknown>) {
  const invalid = { error: "invalidArguments" };
  try {
    const entries = Object.entries(args);
    if (entries.length > 1) return invalid;
    for (const [key, value] of entries) {
      if (key === "language" && languageChoices.some((choice) => choice === value)) {
        localStorage.setItem(languageStorageKey, String(value));
      } else if (
        (key === "theme" && themes.some(({ id }) => id === value)) ||
        (key === "scheme" && typeof value === "string" && schemes.includes(value))
      ) {
        localStorage.setItem(appearanceStorageKey, JSON.stringify({ ...readAppearance(), [key]: value }));
      } else if (
        key === "terminalScheme" &&
        (terminalSchemes.some((id) => id === value) || (value === "custom" && readStored().custom))
      ) {
        localStorage.setItem(terminalStorageKey, JSON.stringify({ ...readStored(), scheme: value }));
      } else if (key === "custom" && isColors(value) && Object.keys(value).length === 5) {
        localStorage.setItem(terminalStorageKey, JSON.stringify({ scheme: "custom", custom: value }));
      } else {
        return invalid;
      }
    }
    const terminal = readStored();
    return {
      result: {
        language: readChoice(),
        ...readAppearance(),
        terminalScheme: terminal.scheme,
        custom: terminal.custom,
        choices: { language: languageChoices, theme: themes, scheme: schemes, terminalScheme: terminalSchemes },
      },
    };
  } catch {
    return { error: "storageUnavailable" };
  }
}

Object.defineProperty(window, "scoplenPreferences", { value: preferences });
