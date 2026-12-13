// SPDX-License-Identifier: Apache-2.0
import { readAppearance } from "@scoplen/ui";
import { readChoice } from "../src/language";
import { readStored } from "../src/terminal-colors";
import { preferences } from "../src/workspace-preferences";

afterEach(() => localStorage.clear());

it("uses the desktop readers and preserves the custom palette when switching presets", () => {
  preferences({ language: "zh-Hans" });
  preferences({ theme: "paper" });
  preferences({ scheme: "dark" });
  expect(readChoice()).toBe("zh-Hans");
  expect(readAppearance()).toEqual({ theme: "paper", scheme: "dark" });
  const custom = {
    background: "#000000",
    foreground: "#ffffff",
    cursor: "#abc123",
    selection: "#333333",
    ansi: Array(16).fill("#aa3333"),
  };
  preferences({ custom });
  preferences({ terminalScheme: "nord" });
  expect(readStored()).toEqual({ scheme: "nord", custom });
  expect(preferences({ terminalScheme: "custom" })).toMatchObject({ result: { custom } });
});

it("rejects unknown preferences and incomplete palettes without changing storage", () => {
  for (const args of [
    { key: "other" },
    { theme: "other" },
    { language: "en", scheme: "light" },
    { terminalScheme: "custom" },
    { custom: { ansi: [] } },
  ]) {
    expect(preferences(args)).toEqual({ error: "invalidArguments" });
  }
  expect(localStorage.length).toBe(0);
});
