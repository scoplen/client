// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { readAppearance } from "@scoplen/ui";
import { readChoice } from "../src/language";
import { readStored } from "../src/terminal-colors";
import { preferences } from "../src/workspace-preferences";

afterEach(() => localStorage.clear());

const engineScript = process.env.SCOPLEN_ENGINE_PREFERENCES;
if (engineScript) {
  it("shares device choices and storage with the standalone CLI from the pinned Engine", () => {
    const engineWindow = {} as { scoplenPreferences: typeof preferences };
    runInNewContext(readFileSync(engineScript, "utf8"), { window: engineWindow, localStorage });
    const standalone = engineWindow.scoplenPreferences;
    expect(standalone({})).toEqual(preferences({}));
    for (const update of [
      { language: "zh-Hans" },
      { theme: "sakura" },
      { scheme: "dark" },
      { terminalScheme: "nord" },
    ]) {
      expect(standalone(update)).toEqual(preferences({}));
    }
    for (const update of [{ language: "en" }, { theme: "midnight" }, { terminalScheme: "oneDark" }]) {
      expect(preferences(update)).toEqual(standalone({}));
    }
    expect(standalone({ language: "en", scheme: "light" })).toEqual({ error: "invalidArguments" });
    expect(standalone({})).toEqual(preferences({}));
  });
}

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
