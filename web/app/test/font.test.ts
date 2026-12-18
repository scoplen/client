// SPDX-License-Identifier: Apache-2.0
// @vitest-environment node
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const read = (path: string) => readFileSync(fileURLToPath(new URL(path, import.meta.url)), "utf8");

describe.each([
  ["scoplen-serif-sc", 600],
  ["scoplen-sans-sc", 400],
  ["scoplen-sans-sc-semibold", 600],
] as const)("Chinese interface font %s", (face, weight) => {
  it("covers every Chinese character in the catalog; run `pnpm fonts` after editing it", () => {
    const manifest = JSON.parse(read(`../../ui/src/fonts/${face}.json`)) as { weight: number; characters: string };
    expect(manifest.weight).toBe(weight);
    const covered = new Set(manifest.characters);
    const missing = [...new Set(read("../src/messages/zh-Hans.ts"))].filter(
      (c) => c.codePointAt(0)! >= 0x2e80 && !covered.has(c),
    );
    expect(missing.join("")).toBe("");
  });
});
