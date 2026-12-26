// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";

// Use the same checkout Cargo resolved for the desktop, even when the developer
// has a separate engine clone. Keep fixture binaries in the client target.
export function engineFixtures({ packages, resolve, target_directory: target }) {
  function dependency(name) {
    const matches = packages.filter((pkg) => pkg.name === name);
    assert.equal(matches.length, 1, `expected one locked ${name} dependency`);
    return matches[0];
  }
  const core = dependency("scoplen-client-core");
  assert(
    /^git\+https:\/\/github\.com\/scoplen\/engine\.git\?rev=([a-f0-9]{40})#\1$/.test(core.source),
    "expected a pinned engine revision",
  );
  const engine = dependency("scoplen-engine");
  for (const pkg of [dependency("scoplen-client-platform"), engine]) {
    assert(pkg.source === core.source, "engine crates must share a revision");
  }
  const runtime = resolve.nodes.find((node) => node.id === engine.id);
  assert(runtime && !runtime.features.includes("standalone"), "the desktop must supply its own Tauri context");
  const preferences = join(dirname(engine.manifest_path), "assets/workspace-preferences.js");
  return { manifest: core.manifest_path, target, preferences };
}

if (import.meta.main) {
  process.stdout.write(JSON.stringify(engineFixtures(JSON.parse(readFileSync(0, "utf8")))));
}
