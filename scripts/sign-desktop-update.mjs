// SPDX-License-Identifier: Apache-2.0
// The release signer sees only the final, tested packages. It never runs them.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, renameSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";

const [version, directory] = process.argv.slice(2);
assert(directory && /^\d+\.\d+\.\d+(?:-rc\.\d+)?$/.test(version), "Expected a desktop version and release directory");
assert(
  process.env.TAURI_SIGNING_PRIVATE_KEY && process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD,
  "Missing signing identity",
);
const windows = `Scoplen-${version}-windows-x64-setup.exe`;
const mac = `Scoplen-${version}-macos-universal.app.tar.gz`;
const base = `https://github.com/scoplen/client/releases/download/v${version}/`;
const cli = fileURLToPath(new URL("../node_modules/@tauri-apps/cli/tauri.js", import.meta.url));
const prepare = fileURLToPath(new URL("./prepare-desktop-update.mjs", import.meta.url));

function run(...args) {
  const result = spawnSync(process.execPath, args, {
    cwd: directory,
    windowsHide: true,
    stdio: "ignore",
    timeout: 90000,
  });
  assert(result.status === 0, "Signing failed. Check the Tauri signing environment and use a fresh release directory.");
}

for (const name of [windows, mac, "latest.json"]) {
  const path = join(directory, name);
  assert(!existsSync(path + ".sig"), "Refusing to replace an existing signature");
  if (name === "latest.json") {
    assert(!existsSync(path), "Refusing to replace an existing manifest");
  } else {
    const info = lstatSync(path);
    assert(info.isFile() && info.size > 0 && info.size <= 256 * 1024 * 1024, "Invalid desktop artifact");
  }
}
for (const name of [windows, mac]) run(cli, "signer", "sign", "--app-version", version, name);
run(
  prepare,
  version,
  "manifest",
  "windows-x86_64",
  windows,
  base + windows,
  "darwin-aarch64",
  mac,
  base + mac,
  "darwin-x86_64",
  mac,
  base + mac,
);
for (const name of ["latest.json", "latest.json.sig"]) {
  renameSync(join(directory, "manifest", name), join(directory, name));
}
rmdirSync(join(directory, "manifest"));
