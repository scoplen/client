// SPDX-License-Identifier: Apache-2.0
// Assemble previously signed Tauri build artifacts without publishing a release.
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";

const [version, directory, ...entries] = process.argv.slice(2);
assert(
  version && directory && entries.length > 0 && entries.length % 3 === 0,
  "Usage: node scripts/prepare-desktop-update.mjs VERSION NEW_DIR TARGET ARTIFACT HTTPS_URL [TARGET ARTIFACT HTTPS_URL ...]",
);
assert(/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(version), "Use a release version without a leading v");
const platforms = {};
for (let i = 0; i < entries.length; i += 3) {
  const [target, artifact, url] = entries.slice(i, i + 3);
  assert(/^(windows|darwin)-(x86_64|aarch64)$/.test(target), "Unsupported update target");
  assert(!platforms[target], "Duplicate update target");
  const address = new URL(url);
  assert(
    address.protocol === "https:" && !address.username && !address.password && !address.search && !address.hash,
    "Use a public HTTPS package URL",
  );
  const suffix = target.startsWith("windows-") ? ".exe" : ".app.tar.gz";
  assert(artifact.endsWith(suffix) && address.pathname.endsWith(suffix), "Wrong artifact type");
  const info = statSync(artifact);
  assert(info.isFile() && info.size > 0 && info.size <= 256 * 1024 * 1024, "Unsupported package size");
  const signature = readFileSync(artifact + ".sig", "utf8").trim();
  const comment = Buffer.from(signature, "base64").toString("utf8").split(/\r?\n/)[2];
  // Detect packaging mistakes early. The client verifies both signatures cryptographically.
  assert(comment?.split("\t").includes("version:" + version), "Package signature version mismatch");
  platforms[target] = { url: address.href, signature };
}
const bytes = JSON.stringify({ version, platforms }, null, 2) + "\n";
assert(Buffer.byteLength(bytes) <= 256 * 1024, "Update manifest exceeds the client limit");
mkdirSync(directory, { mode: 0o700 });
const file = join(directory, "latest.json");
writeFileSync(file, bytes, { flag: "wx" });
const cli = fileURLToPath(new URL("../node_modules/@tauri-apps/cli/tauri.js", import.meta.url));
const result = spawnSync(process.execPath, [cli, "signer", "sign", "--app-version", version, file], {
  windowsHide: true,
  stdio: "ignore",
  timeout: 60000,
});
assert(
  result.status === 0,
  "Manifest signing failed. Check the Tauri signing environment and use a fresh output folder.",
);
assert(statSync(file + ".sig").size > 0, "Missing update manifest signature");
console.log("Created latest.json and latest.json.sig. No files were published.");
