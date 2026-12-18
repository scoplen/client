// SPDX-License-Identifier: Apache-2.0
// Independently check the exact release files with the public key compiled into the app.
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { createHash, createPublicKey, verify } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [version, directory] = process.argv.slice(2);
assert(directory && /^\d+\.\d+\.\d+(?:-rc\.\d+)?$/.test(version), "Expected a desktop version and release directory");
const { updater } = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8")).plugins;
assert(updater.requireSignedVersion === true && updater.pubkey, "A version-bound update verification key is required");

function decode(value) {
  const bytes = Buffer.from(value, "base64");
  assert(bytes.length && bytes.toString("base64") === value, "Invalid base64");
  return bytes;
}

const publicKey = decode(decode(updater.pubkey.trim()).toString("utf8").split(/\r?\n/)[1]);
assert(publicKey.length === 42 && publicKey.subarray(0, 2).toString() === "Ed", "Invalid Minisign public key");
const key = createPublicKey({
  format: "jwk",
  key: { kty: "OKP", crv: "Ed25519", x: publicKey.subarray(10).toString("base64url") },
});

function read(name, limit) {
  const path = join(directory, name);
  const info = lstatSync(path);
  assert(info.isFile() && info.size > 0 && info.size <= limit, `Invalid release file ${name}`);
  return readFileSync(path);
}

function verifyFile(name, bytes) {
  const signature = read(name + ".sig", 8192)
    .toString("utf8")
    .trim();
  const [, encoded, line, global] = decode(signature).toString("utf8").split(/\r?\n/);
  const raw = decode(encoded);
  assert(raw.length === 74 && raw.subarray(0, 2).toString() === "ED", "Expected a prehashed Minisign signature");
  assert(raw.subarray(2, 10).equals(publicKey.subarray(2, 10)), "Signature does not match the desktop key");
  const sig = raw.subarray(10);
  assert(verify(null, createHash("blake2b512").update(bytes).digest(), key, sig), `Invalid signature for ${name}`);

  // Minisign also signs the raw Ed25519 signature followed by the trusted comment.
  const prefix = "trusted comment: ";
  assert(line.startsWith(prefix), "Missing trusted comment");
  const comment = line.slice(prefix.length);
  assert(verify(null, Buffer.concat([sig, Buffer.from(comment)]), key, decode(global)), "Invalid trusted comment");
  const [, file, release, ...extra] = comment.split("\t");
  assert(
    file === "file:" + name && release === "version:" + version && !extra.length,
    "Signed file or version mismatch",
  );
  return signature;
}

const manifest = read("latest.json", 256 * 1024);
verifyFile("latest.json", manifest);
function platform(name) {
  return {
    url: `https://github.com/scoplen/client/releases/download/v${version}/${name}`,
    signature: verifyFile(name, read(name, 256 * 1024 * 1024)),
  };
}
const windows = platform(`Scoplen-${version}-windows-x64-setup.exe`);
const mac = platform(`Scoplen-${version}-macos-universal.app.tar.gz`);
assert.deepEqual(JSON.parse(manifest), {
  version,
  platforms: { "windows-x86_64": windows, "darwin-aarch64": mac, "darwin-x86_64": mac },
});
console.log("Verified version, targets, release URLs and signatures for Windows and universal macOS.");
