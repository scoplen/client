// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempDisposableSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, URL } from "node:url";

test("a disposable Tauri signer produces a version-bound, independently verifiable three-target release", () => {
  const temp = mkdtempDisposableSync(join(tmpdir(), "scoplen-update-"));
  try {
    const version = "0.1.0-rc.7";
    const windows = `Scoplen-${version}-windows-x64-setup.exe`;
    const mac = `Scoplen-${version}-macos-universal.app.tar.gz`;
    const path = (name) => join(temp.path, name);
    const key = path("test.key");
    const password = randomUUID();
    const run = (script, args, env = {}) =>
      spawnSync(process.execPath, [fileURLToPath(new URL(script, import.meta.url)), ...args], {
        cwd: temp.path,
        env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, ...env },
        windowsHide: true,
        stdio: "ignore",
        timeout: 90000,
      }).status;
    assert.equal(
      run("../node_modules/@tauri-apps/cli/tauri.js", ["signer", "generate", "--ci", "-w", key, "-p", password]),
      0,
      "Cannot generate a disposable signing identity",
    );
    mkdirSync(path("src-tauri"));
    const updater = { pubkey: readFileSync(key + ".pub", "utf8").trim(), requireSignedVersion: true };
    writeFileSync(path("src-tauri/tauri.conf.json"), JSON.stringify({ plugins: { updater } }));
    mkdirSync(path("release"));
    const artifact = (name) => join(temp.path, "release", name);
    writeFileSync(artifact(windows), "test Windows bytes");
    writeFileSync(artifact(mac), "test universal Mac bytes");

    const sign = () =>
      run("./sign-desktop-update.mjs", [version, "release"], {
        TAURI_SIGNING_PRIVATE_KEY: readFileSync(key, "utf8").trim(),
        TAURI_SIGNING_PRIVATE_KEY_PASSWORD: password,
      });
    const verify = (release = version) => run("./verify-desktop-update.mjs", [release, "release"]);
    assert.equal(sign(), 0, "Cannot sign test packages");
    assert.equal(verify(), 0, "Valid Tauri signatures were rejected");
    assert.equal(sign(), 1, "Existing signatures were replaced");
    assert.equal(verify("0.1.0-rc.8"), 1, "A version mismatch was accepted");
    for (const name of ["latest.json", windows, mac]) {
      const original = readFileSync(artifact(name));
      writeFileSync(artifact(name), Buffer.concat([original, Buffer.from("\n")]));
      assert.equal(verify(), 1, `Accepted a changed ${name}`);
      writeFileSync(artifact(name), original);
    }
    const signature = artifact("latest.json.sig");
    const original = readFileSync(signature, "utf8");
    const comment = Buffer.from(original, "base64").toString("utf8");
    writeFileSync(signature, Buffer.from(comment.replace("timestamp:", "timestamq:")).toString("base64"));
    assert.equal(verify(), 1, "Accepted a changed trusted comment");
    writeFileSync(signature, original);
    assert.equal(verify(), 0, "The original release should still verify");
    const lines = Buffer.from(updater.pubkey, "base64").toString("utf8").split("\n");
    const otherKey = Buffer.from(lines[1], "base64");
    otherKey[2] ^= 1;
    lines[1] = otherKey.toString("base64");
    updater.pubkey = Buffer.from(lines.join("\n")).toString("base64");
    writeFileSync(path("src-tauri/tauri.conf.json"), JSON.stringify({ plugins: { updater } }));
    assert.equal(verify(), 1, "Accepted signatures with a different public key ID");
  } finally {
    temp.remove();
  }
});
