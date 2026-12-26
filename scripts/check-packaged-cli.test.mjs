// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import test from "node:test";
import { URL } from "node:url";
import { runInNewContext } from "node:vm";
import { engineFixtures } from "./engine-fixtures.mjs";

const source = readFileSync(new URL("./check-packaged-cli.mjs", import.meta.url), "utf8").replace(
  /^import[\s\S]*?;\r?\n/gm,
  "",
);

const revision = "a".repeat(40);
const pinned = `git+https://github.com/scoplen/engine.git?rev=${revision}#${revision}`;
function metadata(target) {
  return {
    target_directory: target,
    resolve: { nodes: [{ id: "scoplen-engine", features: [] }] },
    packages: ["scoplen-client-core", "scoplen-client-platform", "scoplen-engine"].map((name) => ({
      id: name,
      name,
      source: pinned,
      manifest_path: join("engine checkout", name, "Cargo.toml"),
    })),
  };
}

test("fixture requires exactly one pinned engine checkout", () => {
  const graph = metadata("target");
  assert.equal(
    engineFixtures(graph).preferences,
    join("engine checkout", "scoplen-engine", "assets/workspace-preferences.js"),
  );
  const [core, platform] = graph.packages;
  platform.source = pinned.replaceAll(revision, "b".repeat(40));
  assert.throws(() => engineFixtures(graph), /share a revision/);
  platform.source = pinned;
  for (const source of [null, pinned.replace("rev=", "branch="), pinned.replace(revision, "b".repeat(40))]) {
    core.source = source;
    assert.throws(() => engineFixtures(graph), /pinned engine/);
  }
  core.source = pinned;
  graph.packages.push(core);
  assert.throws(() => engineFixtures(graph), /one locked scoplen-client-core/);
});

test("desktop packages must not embed the standalone runtime's Windows resources", () => {
  const graph = metadata("target");
  graph.resolve.nodes[0].features.push("standalone");
  assert.throws(() => engineFixtures(graph), /own Tauri context/);
});

const cases = [
  { name: "cleans successful output" },
  {
    name: "separates temporary Keychain setup failures from helper refusals",
    phase: "fixture",
    fixtureError: [
      "packaged-helper: step=prepare-keychain",
      "packaged-helper: error=keychain-fixture-failed",
      "Private fixture detail",
    ].join("\n"),
    step: "prepare-keychain",
    category: "keychain-fixture-failed",
  },
  {
    name: "reports native keychain interaction separately from a missing key or helper timeout",
    helperError:
      "private system detail\nThe system keychain requires user interaction. Unlock it or authorize this helper in an interactive session.\n",
    category: "keychain-interaction-required",
  },
  {
    name: "reports an outer timeout during native store initialization",
    phase: "fixture",
    fixtureError: "packaged-helper: step=local-data-start",
    step: "local-data-start",
    timedOut: true,
  },
  {
    name: "reports an outer timeout during helper spawn without echoing a private path",
    fixtureError: [
      "packaged-helper: step=spawn-helper",
      "packaged-helper: step=/private/tmp/fixture-store",
      "Private fixture detail",
    ].join("\n"),
    category: "helper-result-unavailable",
    step: "spawn-helper",
    timedOut: true,
  },
  {
    name: "identifies an expired helper subprocess deadline",
    fixtureError: "packaged-helper: step=spawn-helper\npackaged-helper: step=wait-for-helper\nError: Elapsed(())",
    category: "helper-timeout",
    step: "wait-for-helper",
  },
  {
    name: "identifies missing data separately from a missing key",
    helperError: "Existing local data was not found. Check SPL_DATA_DIR or run sssh init for a new Local workspace.",
    category: "store-not-found",
  },
  {
    name: "identifies a workspace version mismatch",
    helperError: "This workspace needs a matching Scoplen version. Check the installed version before retrying.",
    category: "store-version-mismatch",
  },
  {
    name: "keeps workspace recovery instructions out of diagnostics",
    helperError: "The existing local data could not be read. Private fixture detail",
    category: "store-read-failed",
  },
  {
    name: "distinguishes a missing or invisible local key",
    helperError: "The saved local key was not found. Check the selected workspace data directory.",
    category: "key-not-found",
  },
  {
    name: "identifies a data protection Keychain refusal after a successful writer reopen",
    helperError:
      "The data protection Keychain could not authorize this helper to read the saved local key. Use the signed sssh executable that created this workspace.",
    category: "protected-keychain-authorization-failed",
    fixtureError: "packaged-helper: writer=reopened",
    writer: "reopened",
  },
  {
    name: "identifies a login Keychain refusal without echoing unknown writer output",
    helperError:
      "The login Keychain could not authorize this helper to read the saved local key. Run sssh host list for this profile in an interactive Terminal with the original sssh executable.",
    category: "login-keychain-authorization-failed",
    fixtureError: "packaged-helper: writer=private detail",
  },
  {
    name: "keeps other system keystore errors private",
    helperError:
      "private system detail\nThe system keystore could not read the saved local key. Unlock your system keystore and retry from the original user account.",
    category: "keystore-read-failed",
  },
  {
    name: "identifies malformed key material",
    helperError: "The saved local key has an invalid format. Check the workspace backup before replacing any files.",
    category: "malformed-key",
  },
  {
    name: "identifies an encrypted database that cannot be read with its saved key",
    helperError:
      "The encrypted store could not be read with the saved key. Check that SPL_DATA_DIR and the key belong to the same workspace.",
    category: "store-key-rejected",
  },
  {
    name: "reports an unknown helper refusal without echoing it",
    helperError: "unrecognized private child diagnostic",
    fixtureError: 'Error: "actual generated-Include helper failed; private process evidence required"',
    category: "helper-refused",
  },
  {
    name: "separates verification after publication from a helper refusal",
    fixtureError: "packaged-helper: step=wait-for-helper\npackaged-helper: step=check-helper-output",
    helperOutput: "Published 0 compatible Logins in 2 files.\n",
    category: "published-output-check",
    step: "check-helper-output",
  },
  {
    name: "preserves an unconfirmed outcome when the helper output is incomplete",
    helperOutput: "Compatible Logins (0):\n",
    category: "helper-result-unconfirmed",
  },
  { name: "retains failure evidence when the subprocess result is unavailable", category: "helper-result-unavailable" },
];

for (const {
  name,
  phase = "helper",
  fixtureError,
  helperError,
  helperOutput,
  category,
  writer,
  step,
  timedOut,
} of cases) {
  test(`macOS fixture prepares the aliased directory and ${name}`, () => {
    const failed = timedOut || category !== undefined;
    const root = mkdtempSync(join(tmpdir(), "scoplen-package-runner-test-"));
    const packageRoot = join(root, "package");
    const helper = join(packageRoot, "release/bundle/macos/Scoplen.app/Contents/MacOS/sssh");
    let scratch;
    let generated = false;
    try {
      mkdirSync(join(helper, ".."), { recursive: true });
      writeFileSync(helper, "disposable helper stand-in");
      const invoke = () =>
        runInNewContext(source, {
          assert,
          process: { platform: "darwin", env: {} },
          console: { log() {}, error() {} },
          engineFixtures,
          existsSync,
          mkdirSync,
          mkdtempSync(prefix) {
            scratch = mkdtempSync(prefix);
            return scratch;
          },
          readdirSync,
          readFileSync,
          rmSync,
          writeFileSync,
          tmpdir: () => root,
          join,
          spawnSync(executable, args) {
            const ok = (stdout = "") => ({ status: 0, stdout, stderr: "" });
            if (executable === "cargo" && args[0] === "metadata") {
              assert.ok(args.includes("--locked") && !args.includes("--no-deps"));
              return ok(JSON.stringify(metadata(packageRoot)));
            }
            if (executable === "cargo" && args[0] === "build") {
              assert.ok(args.includes("--locked") && args.includes("--release"));
              assert.equal(args[args.indexOf("--manifest-path") + 1], metadata(packageRoot).packages[0].manifest_path);
              assert.equal(args[args.indexOf("--target-dir") + 1], packageRoot);
              assert.equal(args[args.indexOf("--example") + 1], "openssh_export_smoke");
              return ok();
            }
            if (executable === helper && args[0] === "--help") return ok("config");
            if (executable === helper && args[0] === "--version") return ok("sssh test");
            if (args[0] === "--packaged-helper") {
              assert.equal(args[1], helper);
              assert.equal(args[2], `${join(scratch, "data")}/.`);
              generated = true;
              // Unix mkdir(data/.) cannot create a missing data component.
              if (!existsSync(args[2])) {
                return {
                  status: 1,
                  stdout: "",
                  stderr:
                    "packaged-helper: phase=fixture\npackaged-helper: step=create-directory\npackaged-helper: error=io-not-found\n",
                };
              }
              if (failed) {
                if (helperError !== undefined || helperOutput !== undefined) {
                  writeFileSync(join(scratch, "packaged-helper-helper.stderr"), helperError ?? "");
                  writeFileSync(join(scratch, "packaged-helper-helper.stdout"), helperOutput ?? "");
                }
                return {
                  status: timedOut ? null : 1,
                  error: timedOut ? { code: "ETIMEDOUT" } : undefined,
                  stdout: "",
                  stderr: `packaged-helper: phase=${phase}\n${fixtureError ?? "private fixture diagnostic"}\n`,
                };
              }
              return ok();
            }
            assert.fail("unexpected subprocess in packaged helper runner");
          },
        });
      if (failed)
        assert.throws(invoke, {
          message: `generate failed (${timedOut ? "timeout" : "exit=1"}, phase=${phase}${step ? `, step=${step}` : ""}${category ? `, category=${category}` : ""}${writer ? `, writer=${writer}` : ""})`,
        });
      else assert.doesNotThrow(invoke);
      assert.equal(generated, true);
      assert.equal(existsSync(scratch), failed);
      if (failed) assert.ok(existsSync(join(scratch, "generate.stderr")));
    } finally {
      const owned = relative(resolve(tmpdir()), root);
      assert.ok(owned.startsWith("scoplen-package-runner-test-") && !isAbsolute(owned));
      rmSync(root, { recursive: true });
    }
  });
}
