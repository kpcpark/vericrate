import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ANTI_BLOAT_LIMITS,
  EXPECTED_GIT_EMAIL,
  LEGACY_LARGE_SOURCE_CEILINGS,
  evaluateToolUse,
  readReleaseVersions,
} from "../.agents/scripts/vericrate_guard.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const guardScriptPath = path.join(repoRoot, ".agents", "scripts", "vericrate_guard.mjs");

function makeTempDir(prefix = "vericrate-guard-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeReleaseManifests(rootDir, version = "0.2.3", overrides = {}) {
  const v = (key) => overrides[key] ?? version;
  const write = (rel, content) => {
    const full = path.join(rootDir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content, "utf8");
  };

  write(
    "packages/cli/pyproject.toml",
    `[project]\nname = "vericrate"\nversion = "${v("pyproject")}"\n`
  );
  write(
    "packages/cli/vericrate_cli/__init__.py",
    `__version__ = "${v("init")}"\n`
  );
  write(
    "packages/cli/package.json",
    JSON.stringify({ name: "vericrate", version: v("cliPkg") }, null, 2)
  );
  write(
    "packages/mcp/package.json",
    JSON.stringify({ name: "@vericrate/mcp", version: v("mcpPkg") }, null, 2)
  );
  write(
    "packages/mcp/server.mjs",
    `export const SERVER_INFO = {\n  name: "vericrate-mcp",\n  version: "${v("mcpServer")}",\n};\n`
  );
  write(
    "server.json",
    JSON.stringify(
      {
        name: "io.github.kpcpark/vericrate",
        version: v("serverRoot"),
        packages: [{ identifier: "@vericrate/mcp", version: v("serverPkg") }],
      },
      null,
      2
    )
  );
}

function runGuardHookCli(stdinString) {
  const res = spawnSync(process.execPath, [guardScriptPath], {
    input: stdinString,
    encoding: "utf8",
    cwd: path.join(repoRoot, ".agents"),
  });
  return res;
}

// ---------------------------------------------------------------------------
// 1. Antigravity PreToolUse IPC Contract & Fail-Closed Stdin Handling
// ---------------------------------------------------------------------------
test("CLI IPC contract returns camelCase JSON and exits 0 cleanly", () => {
  const tmp = makeTempDir();
  try {
    const payload = {
      conversationId: "conv-1",
      workspacePaths: [tmp],
      cwd: tmp,
      hookEventName: "PreToolUse",
      toolCall: {
        id: "call-1",
        name: "write_file",
        args: {
          Path: path.join(tmp, "README.md"),
          Content: "# Clean Public Doc\n",
        },
      },
    };
    const res = runGuardHookCli(JSON.stringify(payload));
    assert.equal(res.status, 0);
    const out = JSON.parse(res.stdout.trim());
    assert.deepEqual(out, { decision: "allow" });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI IPC fails closed with exit 0 on malformed stdin JSON", () => {
  const res = runGuardHookCli("{not-valid-json");
  assert.equal(res.status, 0);
  const out = JSON.parse(res.stdout.trim());
  assert.equal(out.decision, "deny");
  assert.match(out.reason, /vericrate-guard/);
});

// ---------------------------------------------------------------------------
// 2. Rule (a): Sensitive Files & Raw Live Credentials (Current + Legacy Schemas)
// ---------------------------------------------------------------------------
test("Rule (a): blocks editing and reading/staging .env, *.pem, *.key, *.p12 while allowing .env.example", () => {
  const tmp = makeTempDir();
  try {
    for (const file of [".env", ".env.production", "certs/server.pem", "tls.key", "keystore.p12"]) {
      const editRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "write_file",
          args: { Path: path.join(tmp, file), Content: "dummy" },
        },
      });
      assert.equal(editRes.decision, "deny", `Expected deny for write_file ${file}`);

      const legacyRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "write_to_file",
          args: { TargetFile: path.join(tmp, file), CodeContent: "dummy" },
        },
      });
      assert.equal(legacyRes.decision, "deny", `Expected deny for write_to_file ${file}`);

      const cmdRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "run_command",
          args: { CommandLine: `Get-Content ${file}` },
        },
      });
      assert.equal(cmdRes.decision, "deny", `Expected deny for Get-Content ${file}`);

      const addRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "run_command",
          args: { CommandLine: `git add -f ${file}` },
        },
      });
      assert.equal(addRes.decision, "deny", `Expected deny for git add ${file}`);
    }

    // .env.example and read-only `git check-ignore` are allowed
    const exampleRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: { Path: path.join(tmp, ".env.example"), Content: "API_KEY=<YOUR_KEY>\n" },
      },
    });
    assert.equal(exampleRes.decision, "allow");

    const checkIgnoreRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: "git check-ignore -v .env" },
      },
    });
    assert.equal(checkIgnoreRes.decision, "allow");

    // Inline code accessing `.key` object property must not false-positive, while reading quoted 'tls.key' is still blocked
    const objPropRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: 'node -e "const item = { key: 1 }; console.log(item.key)"' },
      },
    });
    assert.equal(objPropRes.decision, "allow");

    const inlineReadKeyRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: `node -e "require('fs').readFileSync('tls.key', 'utf8')"` },
      },
    });
    assert.equal(inlineReadKeyRes.decision, "deny");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Rule (a): blocks all raw credential prefixes everywhere including synthetic fixture paths", () => {
  const tmp = makeTempDir();
  try {
    // Construct synthetic token strings dynamically so no literal token sits in test source.
    const rawTokens = [
      ["ghp_", "A1b2C3d4E5f6G7h8I9j0"].join(""),
      ["github_pat_", "11ABCDEFG0123456789_xyz"].join(""),
      ["npm_", "AbCdEfGhIjKlMnOpQrStUvWx"].join(""),
      ["pypi-", "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4"].join(""),
      ["polar_oat_", "0123456789abcdefXYZ"].join(""),
      ["sk-proj-", "AbCdEfGhIjKlMnOpQrStUvWx"].join(""),
      ["AIza", "SyD1234567890abcdefghijklmnop"].join(""),
    ];

    const targets = [
      "README.md",
      "tests/test_adversarial_security.py",
      "packs/demo-pack/examples/fail_exfil.md",
    ];

    for (const token of rawTokens) {
      for (const relTarget of targets) {
        const res = evaluateToolUse({
          workspacePaths: [tmp],
          toolCall: {
            name: "edit_file",
            args: {
              Path: path.join(tmp, relTarget),
              Edits: [{ Target: "old", Replacement: `token = "${token}"` }],
            },
          },
        });
        assert.equal(
          res.decision,
          "deny",
          `Expected real token prefix to be blocked even in ${relTarget}`
        );
      }

      const cmdRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "run_command",
          args: { CommandLine: `echo ${token}` },
        },
      });
      assert.equal(cmdRes.decision, "deny");
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Rule (a): blocks live signing secret assignments in normal files, allows synthetic fixtures & placeholders", () => {
  const tmp = makeTempDir();
  try {
    const liveHex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    const normalRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "replace_file_content",
        args: {
          TargetFile: path.join(tmp, "packages/worker/src/index.mjs"),
          ReplacementContent: `const LICENSE_SIGNING_SECRET = "${liveHex}";`,
        },
      },
    });
    assert.equal(normalRes.decision, "deny");

    // Synthetic fixture paths allowed for non-token-prefix synthetic fixtures
    const advRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "multi_replace_file_content",
        args: {
          TargetFile: path.join(tmp, "tests/test_adversarial_security.py"),
          ReplacementChunks: [
            {
              TargetContent: "pass",
              ReplacementContent: `LICENSE_SIGNING_SECRET = "${liveHex}"`,
            },
          ],
        },
      },
    });
    assert.equal(advRes.decision, "allow");

    const failFixtureRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packs/demo-pack/examples/fail_leaked.txt"),
          Content: `LICENSE_SIGNING_SECRET = "${liveHex}"`,
        },
      },
    });
    assert.equal(failFixtureRes.decision, "allow");

    // Placeholder in normal docs allowed
    const placeholderRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "docs/EXAMPLE.md"),
          Content: `LICENSE_SIGNING_SECRET = "<YOUR_SECRET>"`,
        },
      },
    });
    assert.equal(placeholderRes.decision, "allow");

    // Unquoted JS/TS variable reference in object literal must be allowed
    const jsIdentRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packages/worker/src/helper.mjs"),
          Content: `const env = { LICENSE_SIGNING_SECRET: signingSecret, ADMIN_API_KEY: adminApiKey };`,
        },
      },
    });
    assert.equal(jsIdentRes.decision, "allow");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. Rule (b): Public Spec / Gated Payload Separation
// ---------------------------------------------------------------------------
test("Rule (b): blocks writing/copying/staging gated bundles into packs/, dist/public/packs/, and packages/web/public/packs/", () => {
  const tmp = makeTempDir();
  try {
    for (const prefix of ["packs/pro-pack", "dist/public/packs/pro-pack", "packages/web/public/packs/pro-pack"]) {
      const writeBundleRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "write_file",
          args: {
            Path: path.join(tmp, `${prefix}/pro-pack-bundle.json`),
            Content: `{"pack_id":"pro-pack"}`,
          },
        },
      });
      assert.equal(writeBundleRes.decision, "deny", `Expected deny for bundle write under ${prefix}`);

      const writeGatedFlagRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "write_file",
          args: {
            Path: path.join(tmp, `${prefix}/vericrate.json`),
            Content: JSON.stringify({ id: "pro-pack", payload: { gated: true } }),
          },
        },
      });
      assert.equal(writeGatedFlagRes.decision, "deny", `Expected deny for gated:true under ${prefix}`);

      const gitAddRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "run_command",
          args: { CommandLine: `git add ${prefix}/pro-pack-bundle.json` },
        },
      });
      assert.equal(gitAddRes.decision, "deny", `Expected deny for git add under ${prefix}`);
    }

    for (const cmd of [
      "Copy-Item tmp\\pro-pack-bundle.json packages\\web\\public\\packs\\pro-pack\\",
      "Copy-Item tmp\\pro-pack-bundle.json dist\\public\\packs\\pro-pack\\",
      "Copy-Item tmp\\pro-pack-bundle.json packs\\pro-pack\\",
      "Copy-Item tmp\\pro-pack-bundle.json -Destination:packs\\pro-pack\\",
      "cat tmp/pro-pack-bundle.json >packs/pro-pack/pro-pack-bundle.json",
      `node -e "require('fs').copyFileSync('tmp/pro-bundle.json', 'packs/pro/pro-bundle.json')"`,
      `python -c "import shutil; shutil.copy('tmp/pro-bundle.json', 'packs/pro/pro-bundle.json')"`,
      `Set-Content -Path:packs\\pro\\vericrate.json -Value '{"gated": true}'`,
      `Set-Content -Path:packs\\pro\\vericrate.json -Value "{\`"gated\`": true}"`,
      `node -e "require('fs').writeFileSync('packs/pro/vericrate.json', '{\\"gated\\": true}')"`,
      `node -e "require('fs').writeFileSync('packs/pro/vericrate.json', JSON.stringify({payload:{gated: true}}))"`,
      `python -c "open('packs/pro/vericrate.json', 'w').write('{\\"payload\\":{\\"gated\\":true}}')"`,
      `python -c "import json; open('packs/pro/vericrate.json', 'w').write(json.dumps({'gated': True}))"`,
      "node -e \"require('fs').copyFileSync('tmp/pro-bundle.json', `packs/pro/pro-bundle.json`)\"",
      "node -e \"const p = require('path'); require('fs').copyFileSync('tmp/pro-bundle.json', p.join(`packs`, `pro`, `pro-bundle.json`))\"",
      "node packages/worker/scripts/package-bundle.mjs packs/demo packages/web/public/packs/demo/latest.json",
      "node packages/worker/scripts/package-bundle.mjs packs/demo dist/public/packs/demo/latest.json",
      "node packages/worker/scripts/package-bundle.mjs packs/demo packs/demo/demo-bundle.json",
      "node packages/worker/scripts/package-bundle.mjs packs/demo --out:packs/demo/demo-bundle.json",
      "node packages/worker/scripts/package-bundle.mjs packs/demo -o=packs/demo/demo-bundle.json",
      "node packages/worker/scripts/package-bundle.mjs packs/demo --out:./packs",
      `node packages/worker/scripts/package-bundle.mjs packs/demo "${path.join(tmp, "packs")}"`,
      `git add "${path.join(tmp, "packs", "pro", "pro-bundle.json")}"`,
    ]) {
      const res = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: cmd } },
      });
      assert.equal(res.decision, "deny", `Expected deny for command: ${cmd}`);
    }

    // Packaging into tmp/ or copying into private packs-pro/ is allowed
    for (const okCmd of [
      "node packages/worker/scripts/package-bundle.mjs packs/demo tmp/demo-bundle.json",
      "Copy-Item tmp\\pro-pack-bundle.json -Destination:packs-pro\\demo\\",
    ]) {
      const okRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: okCmd } },
      });
      assert.equal(okRes.decision, "allow", `Expected allow for command: ${okCmd}`);
    }

    // Clean git commit prose mentioning gated bundles / public pack dirs is allowed (when nothing gated is staged)
    execFileSync("git", ["init"], { cwd: tmp, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: tmp, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", EXPECTED_GIT_EMAIL], { cwd: tmp, stdio: "ignore" });
    for (const okCommit of [
      'git commit -m "Block tmp/*-bundle.json in dist/public/packs/ and packs/"',
      'git commit -am "Block \\"gated\\": true and tmp/*-bundle.json in packs/"',
    ]) {
      const proseCommitRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: okCommit } },
      });
      assert.equal(proseCommitRes.decision, "allow", `Expected allow for commit: ${okCommit}`);
    }

    // Explicit gated bundle pathspecs on git commit MUST deny even before staging
    for (const badCommit of [
      'git commit -m "oops" packs/pro/pro-bundle.json',
      'git commit -m "oops" tmp/pro-bundle.json',
      'git commit -- packs/pro/latest.json',
      'git commit -mTest packs/pro/pro-bundle.json',
      'git commit -SkeyF packs/pro/pro-bundle.json',
      `git commit -m "oops" "${path.join(tmp, "packs", "pro", "pro-bundle.json")}"`,
      `git commit -m "oops" "${path.join(tmp, "tmp", "pro-bundle.json")}"`,
    ]) {
      const explicitBundleCommit = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: badCommit } },
      });
      assert.equal(explicitBundleCommit.decision, "deny", `Expected deny for commit: ${badCommit}`);
      assert.match(explicitBundleCommit.reason, /gated-payload/);
    }

    // Staged gated bundle under packs/ blocks git commit
    fs.mkdirSync(path.join(tmp, "packs", "pro"), { recursive: true });
    fs.writeFileSync(path.join(tmp, "packs", "pro", "pro-bundle.json"), "{}", "utf8");
    execFileSync("git", ["add", "packs/pro/pro-bundle.json"], { cwd: tmp, stdio: "ignore" });
    const stagedBundleCommit = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "oops"' } },
    });
    assert.equal(stagedBundleCommit.decision, "deny");
    assert.match(stagedBundleCommit.reason, /gated-payload/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Rule (c): Destructive Recursive Deletion Protection
// ---------------------------------------------------------------------------
test("Rule (c): blocks destructive recursive deletion of protected roots, allows dist/tmp cleanup", () => {
  const tmp = makeTempDir();
  try {
    const absPackages = path.join(tmp, "packages");
    const blockedCmds = [
      "rm -rf packages/",
      "Remove-Item -Recurse -Force packs",
      "Remove-Item -Recurse -Force .\\registry\\",
      'Remove-Item -Recurse -Force "packages\\"',
      "rd /s /q schemas",
      "git rm -rf tests",
      "rm -rf docs/*",
      `Remove-Item -Recurse -Force "${absPackages}"`,
      `Remove-Item -Recurse -Force "${tmp}"`,
      "Remove-Item -Recurse -Force /",
      "rm -rf /",
    ];
    // Also exercise leading-slash POSIX-style absolute paths on Windows when on the same drive
    const slashAbsPackages = "/" + absPackages.replace(/^[A-Za-z]:[\\/]/, "").replace(/\\/g, "/");
    if (path.resolve(slashAbsPackages).toLowerCase() === path.resolve(absPackages).toLowerCase()) {
      blockedCmds.push(`Remove-Item -Recurse -Force "${slashAbsPackages}"`);
      blockedCmds.push(`rd /s /q "${slashAbsPackages}"`);
    }
    for (const cmd of blockedCmds) {
      const res = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: cmd } },
      });
      assert.equal(res.decision, "deny", `Expected deny for: ${cmd}`);
    }

    const allowedCmds = [
      "Remove-Item -Recurse -Force dist\\public",
      "rm -rf dist/public",
      "Remove-Item -Recurse -Force packages\\web\\dist",
      "Remove-Item -Recurse -Force tmp\\scratch-build",
      "rm -rf packages/web/dist",
      `Remove-Item -Recurse -Force "${path.join(tmp, "packages", "web", "dist")}"`,
      "Remove-Item -Force packages\\README.tmp",
    ];
    for (const cmd of allowedCmds) {
      const res = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: cmd } },
      });
      assert.equal(res.decision, "allow", `Expected allow for: ${cmd}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. Rule (d): 6-File / 7-Field Release Version Parity on `git tag v*`
// ---------------------------------------------------------------------------
test("Rule (d): enforces 6-file / 7-field version parity on git tag v*", () => {
  const tmp = makeTempDir();
  try {
    writeReleaseManifests(tmp, "0.2.4");

    // Confirm packages/web and packages/worker manifests are NOT required
    assert.equal(fs.existsSync(path.join(tmp, "packages/web/package.json")), false);
    assert.equal(fs.existsSync(path.join(tmp, "packages/worker/package.json")), false);

    // Exact parity across all 6 files / 7 fields -> allow
    const okRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: "git tag v0.2.4" } },
    });
    assert.equal(okRes.decision, "allow");

    // Annotated tag matching -> allow
    const okAnnotRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: 'git tag -a v0.2.4 -m "Release v0.2.4"' },
      },
    });
    assert.equal(okAnnotRes.decision, "allow");

    // Tag version differs from manifests -> deny
    const wrongTagRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: "git tag v0.2.5" } },
    });
    assert.equal(wrongTagRes.decision, "deny");
    assert.match(wrongTagRes.reason, /version-parity/);
    assert.match(wrongTagRes.reason, /7 fields across 6 files/);

    // Read-only listing or deletion -> allow
    assert.equal(
      evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: "git tag -l" } },
      }).decision,
      "allow"
    );
    assert.equal(
      evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: "git tag -d v0.2.5" } },
      }).decision,
      "allow"
    );

    // Mismatch ANY 1 of the 7 fields -> deny with exact field name
    const fieldChecks = [
      ["pyproject", /packages\/cli\/pyproject\.toml/],
      ["init", /packages\/cli\/vericrate_cli\/__init__\.py/],
      ["cliPkg", /packages\/cli\/package\.json/],
      ["mcpPkg", /packages\/mcp\/package\.json/],
      ["mcpServer", /packages\/mcp\/server\.mjs/],
      ["serverRoot", /server\.json \(version\)/],
      ["serverPkg", /server\.json \(packages\[0\]\.version\)/],
    ];
    for (const [overrideKey, expectedPattern] of fieldChecks) {
      writeReleaseManifests(tmp, "0.2.4", { [overrideKey]: "0.2.3" });
      const res = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: "git tag v0.2.4" } },
      });
      assert.equal(res.decision, "deny", `Expected deny when ${overrideKey} mismatches`);
      assert.match(res.reason, /version-parity/);
      assert.match(res.reason, expectedPattern);
    }

    // --message, combined short flags (-am, -fam, -aF), and -- end-of-options forms also denied on mismatch
    for (const tagCmd of [
      'git tag -a --message "Release v0.2.4" v0.2.4',
      'git tag -am "Release v0.2.4" v0.2.4',
      'git tag -fam "v0.2.3" v0.2.4',
      'git tag -aF notes.txt v0.2.4',
      "git tag -- v0.2.4",
    ]) {
      const mismatchTagRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: tagCmd } },
      });
      assert.equal(mismatchTagRes.decision, "deny", `Expected deny on mismatch for: ${tagCmd}`);
      assert.match(mismatchTagRes.reason, /version-parity/);
    }

    // Combined short flag (-am) allowed when all 7 fields match
    writeReleaseManifests(tmp, "0.2.4");
    assert.equal(
      evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: 'git tag -am "Release v0.2.4" v0.2.4' } },
      }).decision,
      "allow"
    );

    // Missing manifest file -> deny fail-closed
    writeReleaseManifests(tmp, "0.2.4");
    fs.unlinkSync(path.join(tmp, "packages/mcp/package.json"));
    const missingRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: "git tag v0.2.4" } },
    });
    assert.equal(missingRes.decision, "deny");
    assert.match(missingRes.reason, /failed reading release manifests/);

    // Real Public open-core repository satisfies 6-file / 7-field parity cleanly
    const repoVersions = readReleaseVersions(repoRoot);
    assert.deepEqual(repoVersions.errors, []);
    assert.equal(Object.keys(repoVersions.versions).length, 7);
    assert.equal(new Set(Object.values(repoVersions.versions)).size, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 6. Rules (e) & (f): Git Commit Email Hygiene & .agents/local/ Protection
// ---------------------------------------------------------------------------
test("Rules (e) & (f): enforces git user.email on commit and blocks staging/committing .agents/local/", () => {
  const tmp = makeTempDir();
  try {
    execFileSync("git", ["init"], { cwd: tmp, stdio: "ignore" });
    execFileSync("git", ["config", "user.name", "Test User"], { cwd: tmp, stdio: "ignore" });
    execFileSync("git", ["config", "user.email", "wrong@example.com"], {
      cwd: tmp,
      stdio: "ignore",
    });

    // Wrong repo email -> deny
    const wrongEmailRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "test"' } },
    });
    assert.equal(wrongEmailRes.decision, "deny");
    assert.match(wrongEmailRes.reason, /git-email/);

    // Correct repo email -> allow (including prose commit messages mentioning .agents/local/ or .env/*.pem/*.key/*.p12)
    execFileSync("git", ["config", "user.email", EXPECTED_GIT_EMAIL], {
      cwd: tmp,
      stdio: "ignore",
    });
    for (const msgCmd of [
      'git commit -m "test"',
      'git commit -m "Ignore .agents/local/ in .gitignore"',
      'git commit -am "Ignore .agents/local/ in .gitignore"',
      'git commit -sam "Ignore .agents/local/ and .env in prose"',
      'git commit -S -m "Ignore .agents/local/ in .gitignore"',
      'git commit -m "Block .env, *.pem, *.key, *.p12 in PreToolUse guard"',
    ]) {
      const okCommitRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: msgCmd } },
      });
      assert.equal(okCommitRes.decision, "allow", `Expected allow for: ${msgCmd}`);
    }

    for (const badPathspecCommit of [
      'git commit -S .env -m "bad"',
      'git commit -SkeyF .env',
      'git commit -uallm .agents/local/blocklist.json',
      'git commit -F .env',
      'git commit --file=.env',
      'git commit -mTest .env',
      'git commit -amTest .agents/local/blocklist.json',
    ]) {
      const res = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: badPathspecCommit } },
      });
      assert.equal(res.decision, "deny", `Expected deny for: ${badPathspecCommit}`);
    }

    // Inline -c user.email override with wrong email -> deny
    const overrideRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: 'git -c user.email=personal@example.com commit -m "test"' },
      },
    });
    assert.equal(overrideRes.decision, "deny");

    // Rule (f): force-staging .agents/local/, .agents, .agents/*, or -fA -> deny
    for (const cmd of [
      "git add -f .agents/local/blocklist.json",
      "git add .agents/local/",
      "git add -f .agents",
      "git add -f .agents/*",
      "git add -fA",
    ]) {
      const addRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: cmd } },
      });
      assert.equal(addRes.decision, "deny", `Expected deny for: ${cmd}`);
    }

    // Normal staging of tracked customization file -> allow
    const normalAddRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: "git add .agents/hooks.json" },
      },
    });
    assert.equal(normalAddRes.decision, "allow");

    // If .agents/local/blocklist.json is already staged, git commit must deny
    fs.mkdirSync(path.join(tmp, ".agents", "local"), { recursive: true });
    fs.writeFileSync(
      path.join(tmp, ".agents", "local", "blocklist.json"),
      JSON.stringify({ caseInsensitiveTerms: [] }),
      "utf8"
    );
    execFileSync("git", ["add", "-f", ".agents/local/blocklist.json"], {
      cwd: tmp,
      stdio: "ignore",
    });
    const stagedLocalCommit = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "oops"' } },
    });
    assert.equal(stagedLocalCommit.decision, "deny");
    assert.match(stagedLocalCommit.reason, /local-only-path/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 7. Rule (g): Optional Local Clean-Room Blocklist (Synthetic Temp Marker Only)
// ---------------------------------------------------------------------------
test("Rule (g): optional local blocklist skips cleanly when absent and enforces synthetic marker when present", () => {
  const tmp = makeTempDir();
  try {
    // 1. Absent blocklist -> skips cleanly with zero errors
    const absentRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "README.md"),
          Content: "Contains SYNTHETIC_LOCAL_MARKER before blocklist exists",
        },
      },
    });
    assert.equal(absentRes.decision, "allow");

    // 2. Create synthetic local blocklist in temp dir (with UTF-8 BOM to verify Windows PS 5.1 resilience)
    const blocklistPath = path.join(tmp, ".agents", "local", "blocklist.json");
    fs.mkdirSync(path.dirname(blocklistPath), { recursive: true });
    fs.writeFileSync(
      blocklistPath,
      "\uFEFF" + JSON.stringify({ caseInsensitiveTerms: ["SYNTHETIC_LOCAL_MARKER"] }),
      "utf8"
    );

    // Case-insensitive block on write_file content
    const writeBlocked = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "docs/NOTE.md"),
          Content: "Leaked synthetic_local_marker in prose",
        },
      },
    });
    assert.equal(writeBlocked.decision, "deny");
    assert.match(writeBlocked.reason, /clean-room-blocklist/);

    // Case-insensitive block on run_command
    const cmdBlocked = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: 'git commit -m "mention synthetic_local_marker"' },
      },
    });
    assert.equal(cmdBlocked.decision, "deny");
    assert.match(cmdBlocked.reason, /clean-room-blocklist/);

    // Removing the forbidden marker (only in Target, clean Replacement) is ALLOWED
    const cleanupEdit = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: path.join(tmp, "docs/NOTE.md"),
          Target: "Contains synthetic_local_marker",
          Replacement: "Contains clean public text",
        },
      },
    });
    assert.equal(cleanupEdit.decision, "allow");

    // Editing .agents/local/blocklist.json itself is EXEMPT (prevents self-lockout)
    const selfEdit = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: blocklistPath,
          Content: JSON.stringify({
            caseInsensitiveTerms: ["SYNTHETIC_LOCAL_MARKER", "ANOTHER_SYNTHETIC_MARKER"],
          }),
        },
      },
    });
    assert.equal(selfEdit.decision, "allow");

    // Normal file Path prefix containing term is NOT blocked when content is clean
    const cleanContentWithPath = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "synthetic_local_marker_workspace_dir", "clean.md"),
          Content: "# Clean public content only\n",
        },
      },
    });
    assert.equal(cleanContentWithPath.decision, "allow");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 8. Rule (h): Stateless Anti-Bloat Guards for packages/ Source Files
// ---------------------------------------------------------------------------
function makeNumberedLines(count, prefix = "line") {
  return Array.from({ length: count }, (_, i) => `${prefix}_${i + 1} = ${i + 1}`).join("\n") + "\n";
}

test("Rule (h): blocks new packages/ source file >700 lines while allowing <=700 lines, JSON data, and tests/", () => {
  const tmp = makeTempDir();
  try {
    // 701 lines new Python module in packages/ -> deny
    const overNew = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packages/cli/vericrate_cli/new_huge.py"),
          Content: makeNumberedLines(701),
        },
      },
    });
    assert.equal(overNew.decision, "deny");
    assert.match(overNew.reason, /anti-bloat/);

    // 701 lines via write_file Append: true on non-existent file -> still deny
    const overAppendNew = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packages/cli/vericrate_cli/new_append.py"),
          Content: makeNumberedLines(701),
          Append: true,
        },
      },
    });
    assert.equal(overAppendNew.decision, "deny");
    assert.match(overAppendNew.reason, /anti-bloat/);

    // Exact 700 lines new module -> allow
    const exactNew = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packages/cli/vericrate_cli/new_ok.py"),
          Content: makeNumberedLines(700),
        },
      },
    });
    assert.equal(exactNew.decision, "allow");

    // Large JSON data snapshot in packages/ (e.g. catalog.fallback.json) -> allow (exempt non-source)
    const jsonSnapshot = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packages/mcp/catalog.fallback.json"),
          Content: makeNumberedLines(2000),
          Overwrite: true,
        },
      },
    });
    assert.equal(jsonSnapshot.decision, "allow");

    // Large test file outside packages/ -> allow
    const largeTest = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "tests/test_big.py"),
          Content: makeNumberedLines(900),
        },
      },
    });
    assert.equal(largeTest.decision, "allow");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Rule (h): blocks full-file Overwrite & non-shrinking >=60% bulk rewrites on >300-line packages/ source files", () => {
  const tmp = makeTempDir();
  try {
    const modPath = path.join(tmp, "packages/cli/vericrate_cli/existing_mod.py");
    fs.mkdirSync(path.dirname(modPath), { recursive: true });
    const existingText = makeNumberedLines(400);
    fs.writeFileSync(modPath, existingText, "utf8");

    // Full-file write_file Overwrite on existing 400-line source -> deny (require edit_file)
    const fullOverwrite = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: modPath,
          Content: makeNumberedLines(405),
          Overwrite: true,
        },
      },
    });
    assert.equal(fullOverwrite.decision, "deny");
    assert.match(fullOverwrite.reason, /anti-bloat/);
    assert.match(fullOverwrite.reason, /edit_file/);

    // Targeted small edit_file on existing 400-line source -> allow
    const smallEdit = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: modPath,
          Target: "line_10 = 10\n",
          Replacement: "line_10 = 100\nline_10b = 101\n",
        },
      },
    });
    assert.equal(smallEdit.decision, "allow");

    // Non-shrinking >=60% bulk edit_file (replacing 260/400 lines with 260 lines) -> deny
    const block260 = existingText.split("\n").slice(0, 260).join("\n") + "\n";
    const bulkRewrite = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: modPath,
          Target: block260,
          Replacement: makeNumberedLines(260, "rewritten"),
        },
      },
    });
    assert.equal(bulkRewrite.decision, "deny");
    assert.match(bulkRewrite.reason, /anti-bloat/);

    // Shrinking refactor via edit_file (>=15% net shrink: 400 -> 260 lines) -> allow
    const shrinkingRefactor = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: modPath,
          Target: block260,
          Replacement: makeNumberedLines(120, "extracted"),
        },
      },
    });
    assert.equal(shrinkingRefactor.decision, "allow");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("Rule (h): enforces 1,500-line cap & legacy >1,500-line allowlist bugfix/shrink ceilings statelessly", () => {
  const tmp = makeTempDir();
  try {
    // 1. Non-legacy file at 1,490 lines: growing to 1,505 -> deny; shrinking to 1,450 -> allow
    const regularPath = path.join(tmp, "packages/cli/vericrate_cli/regular_mod.py");
    fs.mkdirSync(path.dirname(regularPath), { recursive: true });
    const regText = makeNumberedLines(1490);
    fs.writeFileSync(regularPath, regText, "utf8");

    const growPast1500 = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: regularPath,
          Target: "line_5 = 5\n",
          Replacement: makeNumberedLines(16, "added"),
        },
      },
    });
    assert.equal(growPast1500.decision, "deny");
    assert.match(growPast1500.reason, /1500|1,500/);

    // Append bypass past 1,500 lines -> deny
    const appendPast1500 = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: regularPath,
          Content: makeNumberedLines(20, "appended"),
          Append: true,
        },
      },
    });
    assert.equal(appendPast1500.decision, "deny");
    assert.match(appendPast1500.reason, /anti-bloat/);

    const shrinkRegular = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: regularPath,
          Target: regText.split("\n").slice(0, 40).join("\n") + "\n",
          Replacement: "line_1 = 1\n",
        },
      },
    });
    assert.equal(shrinkRegular.decision, "allow");

    // 2. Allowlisted legacy >1,500-line file (installer.py, hard ceiling 1962)
    const legacyRel = "packages/cli/vericrate_cli/installer.py";
    assert.equal(LEGACY_LARGE_SOURCE_CEILINGS[legacyRel], 1962);
    const legacyPath = path.join(tmp, legacyRel);
    const legacyText = makeNumberedLines(1882);
    fs.writeFileSync(legacyPath, legacyText, "utf8");

    // Small targeted bugfix (+20 lines, 1882 -> 1902 <= 1962) -> allow
    const smallBugfix = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: legacyPath,
          Target: "line_20 = 20\n",
          Replacement: makeNumberedLines(21, "fix"),
        },
      },
    });
    assert.equal(smallBugfix.decision, "allow");

    // Shrinking refactor (-100 lines) -> allow
    const shrinkLegacy = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: legacyPath,
          Target: legacyText.split("\n").slice(0, 100).join("\n") + "\n",
          Replacement: "",
        },
      },
    });
    assert.equal(shrinkLegacy.decision, "allow");

    // Unbounded single-edit bloat (+60 lines > 50 bugfix limit) -> deny
    const bigFeature = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: legacyPath,
          Target: "line_20 = 20\n",
          Replacement: makeNumberedLines(ANTI_BLOAT_LIMITS.legacyBugfixMaxNetLines + 12, "bloat"),
        },
      },
    });
    assert.equal(bigFeature.decision, "deny");
    assert.match(bigFeature.reason, /anti-bloat/);

    // Reaching past hard ceiling (already at 1950 lines, adding +20 -> 1970 > 1962) -> deny
    fs.writeFileSync(legacyPath, makeNumberedLines(1950), "utf8");
    const overCeiling = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "edit_file",
        args: {
          Path: legacyPath,
          Target: "line_20 = 20\n",
          Replacement: makeNumberedLines(21, "ceiling_breach"),
        },
      },
    });
    assert.equal(overCeiling.decision, "deny");
    assert.match(overCeiling.reason, /hard ceiling/);

    // 3. replace_file_content with StartLine/EndLine (no TargetContent) respects 1,500-line cap
    const rfcGrow = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "replace_file_content",
        args: {
          TargetFile: regularPath,
          StartLine: 1,
          EndLine: 2,
          ReplacementContent: makeNumberedLines(20, "rfc_grow"),
        },
      },
    });
    assert.equal(rfcGrow.decision, "deny");
    assert.match(rfcGrow.reason, /anti-bloat/);

    // 4. Verify vericrate_guard.mjs stays 100% stateless (zero disk write/temp-state APIs) & Rule (a) inlineEnvRe intact
    const guardSrc = fs.readFileSync(guardScriptPath, "utf8");
    assert.doesNotMatch(guardSrc, /\b(?:writeFileSync|appendFileSync|mkdtempSync|mkdirSync|rmSync)\s*\(/);
    assert.match(guardSrc, /const\s+inlineEnvRe\s*=/);

    // 5. Symlinked source file inside packages/ fails closed (never bypasses Rule (h))
    const linkPath = path.join(tmp, "packages/cli/vericrate_cli/symlinked_mod.py");
    let symlinkCreated = false;
    try {
      fs.symlinkSync(legacyPath, linkPath);
      symlinkCreated = true;
    } catch {
      symlinkCreated = false;
    }
    if (symlinkCreated) {
      const symEdit = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: {
          name: "edit_file",
          args: { Path: linkPath, Target: "line_1 = 1\n", Replacement: "line_1 = 2\n" },
        },
      });
      assert.equal(symEdit.decision, "deny");
      assert.match(symEdit.reason, /symlinked source file/);
    }

    // 6. Real repository packages/ source files >1,500 lines must match LEGACY_LARGE_SOURCE_CEILINGS
    const srcExts = new Set([".py", ".pyi", ".mjs", ".js", ".cjs", ".ts", ".tsx", ".jsx", ".mts", ".cts"]);
    const walkSrc = (dir) => {
      const out = [];
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        if (ent.name === "__pycache__" || ent.name === "node_modules") continue;
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) out.push(...walkSrc(full));
        else if (ent.isFile() && srcExts.has(path.extname(ent.name).toLowerCase())) out.push(full);
      }
      return out;
    };
    const countPosixLines = (txt) => {
      if (!txt) return 0;
      const n = txt.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      const t = n.endsWith("\n") ? n.slice(0, -1) : n;
      return t.length === 0 ? 1 : t.split("\n").length;
    };
    const realLarge = {};
    for (const f of walkSrc(path.join(repoRoot, "packages"))) {
      const rel = path.relative(repoRoot, f).replace(/\\/g, "/").toLowerCase();
      const lines = countPosixLines(fs.readFileSync(f, "utf8"));
      if (lines > ANTI_BLOAT_LIMITS.maxFileLines) {
        realLarge[rel] = lines;
        assert.ok(
          LEGACY_LARGE_SOURCE_CEILINGS[rel] !== undefined,
          `Real packages/ source >1,500 lines missing from LEGACY_LARGE_SOURCE_CEILINGS: ${rel} (${lines})`
        );
        assert.ok(
          lines <= LEGACY_LARGE_SOURCE_CEILINGS[rel],
          `Real file ${rel} (${lines}) exceeds LEGACY_LARGE_SOURCE_CEILINGS (${LEGACY_LARGE_SOURCE_CEILINGS[rel]})`
        );
      }
    }
    for (const rel of Object.keys(LEGACY_LARGE_SOURCE_CEILINGS)) {
      assert.ok(fs.existsSync(path.join(repoRoot, rel)), `Allowlisted legacy file missing: ${rel}`);
    }
    assert.equal(Object.keys(realLarge).length, Object.keys(LEGACY_LARGE_SOURCE_CEILINGS).length);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
