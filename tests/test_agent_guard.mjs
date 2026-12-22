import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  EXPECTED_GIT_EMAIL,
  evaluateToolUse,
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
    "packages/web/package.json",
    JSON.stringify({ name: "@vericrate/web", version: v("webPkg") }, null, 2)
  );
  write(
    "packages/worker/package.json",
    JSON.stringify({ name: "@vericrate/worker", version: v("workerPkg") }, null, 2)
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

    // Unquoted JS/TS variable reference in object literal (like tests/test_worker.mjs) must be allowed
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
test("Rule (b): blocks writing/copying/staging gated bundles into packages/web/public/packs/", () => {
  const tmp = makeTempDir();
  try {
    const writeBundleRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packages/web/public/packs/pro-pack/pro-pack-bundle.json"),
          Content: `{"pack_id":"pro-pack"}`,
        },
      },
    });
    assert.equal(writeBundleRes.decision, "deny");

    const writeGatedFlagRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "write_file",
        args: {
          Path: path.join(tmp, "packages/web/public/packs/pro-pack/vericrate.json"),
          Content: JSON.stringify({ id: "pro-pack", payload: { gated: true } }),
        },
      },
    });
    assert.equal(writeGatedFlagRes.decision, "deny");

    const copyCmdRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: {
          CommandLine: "Copy-Item tmp\\pro-pack-bundle.json packages\\web\\public\\packs\\pro-pack\\",
        },
      },
    });
    assert.equal(copyCmdRes.decision, "deny");

    const pkgOutPublicRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: {
          CommandLine:
            "node packages/worker/scripts/package-bundle.mjs packs/demo packages/web/public/packs/demo/latest.json",
        },
      },
    });
    assert.equal(pkgOutPublicRes.decision, "deny");

    // Packaging into tmp/ is allowed
    const pkgOutTmpRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: {
          CommandLine:
            "node packages/worker/scripts/package-bundle.mjs packs/demo tmp/demo-bundle.json",
        },
      },
    });
    assert.equal(pkgOutTmpRes.decision, "allow");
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
// 5. Rule (d): 8-File / 9-Field Release Version Parity on `git tag v*`
// ---------------------------------------------------------------------------
test("Rule (d): enforces 8-file / 9-field version parity on git tag v*", () => {
  const tmp = makeTempDir();
  try {
    writeReleaseManifests(tmp, "0.2.4");

    // Exact parity -> allow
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

    // Mismatch any single field out of 9 -> deny (including --message form)
    writeReleaseManifests(tmp, "0.2.4", { serverPkg: "0.2.3" });
    const singleMismatchRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: "git tag v0.2.4" } },
    });
    assert.equal(singleMismatchRes.decision, "deny");
    assert.match(singleMismatchRes.reason, /packages\[0\]\.version/);

    const longMsgTagRes = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: {
        name: "run_command",
        args: { CommandLine: 'git tag -a --message "Release v0.2.4" v0.2.4' },
      },
    });
    assert.equal(longMsgTagRes.decision, "deny");
    assert.match(longMsgTagRes.reason, /version-parity/);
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
      'git commit -S -m "Ignore .agents/local/ in .gitignore"',
      'git commit -m "Block .env, *.pem, *.key, *.p12 in PreToolUse guard"',
    ]) {
      const okCommitRes = evaluateToolUse({
        workspacePaths: [tmp],
        toolCall: { name: "run_command", args: { CommandLine: msgCmd } },
      });
      assert.equal(okCommitRes.decision, "allow", `Expected allow for: ${msgCmd}`);
    }

    const signedSensitiveCommit = evaluateToolUse({
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: 'git commit -S .env -m "bad"' } },
    });
    assert.equal(signedSensitiveCommit.decision, "deny");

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
