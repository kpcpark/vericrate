#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const cliPkgRoot = resolve(__dirname, "..");

const env = {
  ...process.env,
  PYTHONPATH: process.env.PYTHONPATH
    ? `${cliPkgRoot}${process.platform === "win32" ? ";" : ":"}${process.env.PYTHONPATH}`
    : cliPkgRoot,
  PYTHONIOENCODING: "utf-8",
};

const args = process.argv.slice(2);
const candidates = [
  { cmd: "uv", baseArgs: ["run", "--no-project", "python", "-m", "vericrate_cli"] },
  { cmd: "python3", baseArgs: ["-m", "vericrate_cli"] },
  { cmd: "python", baseArgs: ["-m", "vericrate_cli"] },
];

for (const candidate of candidates) {
  const res = spawnSync(candidate.cmd, [...candidate.baseArgs, ...args], {
    stdio: "inherit",
    env,
  });
  if (res.error && res.error.code === "ENOENT") {
    continue;
  }
  process.exit(res.status ?? 1);
}

console.error("VeriCrate CLI requires uv or Python 3.11+ on PATH.");
process.exit(1);
