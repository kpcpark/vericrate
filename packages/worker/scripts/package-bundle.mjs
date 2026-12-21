#!/usr/bin/env node
/**
 * Package a verified VeriCrate pack directory into an R2-ready JSON bundle envelope.
 *
 * Usage:
 *   node packages/worker/scripts/package-bundle.mjs packs/<slug> out/latest.json
 *
 * Upload to Cloudflare R2 (private bucket):
 *   npx.cmd wrangler r2 object put vericrate-gated-bundles/packs/<slug>/latest.json --file out/latest.json
 */

import fs from "node:fs";
import path from "node:path";

const IGNORED_DIRS = new Set([
  ".git",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  "node_modules",
  ".venv",
  "venv",
]);
const IGNORED_FILES = new Set([".DS_Store", "Thumbs.db", "desktop.ini"]);
const TEXT_EXTENSIONS = new Set([
  ".md",
  ".txt",
  ".json",
  ".yaml",
  ".yml",
  ".py",
  ".lean",
  ".toml",
  ".mdc",
  ".svg",
  ".xml",
  ".csv",
  ".tsv",
]);

function collectFiles(rootDir, currentDir = rootDir, acc = []) {
  for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      collectFiles(rootDir, path.join(currentDir, entry.name), acc);
    } else if (entry.isFile()) {
      if (IGNORED_FILES.has(entry.name) || entry.name.endsWith(".pyc") || entry.name.endsWith(".pyo")) {
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      const relPosix = path.relative(rootDir, fullPath).split(path.sep).join("/");
      acc.push({ relPosix, fullPath });
    }
  }
  return acc.sort((a, b) => a.relPosix.localeCompare(b.relPosix));
}

export function buildR2BundleObject(packDir) {
  const resolved = path.resolve(packDir);
  const manifestPath = path.join(resolved, "vericrate.json");
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`vericrate.json not found in ${resolved}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
  const files = {};
  for (const { relPosix, fullPath } of collectFiles(resolved)) {
    const ext = path.extname(fullPath).toLowerCase();
    if (TEXT_EXTENSIONS.has(ext)) {
      files[relPosix] = fs.readFileSync(fullPath, "utf-8").replace(/\r\n/g, "\n");
    } else {
      files[relPosix] = {
        encoding: "base64",
        content: fs.readFileSync(fullPath).toString("base64"),
      };
    }
  }
  return {
    pack_id: manifest.id,
    version: manifest.version,
    bundle_sha256: manifest.bundle_sha256,
    packaged_at: new Date().toISOString(),
    files,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"))) {
  const [packDir, outFile] = process.argv.slice(2);
  if (!packDir || !outFile) {
    console.error("Usage: node package-bundle.mjs <pack_dir> <out_json_path>");
    process.exit(1);
  }
  const bundle = buildR2BundleObject(packDir);
  fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
  fs.writeFileSync(outFile, JSON.stringify(bundle, null, 2) + "\n", "utf-8");
  console.log(`Packaged ${bundle.pack_id} v${bundle.version} (${Object.keys(bundle.files).length} files, sha256=${bundle.bundle_sha256}) -> ${outFile}`);
}
