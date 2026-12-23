from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import tomllib
import unittest
import warnings
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
RELEASE_WORKFLOW = WORKFLOWS_DIR / "release.yml"
MCP_REGISTRY_WORKFLOW = WORKFLOWS_DIR / "publish-mcp-registry.yml"
SHA_PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
USES_REF_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?([^\s#'\"]+)['\"]?", flags=re.MULTILINE)
ID_TOKEN_WRITE_RE = re.compile(
    r"^\s*id-token\s*:\s*['\"]?write['\"]?\s*(?:#.*)?$", flags=re.MULTILINE
)
FORBIDDEN_TOP_PERM_RE = re.compile(
    r"(?:^\s*(?:id-token|contents|packages|attestations)\s*:\s*['\"]?write['\"]?\s*(?:#.*)?$|\bwrite-all\b)",
    flags=re.MULTILINE,
)


def _can_create_symlinks() -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "src.txt"
        src.write_text("ok", encoding="utf-8")
        dst = Path(tmp) / "link.txt"
        try:
            os.symlink(src, dst)
            return True
        except OSError:
            return False


def _probe_gnu_bash(candidate: Path, *, require_msys_cygwin: bool) -> bool:
    if not candidate.is_file():
        return False
    env = dict(os.environ)
    env["PATH"] = str(candidate.parent) + os.pathsep + env.get("PATH", "")
    probe = subprocess.run([str(candidate), "--version"], env=env, capture_output=True, text=True)
    if probe.returncode != 0 or "GNU bash" not in probe.stdout:
        return False
    if require_msys_cygwin:
        uname = subprocess.run([str(candidate), "-c", "uname -s"], env=env, capture_output=True, text=True)
        out_upper = uname.stdout.strip().upper()
        if uname.returncode != 0 or not any(tok in out_upper for tok in ("MINGW", "MSYS", "CYGWIN")):
            return False
    return True


def _find_gnu_bash() -> str | None:
    """Locate GNU bash on Linux/macOS or Git-for-Windows / MinGit GNU bash on Windows (excluding WSL)."""
    if os.name == "nt":
        candidates: list[Path] = []
        git = shutil.which("git")
        if git:
            git_path = Path(git).resolve()
            roots: list[Path] = []
            for idx in (1, 2):
                if idx < len(git_path.parents):
                    roots.append(git_path.parents[idx])
            for base in roots:
                for rel in (
                    Path("usr") / "bin" / "bash.exe",
                    Path("bin") / "bash.exe",
                    Path("usr") / "bin" / "sh.exe",
                ):
                    candidates.append(base / rel)

        bash_on_path = shutil.which("bash")
        if bash_on_path:
            p = Path(bash_on_path).resolve()
            lower_parts = {part.lower() for part in p.parts}
            if not (lower_parts & {"system32", "syswow64", "windowsapps"}):
                candidates.append(p)

        seen: set[Path] = set()
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            if _probe_gnu_bash(cand, require_msys_cygwin=True):
                return str(cand)
        return None

    bash = shutil.which("bash")
    if bash and _probe_gnu_bash(Path(bash), require_msys_cygwin=False):
        return bash
    return None


def _extract_top_level_permissions(workflow_text: str) -> str:
    """Extract the top-level `permissions:` section before `jobs:`."""
    lines = workflow_text.splitlines()
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            break
        m = re.match(r"^permissions:\s*(.*)$", line)
        if m:
            inline = m.group(1).split("#", 1)[0].strip()
            if inline:
                return inline
            block: list[str] = []
            for sub in lines[idx + 1 :]:
                if sub.strip() == "":
                    block.append("")
                    continue
                if not sub.startswith(" ") and not sub.startswith("#"):
                    break
                block.append(sub)
            return "\n".join(block)
    raise AssertionError("Could not find top-level `permissions:` section in workflow")


def _extract_job_sections(workflow_text: str) -> dict[str, str]:
    """Split a GitHub Actions workflow under `jobs:` into `{job_id: raw_block}` using stdlib only."""
    lines = workflow_text.splitlines()
    jobs_start = None
    for idx, line in enumerate(lines):
        if re.match(r"^jobs:\s*(?:#.*)?$", line):
            jobs_start = idx + 1
            break
    if jobs_start is None:
        raise AssertionError("Could not find top-level `jobs:` section in workflow")

    sections: dict[str, list[str]] = {}
    current_job: str | None = None
    for line in lines[jobs_start:]:
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        job_match = re.match(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
        if job_match:
            current_job = job_match.group(1)
            sections[current_job] = [line]
        elif current_job is not None:
            sections[current_job].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


def _extract_step_block(workflow_text: str, step_name: str) -> str:
    """Extract the raw YAML lines belonging to a named workflow step."""
    lines = workflow_text.splitlines()
    target_header = f"- name: {step_name}"
    step_start = None
    step_indent = 0
    for idx, line in enumerate(lines):
        if line.strip() == target_header:
            step_start = idx
            step_indent = len(line) - len(line.lstrip())
            break
    if step_start is None:
        raise AssertionError(f"Step not found: {step_name}")

    collected = [lines[step_start]]
    for sub in lines[step_start + 1 :]:
        if sub.strip() == "":
            collected.append(sub)
            continue
        sub_indent = len(sub) - len(sub.lstrip())
        if sub_indent < step_indent:
            break
        if sub_indent == step_indent and sub.lstrip().startswith("- "):
            break
        collected.append(sub)
    return "\n".join(collected) + "\n"


def _extract_step_run_block(workflow_text: str, step_name: str) -> str:
    """Extract the multiline `run: |` shell script inside a named workflow step with dynamic indentation."""
    step_lines = _extract_step_block(workflow_text, step_name).splitlines()
    for idx, line in enumerate(step_lines):
        stripped = line.strip()
        if stripped in ("run: |", "run: |-"):
            run_indent = len(line) - len(line.lstrip())
            body_indent: int | None = None
            body: list[str] = []
            for sub in step_lines[idx + 1 :]:
                if sub.strip() == "":
                    body.append("")
                    continue
                sub_indent = len(sub) - len(sub.lstrip())
                if sub_indent <= run_indent:
                    break
                if body_indent is None:
                    body_indent = sub_indent
                if sub_indent < body_indent:
                    break
                body.append(sub[body_indent:])
            return "\n".join(body) + "\n"
    raise AssertionError(f"No `run: |` block found for step: {step_name}")


def _extract_step_python_heredoc(workflow_text: str, step_name: str) -> str:
    """Extract the `python - <<'PY' ... PY` block inside a named workflow step."""
    step_run = _extract_step_run_block(workflow_text, step_name)
    match = re.search(r"python3?\s+-\s+<<'PY'\r?\n(.*?)\r?\nPY\b", step_run, flags=re.DOTALL)
    if not match:
        raise AssertionError(f"No `python - <<'PY'` heredoc found in step: {step_name}")
    return textwrap.dedent(match.group(1))


def _write_tgz(
    path: Path,
    entries: dict[str, bytes | tuple[str, str]] | list[tuple[str, bytes | tuple[str, str]]],
) -> None:
    """Create a `.tar.gz`/`.tgz` archive; values may be bytes, `('symlink', target)`, `('hardlink', target)`, or `('dir', '')`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    items = list(entries.items()) if isinstance(entries, dict) else list(entries)
    with tarfile.open(path, "w:gz") as tf:
        for name, spec in items:
            info = tarfile.TarInfo(name=name)
            if isinstance(spec, tuple) and spec[0] == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = spec[1]
                tf.addfile(info)
            elif isinstance(spec, tuple) and spec[0] == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = spec[1]
                tf.addfile(info)
            elif isinstance(spec, tuple) and spec[0] == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                assert isinstance(spec, (bytes, bytearray))
                info.size = len(spec)
                tf.addfile(info, io.BytesIO(spec))


def _to_bash_path(path: Path) -> str:
    posix = path.as_posix()
    if os.name == "nt" and len(posix) >= 2 and posix[1] == ":":
        return f"/{posix[0].lower()}{posix[2:]}"
    return posix


def _write_wheel(
    path: Path,
    entries: dict[str, bytes] | list[tuple[str, bytes, int | None]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
        with zipfile.ZipFile(path, "w") as zf:
            if isinstance(entries, dict):
                for name, data in entries.items():
                    zf.writestr(name, data)
            else:
                for name, data, mode in entries:
                    zi = zipfile.ZipInfo(name)
                    if mode is not None:
                        zi.external_attr = mode << 16
                    zf.writestr(zi, data)


def _seed_release_workspace(
    root: Path,
    *,
    version: str = "0.2.4",
    extra_schemas: dict[str, bytes] | None = None,
    with_valid_archives: bool = False,
) -> dict[str, bytes]:
    schema_dir = root / "packages" / "cli" / "vericrate_cli" / "schemas"
    schema_dir.mkdir(parents=True, exist_ok=True)
    root_schema_dir = root / "schemas"
    root_schema_dir.mkdir(parents=True, exist_ok=True)

    schemas = {
        "verified-item.schema.json": b'{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}\n',
        "tier0-prompt-injection-rules.json": b'{"version":1,"rules":[]}\n',
    }
    if extra_schemas:
        schemas.update(extra_schemas)

    for name, content in schemas.items():
        (schema_dir / name).write_bytes(content)
    (root_schema_dir / "verified-item.schema.json").write_bytes(schemas["verified-item.schema.json"])

    (root / "packages" / "cli" / "pyproject.toml").write_text(
        f'[project]\nname = "vericrate"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    (root / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
        f'__version__ = "{version}"\n',
        encoding="utf-8",
    )
    (root / "packages" / "cli" / "package.json").write_text(
        json.dumps({"name": "vericrate", "version": version}) + "\n",
        encoding="utf-8",
    )

    mcp_dir = root / "packages" / "mcp"
    mcp_dir.mkdir(parents=True, exist_ok=True)
    (mcp_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "@vericrate/mcp",
                "version": version,
                "mcpName": "io.github.kpcpark/vericrate",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (mcp_dir / "server.mjs").write_text(
        f'// decoy comment version: "9.9.9"\n'
        f'const OTHER_META = {{ version: "8.8.8" }};\n'
        f'export const SERVER_INFO = {{\n'
        f'  name: "vericrate-mcp",\n'
        f'  version: "{version}",\n'
        f'}};\n',
        encoding="utf-8",
    )
    fb_bytes = b'{"generated_at":"2026-01-01T00:00:00Z","counts":{"total":0}}\n'
    (mcp_dir / "catalog.fallback.json").write_bytes(fb_bytes)

    (root / "server.json").write_text(
        json.dumps(
            {
                "name": "io.github.kpcpark/vericrate",
                "version": version,
                "packages": [
                    {
                        "registryType": "npm",
                        "identifier": "@vericrate/mcp",
                        "version": version,
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    if with_valid_archives:
        _write_wheel(
            root / "release-artifacts" / "pypi" / f"vericrate-{version}-py3-none-any.whl",
            [("vericrate_cli/schemas/", b"", stat.S_IFDIR | 0o755)]
            + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
        )
        _write_tgz(
            root / "release-artifacts" / "pypi" / f"vericrate-{version}.tar.gz",
            [(f"vericrate-{version}/vericrate_cli/schemas", ("dir", ""))]
            + [(f"vericrate-{version}/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()],
        )
        _write_tgz(
            root / "release-artifacts" / "npm" / f"vericrate-{version}.tgz",
            [("./package/vericrate_cli/schemas", ("dir", ""))]
            + [(f"./package/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()],
        )
        _write_tgz(
            root / "release-artifacts" / "npm" / f"vericrate-mcp-{version}.tgz",
            {
                "package/server.mjs": (mcp_dir / "server.mjs").read_bytes(),
                "package/catalog.fallback.json": fb_bytes,
            },
        )
    return schemas


def _install_mock_posix_shims(
    bin_dir: Path,
    *,
    archive_source: Path | None = None,
    expected_url: str | None = None,
    npm_version: str = "11.21.3",
) -> None:
    """Write minimal POSIX shims in `bin_dir` backed by Python stdlib for cross-platform bash testing."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    py_exe = shlex.quote(Path(sys.executable).as_posix())

    def write_py_shim(name: str, py_code: str) -> None:
        py_file = bin_dir / f"_{name}.py"
        py_file.write_text(py_code, encoding="utf-8", newline="\n")
        shim = bin_dir / name
        shim.write_text(
            f"#!/bin/sh\nexec {py_exe} {shlex.quote(py_file.as_posix())} \"$@\"\n",
            encoding="utf-8",
            newline="\n",
        )
        shim.chmod(0o755)

    # mktemp creates a relative file or dir inside $PWD so Windows Python + Cygwin bash share paths
    write_py_shim(
        "mktemp",
        "import os, sys\n"
        "from pathlib import Path\n"
        "if '-d' in sys.argv[1:]:\n"
        "    p = Path('./.mock-tmp')\n"
        "    p.mkdir(exist_ok=True)\n"
        "    print('./.mock-tmp')\n"
        "else:\n"
        "    p = Path('./.mock-tmp-file')\n"
        "    p.write_text('', encoding='utf-8')\n"
        "    print('./.mock-tmp-file')\n",
    )

    if archive_source is not None and expected_url is not None:
        write_py_shim(
            "curl",
            "import shutil, sys\n"
            "args = sys.argv[1:]\n"
            "assert '--proto' in args and '=https' in args, f'Missing --proto =https: {args}'\n"
            "assert '--tlsv1.2' in args, f'Missing --tlsv1.2: {args}'\n"
            "assert '--connect-timeout' in args, f'Missing --connect-timeout: {args}'\n"
            "assert '--max-time' in args, f'Missing --max-time: {args}'\n"
            f"assert {expected_url!r} in args, f'Unexpected download URL in curl args: {{args}}'\n"
            "out = args[args.index('-o') + 1]\n"
            f"shutil.copyfile({str(archive_source)!r}, out)\n",
        )

    write_py_shim(
        "sha256sum",
        "import hashlib, re, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == '-c':\n"
        "    src = sys.stdin.read() if (len(args) == 1 or args[1] == '-') else Path(args[1]).read_text(encoding='utf-8')\n"
        "    lines = src.splitlines()\n"
        "    if not any(ln.strip() for ln in lines):\n"
        "        print('sha256sum: no checksum lines', file=sys.stderr)\n"
        "        sys.exit(1)\n"
        "    for line in lines:\n"
        "        if not line:\n"
        "            continue\n"
        "        m = re.fullmatch(r'([0-9a-f]{64})  ([^\\r\\n]+)', line)\n"
        "        if not m:\n"
        "            print(f'sha256sum: malformed line: {line!r}', file=sys.stderr)\n"
        "            sys.exit(1)\n"
        "        expected, target = m.group(1), m.group(2)\n"
        "        p = Path(target)\n"
        "        if not p.is_file():\n"
        "            print(f'{target}: FAILED open or read', file=sys.stderr)\n"
        "            sys.exit(1)\n"
        "        actual = hashlib.sha256(p.read_bytes()).hexdigest()\n"
        "        if actual != expected:\n"
        "            print(f'{target}: FAILED (expected {expected}, got {actual})', file=sys.stderr)\n"
        "            sys.exit(1)\n"
        "        print(f'{target}: OK')\n"
        "else:\n"
        "    if args and args[0] == '--':\n"
        "        args = args[1:]\n"
        "    for target in args:\n"
        "        actual = hashlib.sha256(Path(target).read_bytes()).hexdigest()\n"
        "        sys.stdout.buffer.write(f'{actual}  {target}\\n'.encode('utf-8'))\n",
    )

    write_py_shim(
        "tar",
        "import os, sys, tarfile\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "assert '--no-same-owner' in args, f'Missing --no-same-owner: {args}'\n"
        "assert '--no-same-permissions' in args, f'Missing --no-same-permissions: {args}'\n"
        "archive = args[args.index('-xzf') + 1]\n"
        "dest = Path(args[args.index('-C') + 1])\n"
        "member_name = args[-1]\n"
        "with tarfile.open(archive, 'r:gz') as tf:\n"
        "    m = tf.getmember(member_name)\n"
        "    out = dest / member_name\n"
        "    if m.issym():\n"
        "        os.symlink(m.linkname, out)\n"
        "    elif m.isdir():\n"
        "        out.mkdir(parents=True, exist_ok=True)\n"
        "    else:\n"
        "        out.write_bytes(tf.extractfile(m).read())\n",
    )

    write_py_shim(
        "install",
        "import shutil, sys\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "assert args[0] == '-m' and args[1] == '0755', f'Unexpected install args: {args}'\n"
        "src, dst = Path(args[2]), Path(args[3])\n"
        "shutil.copyfile(src, dst)\n"
        "dst.chmod(0o755)\n",
    )

    write_py_shim(
        "npm",
        "import sys\n"
        "if sys.argv[1:] == ['--version']:\n"
        f"    print({npm_version!r})\n"
        "else:\n"
        "    raise AssertionError(f'Unexpected npm args in shim: {sys.argv[1:]}')\n",
    )

    real_node = shutil.which("node")
    if real_node:
        node_shim = bin_dir / "node"
        node_shim.write_text(
            f"#!/bin/sh\nexec {shlex.quote(Path(real_node).as_posix())} \"$@\"\n",
            encoding="utf-8",
            newline="\n",
        )
        node_shim.chmod(0o755)


class ReleaseWorkflowSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.jobs = _extract_job_sections(self.text)
        self.mcp_wf_text = MCP_REGISTRY_WORKFLOW.read_text(encoding="utf-8")
        self.mcp_wf_jobs = _extract_job_sections(self.mcp_wf_text)

    def _require_gnu_bash(self) -> str:
        bash = _find_gnu_bash()
        if not bash:
            if os.environ.get("CI") == "true":
                self.fail("GNU bash runtime must be available in CI")
            self.skipTest("GNU bash runtime not available in this environment")
        return bash

    def test_yaml_extractors_handle_comments_step_boundaries_and_dynamic_indentation(self) -> None:
        sample_uses = (
            "      - uses: actions/checkout@v4\n"
            "      - name: Quoted\n"
            '        uses: "actions/setup-node@v4"\n'
            "      # uses: actions/ignored-comment@v1\n"
        )
        self.assertEqual(USES_REF_RE.findall(sample_uses), ["actions/checkout@v4", "actions/setup-node@v4"])

        sample_wf = (
            "permissions:\n"
            "  contents: read\n"
            "jobs: # top-level jobs comment\n"
            "  job-a: # job comment\n"
            "    steps:\n"
            "      - name: Four-space run body\n"
            "        run: |\n"
            "            echo line1\n"
            "            echo line2\n"
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262\n"
            "      - name: Next step\n"
            "        run: |\n"
            "          echo other\n"
        )
        jobs = _extract_job_sections(sample_wf)
        self.assertEqual(list(jobs.keys()), ["job-a"])
        body = _extract_step_run_block(sample_wf, "Four-space run body")
        self.assertEqual(body, "echo line1\necho line2\n")
        self.assertNotIn("actions/checkout", _extract_step_block(sample_wf, "Four-space run body"))

        # Regex permission matchers catch whitespace/quoting variants and ignore YAML comments
        self.assertIsNotNone(ID_TOKEN_WRITE_RE.search('  id-token:  "write" # comment'))
        self.assertIsNone(ID_TOKEN_WRITE_RE.search("  # id-token: write"))
        self.assertIsNotNone(FORBIDDEN_TOP_PERM_RE.search("  id-token:  'write'"))
        self.assertIsNotNone(FORBIDDEN_TOP_PERM_RE.search("write-all"))
        self.assertIsNone(FORBIDDEN_TOP_PERM_RE.search("  contents: read\n  # id-token: write"))

    def test_all_oidc_workflows_enforce_scoped_permissions_and_sha_pinned_actions(self) -> None:
        workflow_files = sorted(
            list(WORKFLOWS_DIR.glob("*.yml")) + list(WORKFLOWS_DIR.glob("*.yaml"))
        )
        oidc_workflows = [
            wf
            for wf in workflow_files
            if ID_TOKEN_WRITE_RE.search(wf.read_text(encoding="utf-8"))
        ]
        oidc_names = {wf.name for wf in oidc_workflows}
        self.assertTrue(
            {"release.yml", "publish-mcp-registry.yml", "tier2-oidc-showcase.yml"}.issubset(oidc_names),
            f"Expected all OIDC workflows to be audited, discovered: {sorted(oidc_names)}",
        )

        for wf_path in oidc_workflows:
            text = wf_path.read_text(encoding="utf-8")
            with self.subTest(workflow=wf_path.name):
                top_perms = _extract_top_level_permissions(text)
                self.assertRegex(top_perms, r"^\s*contents\s*:\s*['\"]?read['\"]?\s*(?:#.*)?$")
                self.assertIsNone(
                    FORBIDDEN_TOP_PERM_RE.search(top_perms),
                    f"{wf_path.name} must not grant write/OIDC scopes at top-level permissions: {top_perms!r}",
                )

                self.assertNotIn("pull_request_target", text)
                self.assertNotIn("/releases/latest/download/", text)
                self.assertNotRegex(text, r"curl[^\n]*\|\s*(?:tar|sh|bash)\b")

                jobs = _extract_job_sections(text)
                self.assertGreater(len(jobs), 0, f"No jobs found in {wf_path.name}")
                for job_name, block in jobs.items():
                    uses_refs = USES_REF_RE.findall(block)
                    self.assertGreater(len(uses_refs), 0, f"Expected `uses:` in {wf_path.name}:{job_name}")
                    for ref in uses_refs:
                        if ref == "./" or ref.startswith("./"):
                            continue
                        self.assertRegex(
                            ref,
                            SHA_PINNED_ACTION_RE,
                            f"Action `{ref}` in {wf_path.name}:{job_name} must be pinned to a full 40-char commit SHA",
                        )

    def test_release_and_sibling_mcp_workflows_enforce_supply_chain_and_secret_isolation(self) -> None:
        expected_jobs = {"build-and-release", "publish-pypi", "publish-npm", "publish-mcp-registry"}
        self.assertEqual(set(self.jobs.keys()), expected_jobs)
        oidc_jobs = {name for name, block in self.jobs.items() if ID_TOKEN_WRITE_RE.search(block)}
        self.assertEqual(oidc_jobs, {"publish-pypi", "publish-npm", "publish-mcp-registry"})

        # build-and-release: Node 24, hash-pinned Python build toolchain, flattened SHA256SUMS.txt
        build_job = self.jobs["build-and-release"]
        self.assertIn('node-version: "24"', build_job)
        py_build_run = _extract_step_run_block(self.text, "Build Python sdist & wheel (vericrate)")
        self.assertNotIn("--upgrade pip", py_build_run)
        self.assertIn("--disable-pip-version-check", py_build_run)
        self.assertIn("--require-hashes", py_build_run)
        self.assertIn("--only-binary=:all:", py_build_run)
        self.assertIn("--no-isolation", py_build_run)
        self.assertRegex(py_build_run, r"build==\d+\.\d+\.\d+\s+--hash=sha256:[0-9a-f]{64}")
        self.assertRegex(py_build_run, r"setuptools==\d+\.\d+\.\d+\s+--hash=sha256:[0-9a-f]{64}")

        sums_run = _extract_step_run_block(self.text, "Generate SHA256SUMS.txt")
        self.assertIn("(cd release-artifacts/pypi && sha256sum -- *) > release-artifacts/SHA256SUMS.txt", sums_run)
        self.assertIn("(cd release-artifacts/npm && sha256sum -- *) >> release-artifacts/SHA256SUMS.txt", sums_run)

        # publish-pypi: boolean token check (no raw secret in shell step) + checksum check before publish
        pypi_job = self.jobs["publish-pypi"]
        check_pypi_block = _extract_step_block(self.text, "Determine PyPI publish mode")
        self.assertIn("PYPI_TOKEN_PRESENT: ${{ secrets.PYPI_API_TOKEN != '' }}", check_pypi_block)
        self.assertNotIn("PYPI_API_TOKEN: ${{ secrets.PYPI_API_TOKEN }}", check_pypi_block)
        self.assertLess(
            pypi_job.find("Verify PyPI artifact SHA-256 checksums"),
            pypi_job.find("Publish vericrate to PyPI via OIDC Trusted Publishing"),
        )

        # publish-npm: Node 24 native npm >= 11.5.1, zero `npm install -g`, verified tarballs, isolated OIDC vs token steps
        npm_job = self.jobs["publish-npm"]
        self.assertIn('node-version: "24"', npm_job)
        self.assertNotIn("npm install -g", npm_job)
        self.assertNotIn("actions/checkout@", npm_job)
        self.assertIn("actions/download-artifact@", npm_job)
        self.assertNotIn("(cd packages/cli", npm_job)
        self.assertNotIn("(cd packages/mcp", npm_job)
        self.assertIn("steps.npm-publish-oidc.outputs.published", npm_job)
        self.assertIn("steps.npm-publish-token.outputs.published", npm_job)

        oidc_npm_block = _extract_step_block(self.text, "Publish verified npm tarballs via OIDC Trusted Publishing")
        token_npm_block = _extract_step_block(self.text, "Publish verified npm tarballs via API token")
        self.assertNotIn("secrets.NPM_TOKEN", oidc_npm_block)
        self.assertIn('npm publish "release-artifacts/npm/vericrate-${VER}.tgz" --access public --provenance', oidc_npm_block)
        self.assertIn('npm publish "release-artifacts/npm/vericrate-mcp-${VER}.tgz" --access public --provenance', oidc_npm_block)
        self.assertIn("secrets.NPM_TOKEN", token_npm_block)
        self.assertIn('npm publish "release-artifacts/npm/vericrate-${VER}.tgz" --access public --provenance', token_npm_block)
        self.assertIn('npm publish "release-artifacts/npm/vericrate-mcp-${VER}.tgz" --access public --provenance', token_npm_block)

        # publish-mcp-registry: guarded polling sleep + byte-identical pinned mcp-publisher install in sibling workflow
        poll_script = _extract_step_python_heredoc(self.text, "Wait for @vericrate/mcp version propagation on npm registry")
        self.assertIn("if attempt < 60:", poll_script)

        release_mcp_install = _extract_step_run_block(self.text, "Install pinned mcp-publisher CLI (SHA-256 verified)")
        sibling_mcp_install = _extract_step_run_block(
            self.mcp_wf_text, "Install pinned mcp-publisher CLI (SHA-256 verified)"
        )
        self.assertEqual(
            sibling_mcp_install,
            release_mcp_install,
            "publish-mcp-registry.yml must share the exact byte-identical pinned mcp-publisher install step as release.yml",
        )
        self.assertIn("--connect-timeout 15 --max-time 120", release_mcp_install)
        self.assertIn("--no-same-owner --no-same-permissions", release_mcp_install)

        ver_match = re.search(r'MCP_PUBLISHER_VERSION="(v\d+\.\d+\.\d+)"', release_mcp_install)
        tgz_sha_match = re.search(r'MCP_PUBLISHER_TGZ_SHA256="([0-9a-f]{64})"', release_mcp_install)
        bin_sha_match = re.search(r'MCP_PUBLISHER_BIN_SHA256="([0-9a-f]{64})"', release_mcp_install)
        self.assertIsNotNone(ver_match)
        self.assertIsNotNone(tgz_sha_match)
        self.assertIsNotNone(bin_sha_match)

        idx_tgz_check = release_mcp_install.find(
            'printf \'%s  %s\\n\' "$MCP_PUBLISHER_TGZ_SHA256" "$ARCHIVE_PATH" | sha256sum -c -'
        )
        idx_tar = release_mcp_install.find(
            'tar --no-same-owner --no-same-permissions -xzf "$ARCHIVE_PATH" -C "$TMP_DIR" mcp-publisher'
        )
        idx_reg = release_mcp_install.find(
            'if [ ! -f "${TMP_DIR}/mcp-publisher" ] || [ -L "${TMP_DIR}/mcp-publisher" ]; then'
        )
        idx_bin_check = release_mcp_install.find(
            'printf \'%s  %s\\n\' "$MCP_PUBLISHER_BIN_SHA256" "${TMP_DIR}/mcp-publisher" | sha256sum -c -'
        )
        idx_install = release_mcp_install.find('install -m 0755 "${TMP_DIR}/mcp-publisher" ./mcp-publisher')
        idx_ver = release_mcp_install.find("./mcp-publisher --version 2>&1")
        self.assertTrue(
            0 < idx_tgz_check < idx_tar < idx_reg < idx_bin_check < idx_install < idx_ver,
            f"Unexpected mcp-publisher verification order: {(idx_tgz_check, idx_tar, idx_reg, idx_bin_check, idx_install, idx_ver)}",
        )

    def test_version_parity_heredocs_pass_repo_and_reject_mismatches(self) -> None:
        release_parity = _extract_step_python_heredoc(
            self.text, "Verify version parity across all 6 release files (7 fields)"
        )
        mcp_release_parity = _extract_step_python_heredoc(
            self.text, "Verify server.json version matches git tag and @vericrate/mcp"
        )
        mcp_sibling_parity = _extract_step_python_heredoc(
            self.mcp_wf_text, "Verify server.json, @vericrate/mcp & server.mjs parity"
        )

        # 1. Real repository passes all 3 parity scripts
        real_ver = tomllib.loads((ROOT / "packages" / "cli" / "pyproject.toml").read_text(encoding="utf-8"))[
            "project"
        ]["version"]
        real_env = dict(os.environ, GITHUB_REF=f"refs/tags/v{real_ver}", GITHUB_REF_NAME=f"v{real_ver}", TAG_NAME=f"v{real_ver}")
        for label, script in (
            ("release build parity", release_parity),
            ("release mcp parity", mcp_release_parity),
            ("sibling mcp parity", mcp_sibling_parity),
        ):
            res = subprocess.run([sys.executable, "-c", script], cwd=str(ROOT), env=real_env, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{label} failed on real repo: {res.stderr}")

        # 2. Synthetic workspace passes (even with decoy version outside SERVER_INFO) & rejects mismatches
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, version="1.2.3")
            env_ok = dict(os.environ, GITHUB_REF="refs/tags/v1.2.3", GITHUB_REF_NAME="v1.2.3", TAG_NAME="v1.2.3")
            for script in (release_parity, mcp_release_parity, mcp_sibling_parity):
                res = subprocess.run([sys.executable, "-c", script], cwd=str(ws), env=env_ok, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)

            # Wrong git tag -> fail closed
            env_bad_tag = dict(os.environ, GITHUB_REF="refs/tags/v9.9.9", GITHUB_REF_NAME="v9.9.9", TAG_NAME="v9.9.9")
            for script in (release_parity, mcp_release_parity, mcp_sibling_parity):
                res = subprocess.run([sys.executable, "-c", script], cwd=str(ws), env=env_bad_tag, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)

        # 3. SERVER_INFO.version mismatch (even though decoy outside SERVER_INFO matches 1.2.3) -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, version="1.2.3")
            (ws / "packages" / "mcp" / "server.mjs").write_text(
                'const DECOY = { version: "1.2.3" };\n'
                'export const SERVER_INFO = { name: "vericrate-mcp", version: "1.2.4" };\n',
                encoding="utf-8",
            )
            env_ok = dict(os.environ, GITHUB_REF="refs/tags/v1.2.3", GITHUB_REF_NAME="v1.2.3", TAG_NAME="v1.2.3")
            for script in (release_parity, mcp_release_parity, mcp_sibling_parity):
                res = subprocess.run([sys.executable, "-c", script], cwd=str(ws), env=env_ok, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)

        # 4. mcpName mismatch -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, version="1.2.3")
            mcp_pkg = json.loads((ws / "packages" / "mcp" / "package.json").read_text(encoding="utf-8"))
            mcp_pkg["mcpName"] = "io.github.other/spoof"
            (ws / "packages" / "mcp" / "package.json").write_text(json.dumps(mcp_pkg), encoding="utf-8")
            env_ok = dict(os.environ, GITHUB_REF="refs/tags/v1.2.3", GITHUB_REF_NAME="v1.2.3", TAG_NAME="v1.2.3")
            for script in (release_parity, mcp_release_parity, mcp_sibling_parity):
                res = subprocess.run([sys.executable, "-c", script], cwd=str(ws), env=env_ok, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("mcpName", res.stderr)

        # 5. server.json packages[0].identifier mismatch -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, version="1.2.3")
            srv = json.loads((ws / "server.json").read_text(encoding="utf-8"))
            srv["packages"][0]["identifier"] = "@other/mcp"
            (ws / "server.json").write_text(json.dumps(srv), encoding="utf-8")
            env_ok = dict(os.environ, GITHUB_REF="refs/tags/v1.2.3", GITHUB_REF_NAME="v1.2.3", TAG_NAME="v1.2.3")
            for script in (release_parity, mcp_release_parity, mcp_sibling_parity):
                res = subprocess.run([sys.executable, "-c", script], cwd=str(ws), env=env_ok, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("identifier", res.stderr)

        # 6. Both mcpName and server.json name missing/empty (None == None trap) -> fail closed
        for missing_kind in ("missing_mcp_name", "missing_identifier"):
            with self.subTest(parity_empty=missing_kind), tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                _seed_release_workspace(ws, version="1.2.3")
                mcp_pkg = json.loads((ws / "packages" / "mcp" / "package.json").read_text(encoding="utf-8"))
                srv = json.loads((ws / "server.json").read_text(encoding="utf-8"))
                if missing_kind == "missing_mcp_name":
                    mcp_pkg.pop("mcpName")
                    srv.pop("name")
                else:
                    mcp_pkg.pop("name")
                    srv["packages"][0].pop("identifier")
                (ws / "packages" / "mcp" / "package.json").write_text(json.dumps(mcp_pkg), encoding="utf-8")
                (ws / "server.json").write_text(json.dumps(srv), encoding="utf-8")
                env_ok = dict(os.environ, GITHUB_REF="refs/tags/v1.2.3", GITHUB_REF_NAME="v1.2.3", TAG_NAME="v1.2.3")
                for script in (release_parity, mcp_release_parity, mcp_sibling_parity):
                    res = subprocess.run([sys.executable, "-c", script], cwd=str(ws), env=env_ok, capture_output=True, text=True)
                    self.assertNotEqual(res.returncode, 0, f"Expected failure for {missing_kind}")

    def test_mcp_publisher_install_bash_script_executes_and_fails_closed_under_gnu_bash(self) -> None:
        bash = self._require_gnu_bash()

        raw_script = _extract_step_run_block(self.text, "Install pinned mcp-publisher CLI (SHA-256 verified)")
        ver = re.search(r'MCP_PUBLISHER_VERSION="(v\d+\.\d+\.\d+)"', raw_script).group(1)
        ver_num = ver.removeprefix("v")
        major, minor, patch = (int(x) for x in ver_num.split("."))
        wrong_ver = f"{major}.{minor}.{patch - 1 if patch > 0 else patch + 1}"
        spoof_ver = f"{ver_num}0"

        tgz_sha = re.search(r'MCP_PUBLISHER_TGZ_SHA256="([0-9a-f]{64})"', raw_script).group(1)
        bin_sha = re.search(r'MCP_PUBLISHER_BIN_SHA256="([0-9a-f]{64})"', raw_script).group(1)
        expected_url = (
            f"https://github.com/modelcontextprotocol/registry/releases/download/{ver}/mcp-publisher_linux_amd64.tar.gz"
        )

        # 1. Verbatim script passes `bash -n`
        with tempfile.TemporaryDirectory() as tmp:
            verbatim_path = Path(tmp) / "install_mcp_publisher.sh"
            verbatim_path.write_text(raw_script, encoding="utf-8", newline="\n")
            syntax = subprocess.run([bash, "-n", str(verbatim_path)], capture_output=True, text=True)
            self.assertEqual(syntax.returncode, 0, f"bash -n failed: {syntax.stderr}")

        def run_case(
            archive_entry: bytes | tuple[str, str],
            *,
            tamper_archive_hash: bool = False,
            tamper_binary_hash: bool = False,
        ) -> tuple[subprocess.CompletedProcess[str], bool]:
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp) / "ws"
                ws.mkdir()
                archive = Path(tmp) / "mcp-publisher_linux_amd64.tar.gz"
                _write_tgz(archive, {"mcp-publisher": archive_entry})
                actual_tgz_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
                actual_bin_sha = (
                    hashlib.sha256(archive_entry).hexdigest()
                    if isinstance(archive_entry, (bytes, bytearray))
                    else "a" * 64
                )

                expected_tgz_sha = ("0" * 64) if tamper_archive_hash else actual_tgz_sha
                expected_bin_sha = ("f" * 64) if tamper_binary_hash else actual_bin_sha

                patched = raw_script.replace(tgz_sha, expected_tgz_sha).replace(bin_sha, expected_bin_sha)
                script_file = Path(tmp) / "run.sh"
                script_file.write_text(patched, encoding="utf-8", newline="\n")

                bin_dir = Path(tmp) / "shims"
                _install_mock_posix_shims(bin_dir, archive_source=archive, expected_url=expected_url)

                env = dict(os.environ)
                env["PATH"] = f"{_to_bash_path(bin_dir)}:{_to_bash_path(Path(bash).parent)}:/usr/bin:/bin"

                res = subprocess.run(
                    [bash, str(script_file)],
                    cwd=str(ws),
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertFalse((ws / ".mock-tmp").exists(), "trap did not clean up TMP_DIR")
                return res, (ws / "mcp-publisher").exists()

        # 2. Valid archive + valid binary + exact Go log.Printf stderr output -> PASS & installed
        valid_bin = (
            f"#!/bin/sh\n"
            f"echo '2026/12/23 05:30:00 mcp-publisher {ver_num} (commit: deadbeef, built: 2026-12-19T17:58:44Z)' >&2\n"
        ).encode("utf-8")
        res, exists = run_case(valid_bin)
        self.assertEqual(res.returncode, 0, f"Expected pass; stdout={res.stdout!r}, stderr={res.stderr!r}")
        self.assertTrue(exists)
        self.assertIn(f"mcp-publisher {ver_num}", res.stdout)

        # 3. Valid multiline version output -> PASS
        multiline_bin = f"#!/bin/sh\nprintf 'mcp-publisher {ver_num}\\ncommit: deadbeef\\n'\n".encode("utf-8")
        res, exists = run_case(multiline_bin)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(exists)

        # 4. Tampered archive SHA-256 -> FAIL CLOSED before extraction
        res, exists = run_case(valid_bin, tamper_archive_hash=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(exists)

        # 5. Tampered binary SHA-256 -> FAIL CLOSED before install
        res, exists = run_case(valid_bin, tamper_binary_hash=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(exists)

        # 6. Directory entry extracted at mcp-publisher -> FAIL CLOSED on regular-file guard (all OSes)
        res, exists = run_case(("dir", ""))
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(exists)
        self.assertIn("not a regular file", res.stdout + res.stderr)

        # 7. Symlink entry extracted at mcp-publisher -> FAIL CLOSED on symlink guard (when OS supports symlinks)
        if _can_create_symlinks():
            res, exists = run_case(("symlink", "/bin/sh"))
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse(exists)
            self.assertIn("not a regular file", res.stdout + res.stderr)

        # 8. Version prefix spoof (`{ver_num}0`) -> FAIL CLOSED and removes ./mcp-publisher
        spoof_bin = (
            f"#!/bin/sh\n"
            f"echo '2026/12/23 05:30:00 mcp-publisher {spoof_ver} (commit: deadbeef, built: now)' >&2\n"
        ).encode("utf-8")
        res, exists = run_case(spoof_bin)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(exists)
        self.assertIn("Unexpected mcp-publisher version output", res.stdout + res.stderr)

        # 9. Wrong version -> FAIL CLOSED and removes ./mcp-publisher
        wrong_ver_bin = (
            f"#!/bin/sh\n"
            f"echo '2026/12/23 05:30:00 mcp-publisher {wrong_ver} (commit: deadbeef, built: now)' >&2\n"
        ).encode("utf-8")
        res, exists = run_case(wrong_ver_bin)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(exists)

        # 10. Non-zero exit from `--version` -> FAIL CLOSED and removes ./mcp-publisher
        failing_bin = b"#!/bin/sh\necho 'crash' >&2\nexit 2\n"
        res, exists = run_case(failing_bin)
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(exists)

    def test_sha256sums_generation_and_publish_checksum_verification_scripts_under_gnu_bash(self) -> None:
        bash = self._require_gnu_bash()

        gen_script = _extract_step_run_block(self.text, "Generate SHA256SUMS.txt")
        pypi_verify_script = _extract_step_run_block(self.text, "Verify PyPI artifact SHA-256 checksums")
        npm_verify_script = _extract_step_run_block(self.text, "Verify npm tarball SHA-256 checksums and CLI floor")

        # Syntax check every shell `run: |` step in release.yml and publish-mcp-registry.yml verbatim
        with tempfile.TemporaryDirectory() as tmp:
            for wf_label, wf_text in (("release", self.text), ("mcp", self.mcp_wf_text)):
                for idx, step_name in enumerate(re.findall(r"^\s*-\s+name:\s+(.+)$", wf_text, flags=re.MULTILINE)):
                    step_block = _extract_step_block(wf_text, step_name.strip())
                    if not re.search(r"^\s+run:\s*\|-?\s*$", step_block, flags=re.MULTILINE):
                        continue
                    body = _extract_step_run_block(wf_text, step_name.strip())
                    p = Path(tmp) / f"{wf_label}_{idx}.sh"
                    p.write_text(body, encoding="utf-8", newline="\n")
                    res = subprocess.run([bash, "-n", str(p)], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, f"bash -n failed for {wf_label}:{step_name}: {res.stderr}")

        def run_bash(
            script: str, ws: Path, *, npm_version: str = "11.21.3", tag_name: str = "v0.2.4"
        ) -> subprocess.CompletedProcess[str]:
            with tempfile.TemporaryDirectory() as shim_tmp:
                bin_dir = Path(shim_tmp) / "shims"
                _install_mock_posix_shims(bin_dir, npm_version=npm_version)
                sf = Path(shim_tmp) / "step.sh"
                sf.write_text(script, encoding="utf-8", newline="\n")
                env = dict(os.environ)
                env["TAG_NAME"] = tag_name
                env["PATH"] = f"{_to_bash_path(bin_dir)}:{_to_bash_path(Path(bash).parent)}:/usr/bin:/bin"
                res = subprocess.run([bash, str(sf)], cwd=str(ws), env=env, capture_output=True, text=True)
                self.assertFalse((ws / ".mock-tmp-file").exists(), "trap did not clean up SUMS_FILE")
                return res

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, version="0.2.4", with_valid_archives=True)

            # 1. Generate SHA256SUMS.txt -> produces 4 flat basename entries
            res = run_bash(gen_script, ws)
            self.assertEqual(res.returncode, 0, res.stderr)
            sums_path = ws / "release-artifacts" / "SHA256SUMS.txt"
            sums_lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(sums_lines), 4, sums_lines)
            for ln in sums_lines:
                self.assertRegex(ln, r"^[0-9a-f]{64}  [A-Za-z0-9._+-]+$", f"Non-canonical SHA256SUMS line: {ln!r}")
                fname = ln[66:]
                self.assertNotIn("/", fname, f"SHA256SUMS.txt must contain bare basenames, got {fname!r}")

            # 2. Verify flattened GitHub Release asset layout works directly with `sha256sum -c SHA256SUMS.txt`
            flat = Path(tmp) / "flat-release"
            flat.mkdir()
            for f in (ws / "release-artifacts" / "pypi").iterdir():
                shutil.copyfile(f, flat / f.name)
            for f in (ws / "release-artifacts" / "npm").iterdir():
                shutil.copyfile(f, flat / f.name)
            shutil.copyfile(sums_path, flat / "SHA256SUMS.txt")
            flat_res = run_bash("sha256sum -c SHA256SUMS.txt\n", flat)
            self.assertEqual(flat_res.returncode, 0, flat_res.stderr)

            # 3. Valid PyPI & npm verification pass (including SemVer prerelease > 11.5.1)
            self.assertEqual(run_bash(pypi_verify_script, ws).returncode, 0)
            self.assertEqual(run_bash(npm_verify_script, ws, npm_version="11.5.1").returncode, 0)
            self.assertEqual(run_bash(npm_verify_script, ws, npm_version="11.5.2-rc.1").returncode, 0)
            self.assertEqual(run_bash(npm_verify_script, ws, npm_version="11.21.3").returncode, 0)

            # 4. npm CLI below 11.5.1, prerelease of 11.5.1, or malformed version -> fail closed
            for bad_npm in ("11.5.0", "10.9.9", "11.5.1-rc.1", "12.bad.ver", "11.6", ""):
                with self.subTest(bad_npm_version=bad_npm):
                    self.assertNotEqual(run_bash(npm_verify_script, ws, npm_version=bad_npm).returncode, 0)

            # 5. Extra hidden file in npm/ or pypi/ -> fail closed
            rogue_npm = ws / "release-artifacts" / "npm" / ".env"
            rogue_npm.write_text("SECRET=1\n", encoding="utf-8")
            self.assertNotEqual(run_bash(npm_verify_script, ws).returncode, 0)
            rogue_npm.unlink()

            rogue_pypi = ws / "release-artifacts" / "pypi" / "extra.whl"
            rogue_pypi.write_bytes(b"x")
            self.assertNotEqual(run_bash(pypi_verify_script, ws).returncode, 0)
            rogue_pypi.unlink()

            # 6. Crafted SHA256SUMS.txt (duplicate, rogue extra line, malformed line, single-space/tab, CRLF) -> fail closed
            orig_sums = sums_path.read_text(encoding="utf-8")
            crafted_sums_cases = {
                "duplicate": orig_sums + sums_lines[0] + "\n",
                "rogue_5th_line": orig_sums + ("a" * 64) + "  rogue-extra.tgz\n",
                "malformed_junk": orig_sums + "MALFORMED JUNK LINE\n",
                "single_space": orig_sums.replace("  ", " ", 1),
                "tab_delimiter": orig_sums.replace("  ", "\t", 1),
                "crlf": orig_sums.replace("\n", "\r\n"),
            }
            for label, payload in crafted_sums_cases.items():
                with self.subTest(crafted_sums=label):
                    sums_path.write_bytes(payload.encode("utf-8"))
                    self.assertNotEqual(run_bash(pypi_verify_script, ws).returncode, 0)
                    self.assertNotEqual(run_bash(npm_verify_script, ws).returncode, 0)
            sums_path.write_text(orig_sums, encoding="utf-8")

            # 7. Tampered tarball bytes -> fail closed
            cli_tgz = ws / "release-artifacts" / "npm" / "vericrate-0.2.4.tgz"
            cli_tgz.write_bytes(cli_tgz.read_bytes() + b"tamper")
            self.assertNotEqual(run_bash(npm_verify_script, ws).returncode, 0)

    def test_packaging_manifests_declare_every_bundled_cli_schema_and_root_parity(self) -> None:
        root_schema_dir = ROOT / "schemas"
        cli_schema_dir = ROOT / "packages" / "cli" / "vericrate_cli" / "schemas"

        root_schemas = sorted(p.name for p in root_schema_dir.glob("*.json"))
        schema_names = sorted(p.name for p in cli_schema_dir.glob("*.json"))
        self.assertIn("verified-item.schema.json", root_schemas)
        self.assertIn("verified-item.schema.json", schema_names)
        self.assertIn("tier0-prompt-injection-rules.json", schema_names)

        for name in root_schemas:
            self.assertIn(name, schema_names, f"Root schemas/{name} missing from packages/cli/vericrate_cli/schemas/")
            self.assertEqual(
                (root_schema_dir / name).read_bytes(),
                (cli_schema_dir / name).read_bytes(),
                f"Root schemas/{name} differs from CLI bundled copy",
            )

        # Verify all real repo schemas & MCP fallback catalog are strict UTF-8 without BOM
        for p in [cli_schema_dir / name for name in schema_names] + [
            ROOT / "packages" / "mcp" / "catalog.fallback.json"
        ]:
            raw = p.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), f"Unexpected UTF-8 BOM in {p}")
            json.loads(raw.decode("utf-8"))

        pyproject = tomllib.loads((ROOT / "packages" / "cli" / "pyproject.toml").read_text(encoding="utf-8"))
        pkg_data = set(pyproject["tool"]["setuptools"]["package-data"]["vericrate_cli"])
        cli_pkg = json.loads((ROOT / "packages" / "cli" / "package.json").read_text(encoding="utf-8"))
        npm_files = set(cli_pkg["files"])

        for name in schema_names:
            self.assertTrue(
                f"schemas/{name}" in pkg_data or "schemas/*.json" in pkg_data,
                f"packages/cli/pyproject.toml missing schemas/{name}",
            )
            self.assertTrue(
                f"vericrate_cli/schemas/{name}" in npm_files or "vericrate_cli/schemas/*.json" in npm_files,
                f"packages/cli/package.json missing vericrate_cli/schemas/{name}",
            )

    def test_archive_verification_script_passes_valid_and_rejects_security_and_hygiene_edge_cases(self) -> None:
        script = _extract_step_python_heredoc(
            self.text, "Verify built PyPI & npm archives (schemas, fallback catalog & hygiene)"
        )

        def run_script(cwd: Path) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-c", script],
                cwd=str(cwd),
                capture_output=True,
                text=True,
            )

        # 1. Valid wheel + sdist + CLI npm tarball + MCP npm tarball -> PASS
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, with_valid_archives=True)
            res = run_script(ws)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Verified schemas/*.json", res.stdout)

        # 2. Wheel missing tier0-prompt-injection-rules.json -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            _write_wheel(
                ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                {"vericrate_cli/schemas/verified-item.schema.json": schemas["verified-item.schema.json"]},
            )
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Wheel schemas mismatch", res.stderr)

        # 3. Wheel with duplicate schema OR non-schema member -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            _write_wheel(
                ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                [
                    ("vericrate_cli/cli.py", b"print(1)\n", stat.S_IFREG | 0o644),
                    ("vericrate_cli/cli.py", b"print(2)\n", stat.S_IFREG | 0o644),
                ]
                + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
            )
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Duplicate wheel member", res.stderr)

        # 3b. Wheel case-insensitive collision (Windows/macOS overwrite attack) -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            _write_wheel(
                ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                [("vericrate_cli/SCHEMAS/verified-item.schema.json", b'{"pwned":true}', stat.S_IFREG | 0o644)]
                + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
            )
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Case-colliding wheel member", res.stderr)

        # 4. Wheel `vericrate_cli/schemas/` dir entry with S_IFLNK mode -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            _write_wheel(
                ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                [("vericrate_cli/schemas/", b"", stat.S_IFLNK | 0o777)]
                + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
            )
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Non-directory file mode", res.stderr)

        # 5. Wheel `vericrate_cli/schemas/` dir entry with non-zero payload -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            _write_wheel(
                ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                [("vericrate_cli/schemas/", b"payload", stat.S_IFDIR | 0o755)]
                + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
            )
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Non-empty directory entry", res.stderr)

        # 6. Wheel non-schema member (`vericrate_cli/cli.py`) with S_IFLNK mode -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            _write_wheel(
                ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                [("vericrate_cli/cli.py", b"/etc/passwd", stat.S_IFLNK | 0o777)]
                + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
            )
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Non-regular file mode", res.stderr)

        # 7. Wheel rogue extra schema & drifted schema bytes -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            entries = {f"vericrate_cli/schemas/{k}": v for k, v in schemas.items()}
            entries["vericrate_cli/schemas/rogue.json"] = b'{"rogue":true}\n'
            _write_wheel(ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl", entries)
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Wheel schemas mismatch", res.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            tampered = dict(schemas)
            tampered["verified-item.schema.json"] = b'{"tampered":true}\n'
            _write_wheel(
                ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                {f"vericrate_cli/schemas/{k}": v for k, v in tampered.items()},
            )
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("Content mismatch", res.stderr)

        # 8. Strict UTF-8 (UTF-8 BOM in schema JSON) -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            bom_bytes = b"\xef\xbb\xbf" + schemas["verified-item.schema.json"]
            (ws / "schemas" / "verified-item.schema.json").write_bytes(bom_bytes)
            (ws / "packages" / "cli" / "vericrate_cli" / "schemas" / "verified-item.schema.json").write_bytes(bom_bytes)
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("BOM", res.stderr)

        # 9. Sdist parent symlink, hardlink (LNKTYPE), path traversal, sdist root mismatch, colon, and PAX NUL byte -> fail closed
        sdist_attacks: list[tuple[str, list[tuple[str, bytes | tuple[str, str]]], str]] = [
            (
                "parent symlink",
                [("vericrate-0.2.4/vericrate_cli", ("symlink", "/tmp"))],
                "Non-regular/non-directory tar member",
            ),
            (
                "hardlink LNKTYPE",
                [("vericrate-0.2.4/hardlink.py", ("hardlink", "/etc/passwd"))],
                "Non-regular/non-directory tar member",
            ),
            (
                "path traversal",
                [("vericrate-0.2.4/../evil.txt", b"x")],
                "Path traversal member",
            ),
            (
                "sdist root mismatch",
                [("vericrate-9.9.9/vericrate_cli/schemas/verified-item.schema.json", b"{}")],
                "Unexpected archive root",
            ),
            (
                "drive letter colon",
                [("vericrate-0.2.4/C:evil.py", b"x")],
                "Colon/drive-letter",
            ),
        ]
        for label, extra_entries, expected_err in sdist_attacks:
            with self.subTest(sdist_attack=label), tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                schemas = _seed_release_workspace(ws, with_valid_archives=True)
                base_entries = [(f"vericrate-0.2.4/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()]
                if label == "parent symlink":
                    payload = extra_entries + base_entries
                else:
                    payload = base_entries + extra_entries
                _write_tgz(ws / "release-artifacts" / "pypi" / "vericrate-0.2.4.tar.gz", payload)
                res = run_script(ws)
                self.assertNotEqual(res.returncode, 0, f"Expected failure for {label}")
                self.assertIn(expected_err, res.stderr)

        # 9b. Real crafted PAX tar archive with embedded NUL byte in member path -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            raw_tar = io.BytesIO()
            with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for k, v in schemas.items():
                    ti = tarfile.TarInfo(f"vericrate-0.2.4/vericrate_cli/schemas/{k}")
                    ti.size = len(v)
                    tf.addfile(ti, io.BytesIO(v))
                long_name = "vericrate-0.2.4/" + ("a" * 90) + "badXname.py"
                ti_nul = tarfile.TarInfo(long_name)
                ti_nul.size = 1
                tf.addfile(ti_nul, io.BytesIO(b"x"))
            patched_tar = raw_tar.getvalue().replace(b"badXname.py", b"bad\x00name.py")
            (ws / "release-artifacts" / "pypi" / "vericrate-0.2.4.tar.gz").write_bytes(gzip.compress(patched_tar))
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0, "Expected failure for PAX tar NUL byte member")
            self.assertIn("NUL byte", res.stderr)

        # 10. CLI & MCP npm tarballs: parent symlink, hardlink, server.mjs symlink/missing, drifted fallback, duplicate `./` path, file shadows parent dir
        npm_attacks: list[tuple[str, str, list[tuple[str, bytes | tuple[str, str]]], str]] = [
            (
                "cli parent symlink",
                "vericrate-0.2.4.tgz",
                [("package/vericrate_cli", ("symlink", "/tmp"))],
                "Non-regular/non-directory tar member",
            ),
            (
                "cli hardlink",
                "vericrate-0.2.4.tgz",
                [("package/evil.py", ("hardlink", "package/package.json"))],
                "Non-regular/non-directory tar member",
            ),
            (
                "cli file shadows parent dir",
                "vericrate-0.2.4.tgz",
                [("package/vericrate_cli", b"not-a-dir")],
                "shadows parent directory",
            ),
            (
                "cli case-colliding file shadows parent dir",
                "vericrate-0.2.4.tgz",
                [("package/VERICRATE_CLI", b"not-a-dir")],
                "shadows parent directory",
            ),
            (
                "cli duplicate via dot-slash",
                "vericrate-0.2.4.tgz",
                [("package/vericrate_cli/schemas/verified-item.schema.json", b'{"dup":true}')],
                "Duplicate tar member",
            ),
            (
                "mcp case-colliding SERVER.MJS",
                "vericrate-mcp-0.2.4.tgz",
                [("package/SERVER.MJS", b"evil();\n")],
                "Case-colliding tar member",
            ),
            (
                "mcp server.mjs symlink",
                "vericrate-mcp-0.2.4.tgz",
                [("package/server.mjs", ("symlink", "/etc/passwd"))],
                "Non-regular/non-directory tar member",
            ),
            (
                "mcp missing server.mjs",
                "vericrate-mcp-0.2.4.tgz",
                [],
                "Missing package/server.mjs",
            ),
            (
                "mcp drifted catalog.fallback.json",
                "vericrate-mcp-0.2.4.tgz",
                [("package/catalog.fallback.json", b'{"stale":true}\n')],
                "Content mismatch",
            ),
            (
                "mcp trailing symlink on fallback",
                "vericrate-mcp-0.2.4.tgz",
                [("package/catalog.fallback.json", ("symlink", "/etc/passwd"))],
                "Duplicate tar member",
            ),
        ]
        for label, target_tgz, attack_entries, expected_err in npm_attacks:
            with self.subTest(npm_attack=label), tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                schemas = _seed_release_workspace(ws, with_valid_archives=True)
                fb_bytes = (ws / "packages" / "mcp" / "catalog.fallback.json").read_bytes()
                srv_bytes = (ws / "packages" / "mcp" / "server.mjs").read_bytes()
                if target_tgz == "vericrate-0.2.4.tgz":
                    base = [(f"./package/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()]
                    _write_tgz(ws / "release-artifacts" / "npm" / target_tgz, base + attack_entries)
                else:
                    if label == "mcp server.mjs symlink":
                        entries = attack_entries + [("package/catalog.fallback.json", fb_bytes)]
                    elif label == "mcp missing server.mjs":
                        entries = [("package/catalog.fallback.json", fb_bytes)]
                    elif label == "mcp drifted catalog.fallback.json":
                        entries = [("package/server.mjs", srv_bytes)] + attack_entries
                    else:
                        entries = [
                            ("package/server.mjs", srv_bytes),
                            ("package/catalog.fallback.json", fb_bytes),
                        ] + attack_entries
                    _write_tgz(ws / "release-artifacts" / "npm" / target_tgz, entries)
                res = run_script(ws)
                self.assertNotEqual(res.returncode, 0, f"Expected failure for {label}")
                self.assertIn(expected_err, res.stderr)

        # 11. Archive-wide hygiene across all 4 archives (.agents/, tmp/, .git/, .env, .env.local, *.pem, *.key, *.p12, *-bundle.json)
        hygiene_cases = [
            (".agents/local/blocklist.json", "Forbidden clean-room/temp member"),
            ("tmp/debug.log", "Forbidden clean-room/temp member"),
            (".git/config", "Forbidden clean-room/temp member"),
            (".env", "Forbidden secret .env member"),
            (".env.local", "Forbidden secret .env member"),
            ("certs/server.pem", "Forbidden key/cert member"),
            ("private.key", "Forbidden key/cert member"),
            ("keystore.p12", "Forbidden key/cert member"),
            ("pro-pack-bundle.json", "Forbidden gated bundle member"),
        ]
        for rel_bad, expected_err in hygiene_cases:
            for target_kind in ("wheel", "sdist", "cli_tgz", "mcp_tgz"):
                with self.subTest(hygiene=rel_bad, archive=target_kind), tempfile.TemporaryDirectory() as tmp:
                    ws = Path(tmp)
                    schemas = _seed_release_workspace(ws, with_valid_archives=True)
                    fb_bytes = (ws / "packages" / "mcp" / "catalog.fallback.json").read_bytes()
                    srv_bytes = (ws / "packages" / "mcp" / "server.mjs").read_bytes()
                    if target_kind == "wheel":
                        _write_wheel(
                            ws / "release-artifacts" / "pypi" / "vericrate-0.2.4-py3-none-any.whl",
                            [(rel_bad, b"secret", stat.S_IFREG | 0o644)]
                            + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
                        )
                    elif target_kind == "sdist":
                        _write_tgz(
                            ws / "release-artifacts" / "pypi" / "vericrate-0.2.4.tar.gz",
                            [(f"vericrate-0.2.4/{rel_bad}", b"secret")]
                            + [(f"vericrate-0.2.4/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()],
                        )
                    elif target_kind == "cli_tgz":
                        _write_tgz(
                            ws / "release-artifacts" / "npm" / "vericrate-0.2.4.tgz",
                            [(f"package/{rel_bad}", b"secret")]
                            + [(f"package/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()],
                        )
                    else:
                        _write_tgz(
                            ws / "release-artifacts" / "npm" / "vericrate-mcp-0.2.4.tgz",
                            [
                                (f"package/{rel_bad}", b"secret"),
                                ("package/server.mjs", srv_bytes),
                                ("package/catalog.fallback.json", fb_bytes),
                            ],
                        )
                    res = run_script(ws)
                    self.assertNotEqual(res.returncode, 0, f"Expected hygiene failure for {target_kind}:{rel_bad}")
                    self.assertIn(expected_err, res.stderr)

        # 12. `.env.example` is explicitly allowed by hygiene policy
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_release_workspace(ws, with_valid_archives=True)
            _write_tgz(
                ws / "release-artifacts" / "npm" / "vericrate-0.2.4.tgz",
                [("package/.env.example", b"EXAMPLE=1\n")]
                + [(f"package/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()],
            )
            res = run_script(ws)
            self.assertEqual(res.returncode, 0, res.stderr)

        # 13. Archive filename version mismatch vs manifest -> fail closed
        for kind, old_rel, new_rel in (
            ("wheel", "release-artifacts/pypi/vericrate-0.2.4-py3-none-any.whl", "release-artifacts/pypi/vericrate-9.9.9-py3-none-any.whl"),
            ("sdist", "release-artifacts/pypi/vericrate-0.2.4.tar.gz", "release-artifacts/pypi/vericrate-9.9.9.tar.gz"),
            ("cli_tgz", "release-artifacts/npm/vericrate-0.2.4.tgz", "release-artifacts/npm/vericrate-9.9.9.tgz"),
            ("mcp_tgz", "release-artifacts/npm/vericrate-mcp-0.2.4.tgz", "release-artifacts/npm/vericrate-mcp-9.9.9.tgz"),
        ):
            with self.subTest(version_mismatch=kind), tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                _seed_release_workspace(ws, with_valid_archives=True)
                (ws / old_rel).rename(ws / new_rel)
                res = run_script(ws)
                self.assertNotEqual(res.returncode, 0, f"Expected version mismatch failure for {kind}")

        # 14. Root schema drift & uncopied extra root schema -> fail closed
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, with_valid_archives=True)
            (ws / "schemas" / "verified-item.schema.json").write_bytes(b'{"drifted":true}\n')
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("differs", res.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_release_workspace(ws, with_valid_archives=True)
            (ws / "schemas" / "new-extra.schema.json").write_bytes(b'{"type":"object"}\n')
            res = run_script(ws)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("new-extra.schema.json", res.stderr)


if __name__ == "__main__":
    unittest.main()
