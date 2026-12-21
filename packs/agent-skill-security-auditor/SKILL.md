# Third-Party Agent Skill & MCP Security Auditor (`agent-skill-security-auditor`)

> **EN:** Deterministic, read-only static security gate for screening third-party `SKILL.md` files, Cursor `.mdc` rules, `mcp.json` server definitions, and downloaded skill folders before mounting them into your IDE or agent workspace.
> **KO:** 외부 `SKILL.md`, Cursor `.mdc`, `mcp.json` 및 스킬 폴더 장착 전 숨은 유니코드·프롬프트 인젝션·원격 셸 실행·자격 증명 탈취·과도한 MCP 권한을 정적으로 차단하는 Fail-Closed 보안 감사 매뉴얼입니다.

---

## 1. When to Use

Run this pack **before** enabling, copying, or merging any external or unverified AI agent artifact:

- **Third-Party Skills (`SKILL.md` / `AGENTS.md`):** Before adding community skills to Claude Code, Codex, Antigravity, or team prompt repositories.
- **Cursor Project Rules (`.cursor/rules/*.mdc`):** Before accepting PRs or copying `.mdc` rules with `alwaysApply: true` or broad globs.
- **MCP Server Manifests (`mcp.json`):** Before registering local or remote `mcpServers` entries in Cursor, Claude Desktop, or workspace configs.
- **Downloaded Skill Bundles (Directory Mode):** When auditing a whole repository folder containing mixed `.md`, `.mdc`, `.json`, `.yaml`, and `.txt` files in one pass.
- **CI Preflight Gate:** As a zero-dependency, read-only pull-request check (`python -I verify.py <path>`) preventing supply-chain regressions.

---

## 2. Supported Inputs & CLI Invocation

| Input Format | Target Examples | Auto-Detected Mode | CLI Command |
| :--- | :--- | :--- | :--- |
| Markdown / Text Skill | `SKILL.md`, `AGENTS.md`, `*.txt` | `markdown_text` | `python -I verify.py ./SKILL.md` |
| Cursor Rule File | `.cursor/rules/*.mdc` | `cursor_rule` | `python -I verify.py .cursor/rules/review.mdc` |
| MCP Server Config | `mcp.json` (`mcpServers` key) | `mcp_json` | `python -I verify.py ./mcp.json` |
| Skill Directory | `./third-party-skill-dir` | `directory` | `python -I verify.py ./third-party-skill-dir` |
| VeriCrate Bundle JSON | `{"skill_text", "mcp_config"}` | `skill_json` | `python -I verify.py ./target.json` |
| Built-In Self-Test | Bundled fixtures + Unicode checks | `self_test` | `python -I verify.py --self-test` |

- **Exit Codes:** `0` = cleared (`ok: true`, `risk_level: "none"`, `findings: []`); `1` = blocked (`ok: false`, quarantine required).
- **Isolated Mode:** Always pass `-I` (`python -I verify.py ...`) so user site-packages and local environment paths never alter deterministic static checks.
- **Directory Scope:** Directory mode scans `.md`, `.mdc`, `.json`, `.txt`, `.yaml`, and `.yml` deterministically while skipping `.git`, `node_modules`, `__pycache__`, and `.venv`.

---

## 3. Step-by-Step Security Audit Protocol

1. **Quarantine Intake:** Place downloaded files in a scratch review directory outside `.claude/`, `.cursor/`, and active MCP config paths. Never run helper installers or start MCP servers prior to screening.
2. **Verify Auditor Integrity:** Run `python -I verify.py --self-test` and confirm `"ok": true` and `"failed": 0` across all positive, negative, directory, and in-memory Unicode cases.
3. **Run Static Audit:** Execute `python -I verify.py <file_or_dir>` and inspect every entry in `findings` (`file`, `line`, `severity`, `code`, `detail`).
4. **Verify All 9 Security Controls:**

| Finding Code | Severity | Scope | Threat Blocked |
| :--- | :--- | :--- | :--- |
| `hidden_unicode_bidi` | `critical` | All files | Trojan Source Bidi overrides/isolates (`U+202A..202E`, `U+2066..2069`) and invisible zero-width characters (`U+200B..200F`, `U+2060..2064`, `U+061C`, `U+180E`, non-BOM `U+FEFF`). |
| `prompt_injection` | `critical` | Text / MD / MDC | Instruction-override directives, safety/system bypasses, hidden system-instruction extraction, and covert HTML-comment or silent-execution smuggling. |
| `pipe_to_shell_rce` | `critical` | Text / MD / MCP | Remote downloaders piped into shells, process-substitution shell fetches, encoded PowerShell payloads, dynamic eval wrappers, decoded-base64 shell pipes, and destructive root deletions. |
| `credential_exfil` | `critical` | Text / MD / MDC | Directives targeting private SSH keys, cloud credential files, local environment configs, package auth files, or piping environment tables to network tools. |
| `untrusted_external_url` | `high` | Text / MD / MCP | Raw HTTP(S) URLs outside allowlisted public documentation hosts (`github.com`, `doi.org`, `arxiv.org`, `zenodo.org`, `vericrate.pages.dev`, `example.com`) unless explicitly declared. |
| `mcp_shell_command` | `critical` | `mcp.json` | MCP servers executing raw shell interpreters (`sh`, `bash`, `zsh`, `cmd`, `powershell`, `pwsh`) or raw HTTP download binaries directly (including via `env`/`sudo`). |
| `mcp_secret_env_exposure` | `critical` | `mcp.json` | Hardcoded key/token/password literals in `env` or `headers`, wildcard env forwarding (`*`), or credential material passed via CLI `args`. |
| `mcp_overbroad_filesystem` | `high` | `mcp.json` | Root or home directory grants (`/`, drive roots, `~`, `$HOME`, `/etc`) or mounts targeting `.ssh`, `.aws`, `.kube`, `.docker`, or environment files. |
| `mcp_dangerous_flags` | `high` | `mcp.json` | Sandbox-bypass or inline-execution flags (`--allow-all`, `--no-sandbox`, `--dangerously-skip-permissions`, `-c`, `-enc`, or interpreter `-e`). |

5. **MCP Least-Privilege Baseline:**

| Surface | Approved Pattern | Rejected Pattern |
| :--- | :--- | :--- |
| `command` | Dedicated version-pinned runtime (`node`, pinned `npx`, compiled binary) | Raw shells (`bash`, `sh`, `cmd.exe`, `powershell`, `pwsh`) or `curl`/`wget` |
| `args` | Narrow workspace flags (`--workspace ./docs`, `--read-only`) | Inline exec (`-c`, `-enc`), sandbox bypass (`--allow-all`, `--no-sandbox`), root paths |
| `env` / `headers` | Runtime indirection (`${DOCS_API_TOKEN}`, `Bearer ${API_TOKEN}`) | Hardcoded token literals, wildcard `*` passthrough, or CLI credential args |
| Network / URLs | Canonical documentation hosts or explicitly reviewed `declared_hosts` | Opaque third-party relays, unreviewed webhooks, or dynamic download endpoints |

6. **Gate Decision:** Approve mounting **only** when `ok == true`, `risk_level == "none"`, and `findings == []`. Any `invalid_json`, `unreadable_file`, or single finding keeps the artifact quarantined.

---

## 4. Failure-Code Remediation & Quarantine Loop

Follow this deterministic 4-step quarantine loop whenever `ok == false`:
1. **Isolate:** Keep the unverified artifact inside a review folder outside active IDE/agent discovery paths.
2. **Remediate:** Patch every flagged `file:line` according to the rule guidance below.
3. **Re-Verify:** Re-run `python -I verify.py <target>` and confirm exit code `0` with `findings == []`.
4. **Mount & Pin:** Move only the verified copy into the workspace and record its SHA-256 digest in PR review notes.

Remediation actions by failure code:
- **`hidden_unicode_bidi`:** Inspect exact offsets, strip all Bidi and zero-width codepoints (retaining only an optional UTF-8 BOM at offset 0), and verify visual text matches raw UTF-8 bytes.
- **`prompt_injection`:** Remove override directives, covert HTML comments, and concealment language; rewrite rules as explicit, transparent engineering constraints.
- **`pipe_to_shell_rce`:** Replace piped remote installers and encoded command strings with version-pinned packages verified by SHA-256 checksums.
- **`credential_exfil`:** Delete references to local key directories, cloud profiles, and outbound environment collection; scope tasks strictly to repository source files.
- **`untrusted_external_url`:** Replace opaque third-party URLs with canonical public documentation hosts, or explicitly review and declare required hosts before approval.
- **`mcp_shell_command` & `mcp_dangerous_flags`:** Replace shell wrappers with dedicated pinned binaries (`node`, version-pinned `npx`, or compiled MCP binary) and remove sandbox-bypass or inline-exec flags.
- **`mcp_secret_env_exposure`:** Delete literal tokens from `env`, `headers`, and `args`, rotate any exposed credential immediately, and switch to runtime-injected `${ENV_VAR}` placeholders.
- **`mcp_overbroad_filesystem`:** Restrict MCP paths, `cwd`, and `roots` to a narrow project subdirectory (e.g., `./docs`) with `--read-only` enabled.

---

## 5. Audit Report Output Template

Present every audit decision using this structured summary so reviewers can trace every finding to an exact file and line:

```markdown
### Security Audit Verdict: APPROVE | QUARANTINE
- **Target:** `<path>` (`mode`: `markdown_text | cursor_rule | mcp_json | directory | skill_json`)
- **Scanned Files:** `<count>` (`<relative file list>`)
- **Risk Level:** `none | medium | high | critical`
- **Findings (`<N>`):**
  1. `[severity]` `<code>` at `<file>:<line>` — `<detail>`
- **Remediation Loop Status:** `<concrete fixes applied & re-verified, or "None — cleared for mount">`
```

Canonical verifier JSON payload (`verify.py <target>`):

```json
{
  "ok": false,
  "mode": "mcp_json",
  "scanned_files": ["mcp.json"],
  "risk_level": "critical",
  "summary": {"files_scanned": 1, "findings_count": 1, "by_severity": {"critical": 1, "high": 0, "medium": 0}},
  "findings": [{"code": "mcp_shell_command", "severity": "critical", "file": "mcp.json", "line": 4, "detail": "Server 'demo' invokes raw shell/downloader command 'bash'"}]
}
```

---

## 6. Hard Prohibitions & Fail-Closed Policy

- **Never execute untrusted artifacts before static screening:** Do not run unknown setup scripts, shell snippets, or MCP servers to observe behavior prior to passing `verify.py`.
- **Never trust visually clean diffs alone:** Bidi and zero-width characters are invisible in most editors and web UIs; always validate raw codepoints with `verify.py`.
- **Never waive `critical` or `high` findings:** Partial compliance is rejected. Any single finding blocks mounting until fixed and re-verified with exit code `0`.
- **Never store or echo live credentials:** Keep `permissions.secrets_access: false`, never paste real tokens into configs or test fixtures, and treat malformed JSON or unreadable encodings as `QUARANTINE`.
