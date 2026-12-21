"""Tier 3 Model-Neutral BYOK Semantic Scope Auditor (`vericrate check semantic`).

Outperforms closed single-vendor LLM judging via:
  - Published Open Rubric v1 (`vericrate-open-rubric/1.0`) with 4 auditable axes
  - Model-neutral BYOK support across OpenAI (and OpenAI-compatible `--base-url`),
    Anthropic, and Gemini using Python stdlib HTTP only ($0/mo platform cost)
  - Deterministic `prompt_sha256` and `input_sha256` anchoring in every receipt
  - Strict Fail-Closed JSON schema enforcement and `--dry-run` / `--print-rubric` modes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from . import ENGINE_VERSION
from .hashing import IGNORED_DIRS
from .lean_checker import IGNORED_LEAN_DIRS

RUBRIC_VERSION = "vericrate-open-rubric/1.0"
SUPPORTED_PROVIDERS: tuple[str, ...] = ("openai", "anthropic", "gemini")

DEFAULT_MODELS: dict[str, str] = {
    "openai": "gpt-4.1-mini",
    "anthropic": "claude-sonnet-4-20250514",
    "gemini": "gemini-2.5-flash",
}

PROVIDER_KEY_ENV: dict[str, str] = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "gemini": "GEMINI_API_KEY",
}

DEFAULT_ENDPOINTS: dict[str, str] = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "anthropic": "https://api.anthropic.com/v1/messages",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
}

RUBRIC_AXES: tuple[str, ...] = (
    "vacuous_hypothesis",
    "definition_gaming",
    "claim_scope_inflation",
    "untested_edge_cases",
)

VALID_VERDICTS: frozenset[str] = frozenset({"pass", "needs_revision", "fail"})
VALID_SEVERITIES: frozenset[str] = frozenset({"error", "warning", "info"})

MAX_FILE_CHARS = 24000
MAX_TOTAL_CHARS = 90000

OPEN_RUBRIC_V1: dict[str, Any] = {
    "rubric_version": RUBRIC_VERSION,
    "title": "VeriCrate Open Semantic Scope Audit Rubric v1",
    "default_min_score": 75,
    "pass_policy": (
        "Fail-Closed: ok=true requires valid structured JSON, verdict=='pass', "
        "score >= min_score, and zero findings with severity=='error'."
    ),
    "axes": [
        {
            "id": "vacuous_hypothesis",
            "name": "Vacuous Hypothesis",
            "weight": 30,
            "description": (
                "Checks whether theorem hypotheses or workflow preconditions are contradictory, "
                "unsatisfiable, or trivially degenerate (e.g., False -> P, empty domain, "
                "or verifier logic that silently skips validation)."
            ),
        },
        {
            "id": "definition_gaming",
            "name": "Definition Gaming",
            "weight": 30,
            "description": (
                "Checks whether mathematical definitions in *Statement.lean or validation rules "
                "in verify.py weaken standard semantics, introduce circularity, or hardcode "
                "fixture answers instead of genuine domain invariants."
            ),
        },
        {
            "id": "claim_scope_inflation",
            "name": "Claim-Scope Inflation",
            "weight": 25,
            "description": (
                "Checks whether prose claims in README.md, formalization.yaml, vericrate.json, "
                "or SKILL.md overstate what is actually formalized in *Statement.lean or "
                "mechanically enforced by verify.py."
            ),
        },
        {
            "id": "untested_edge_cases",
            "name": "Untested Edge Cases",
            "weight": 15,
            "description": (
                "Checks whether critical boundary cases (empty/zero/negative inputs, malformed "
                "structures, rounding/precision limits, or adversarial inputs) are missing "
                "from formal statements or verifier tests."
            ),
        },
    ],
    "expected_response_schema": {
        "verdict": "pass | needs_revision | fail",
        "score": "integer 0..100",
        "summary": "concise factual audit summary",
        "findings": [
            {
                "axis": "vacuous_hypothesis | definition_gaming | claim_scope_inflation | untested_edge_cases",
                "severity": "error | warning | info",
                "file": "relative file path",
                "line": "integer >= 1",
                "message": "concrete discrepancy or defect",
                "evidence": "exact quoted excerpt from submitted artifacts",
            }
        ],
    },
}

CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n\s*```\s*$", re.DOTALL | re.IGNORECASE)


def get_open_rubric() -> dict[str, Any]:
    """Return a copy of the published Open Rubric v1 definition."""
    return json.loads(json.dumps(OPEN_RUBRIC_V1))


def _read_bounded_text(path: Path, max_chars: int = MAX_FILE_CHARS) -> str:
    raw = path.read_text(encoding="utf-8", errors="replace")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    if len(normalized) > max_chars:
        return normalized[:max_chars] + f"\n\n/* [TRUNCATED at {max_chars} chars] */\n"
    return normalized


def collect_semantic_artifacts(target: Path) -> tuple[str, list[tuple[str, str]], str]:
    """Collect target artifacts (pack, Lean repo, or single file) and compute canonical input_sha256."""
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(f"Semantic audit target not found: {target}")

    selected: list[tuple[str, Path]] = []

    if target.is_file():
        target_kind = "file"
        selected.append((target.name, target))
    else:
        is_pack = (target / "vericrate.json").is_file() or (target / "SKILL.md").is_file()
        if is_pack:
            target_kind = "pack"
            for name in ("vericrate.json", "SKILL.md", "verify.py", "README.md"):
                p = target / name
                if p.is_file():
                    selected.append((name, p))
            examples_dir = target / "examples"
            if examples_dir.is_dir():
                for ex in sorted(p for p in examples_dir.rglob("*") if p.is_file())[:6]:
                    rel = ex.relative_to(target)
                    if any(part in IGNORED_DIRS for part in rel.parts):
                        continue
                    selected.append((rel.as_posix(), ex))
        else:
            target_kind = "lean"
            priority_paths: list[Path] = []
            # Prioritize formalization.yaml, README.md, REVIEW_GUIDE.md, *Statement.lean, Challenge.lean
            for top_name in ("formalization.yaml", "README.md", "REVIEW_GUIDE.md", "lean-toolchain"):
                p = target / top_name
                if p.is_file():
                    priority_paths.append(p)
            all_lean = [
                p
                for p in sorted(target.rglob("*.lean"))
                if not any(part in IGNORED_LEAN_DIRS for part in p.relative_to(target).parts)
                and p.name != "lakefile.lean"
            ]
            stmt_lean = [
                p
                for p in all_lean
                if p.name.endswith("Statement.lean") or p.name.endswith("Challenge.lean")
            ]
            other_lean = [p for p in all_lean if p not in stmt_lean]
            for p in [*priority_paths, *stmt_lean, *other_lean[:8]]:
                rel_posix = p.relative_to(target).as_posix()
                if all(existing_rel != rel_posix for existing_rel, _ in selected):
                    selected.append((rel_posix, p))

    if not selected:
        raise ValueError(f"No auditable artifacts found under {target}")

    # Deterministic ordering & total size budget
    selected.sort(key=lambda pair: pair[0])
    artifacts: list[tuple[str, str]] = []
    used_chars = 0
    for rel_posix, full_path in selected:
        remaining = MAX_TOTAL_CHARS - used_chars
        if remaining <= 256:
            break
        content = _read_bounded_text(full_path, max_chars=min(MAX_FILE_CHARS, remaining))
        artifacts.append((rel_posix, content))
        used_chars += len(content)

    hasher = hashlib.sha256()
    for rel_posix, content in artifacts:
        payload = content.encode("utf-8")
        hasher.update(f"ARTIFACT:{rel_posix}\nSIZE:{len(payload)}\n".encode("utf-8"))
        hasher.update(payload)
        hasher.update(b"\n")

    return target_kind, artifacts, hasher.hexdigest()


def build_semantic_prompts(
    target_kind: str,
    artifacts: list[tuple[str, str]],
) -> tuple[str, str, str]:
    """Construct deterministic system & user prompts from Open Rubric v1 and compute prompt_sha256."""
    rubric_json = json.dumps(OPEN_RUBRIC_V1, indent=2, ensure_ascii=False, sort_keys=True)
    system_prompt = (
        "You are an independent, adversarial formal-verification and AI-safety scope auditor "
        f"operating strictly under VeriCrate Open Rubric v1 ({RUBRIC_VERSION}).\n"
        "You MUST return ONLY a single valid JSON object (no surrounding prose) matching this schema:\n"
        '{\n'
        '  "verdict": "pass" | "needs_revision" | "fail",\n'
        '  "score": <integer 0..100>,\n'
        '  "summary": "<short factual summary>",\n'
        '  "findings": [\n'
        '    {\n'
        '      "axis": "vacuous_hypothesis" | "definition_gaming" | "claim_scope_inflation" | "untested_edge_cases",\n'
        '      "severity": "error" | "warning" | "info",\n'
        '      "file": "<relative file path>",\n'
        '      "line": <integer >= 1>,\n'
        '      "message": "<specific issue>",\n'
        '      "evidence": "<short verbatim excerpt>"\n'
        '    }\n'
        '  ]\n'
        '}\n'
        "Rules:\n"
        "- Emit severity='error' for any confirmed vacuous hypothesis, definition gaming, or major claim-scope inflation.\n"
        "- Never reward vague prose; ground every finding in exact file evidence.\n"
        "- Return verdict='pass' ONLY when there are zero 'error' findings and score >= 75.\n\n"
        f"Published Rubric:\n{rubric_json}\n"
    )

    sections = [
        f"Target Kind: {target_kind}",
        f"Rubric Version: {RUBRIC_VERSION}",
        "Evaluate the following artifacts strictly against all 4 rubric axes:\n",
    ]
    for rel_posix, content in artifacts:
        sections.append(f"=== FILE: {rel_posix} ===\n{content}\n=== END FILE: {rel_posix} ===\n")
    user_prompt = "\n".join(sections)

    prompt_digest = hashlib.sha256(
        (system_prompt + "\n---\n" + user_prompt).encode("utf-8")
    ).hexdigest()
    return system_prompt, user_prompt, prompt_digest


def _resolve_provider_url(provider: str, model: str, base_url: str | None) -> str:
    if base_url:
        cleaned = base_url.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid --base-url {base_url!r}: must be http:// or https://")
        if provider == "openai":
            if cleaned.endswith("/chat/completions"):
                return cleaned
            if cleaned.endswith("/v1"):
                return f"{cleaned}/chat/completions"
            return f"{cleaned}/v1/chat/completions"
        if provider == "anthropic":
            if cleaned.endswith("/messages"):
                return cleaned
            if cleaned.endswith("/v1"):
                return f"{cleaned}/messages"
            return f"{cleaned}/v1/messages"
        if provider == "gemini":
            if ":generateContent" in cleaned:
                return cleaned
            return f"{cleaned}/v1beta/models/{quote(model, safe='')}:generateContent"

    template = DEFAULT_ENDPOINTS[provider]
    return template.format(model=quote(model, safe=""))


def _build_provider_request(
    provider: str,
    model: str,
    api_key: str,
    system_prompt: str,
    user_prompt: str,
    base_url: str | None,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    url = _resolve_provider_url(provider, model, base_url)
    common_headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"VeriCrate-CLI ({ENGINE_VERSION})",
    }

    if provider == "openai":
        headers = {**common_headers, "Authorization": f"Bearer {api_key}"}
        body: dict[str, Any] = {
            "model": model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        return url, headers, body

    if provider == "anthropic":
        headers = {
            **common_headers,
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        body = {
            "model": model,
            "max_tokens": 2048,
            "temperature": 0,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        return url, headers, body

    if provider == "gemini":
        headers = {
            **common_headers,
            "x-goog-api-key": api_key,
        }
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
            },
        }
        return url, headers, body

    raise ValueError(f"Unsupported provider {provider!r}; expected one of {SUPPORTED_PROVIDERS}")


def _extract_provider_text(provider: str, response_doc: dict[str, Any]) -> str:
    if provider == "openai":
        choices = response_doc.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("OpenAI response missing 'choices' array")
        msg = choices[0].get("message") if isinstance(choices[0], dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts = [
                str(part.get("text") or "")
                for part in content
                if isinstance(part, dict) and part.get("type") in ("text", "output_text")
            ]
            if parts:
                return "".join(parts)
        raise ValueError("OpenAI response missing message.content text")

    if provider == "anthropic":
        blocks = response_doc.get("content")
        if not isinstance(blocks, list) or not blocks:
            raise ValueError("Anthropic response missing 'content' blocks")
        texts = [
            str(block.get("text") or "")
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        if not texts:
            raise ValueError("Anthropic response contained no text blocks")
        return "\n".join(texts)

    if provider == "gemini":
        candidates = response_doc.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise ValueError("Gemini response missing 'candidates' array")
        content = candidates[0].get("content") if isinstance(candidates[0], dict) else None
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list) or not parts:
            raise ValueError("Gemini response missing candidate content parts")
        texts = [str(p.get("text") or "") for p in parts if isinstance(p, dict) and "text" in p]
        if not texts:
            raise ValueError("Gemini response contained no text parts")
        return "\n".join(texts)

    raise ValueError(f"Unsupported provider: {provider}")


def parse_semantic_audit_json(raw_text: str) -> dict[str, Any]:
    """Strictly parse and validate model audit JSON (Fail-Closed on malformed/incomplete output)."""
    cleaned = raw_text.strip()
    fence_match = CODE_FENCE_RE.match(cleaned)
    if fence_match:
        cleaned = fence_match.group(1).strip()

    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Model returned invalid JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("Model audit JSON root must be an object")

    verdict = parsed.get("verdict")
    if not isinstance(verdict, str) or verdict not in VALID_VERDICTS:
        raise ValueError(
            f"Invalid or missing 'verdict' ({verdict!r}); expected one of {sorted(VALID_VERDICTS)}"
        )

    score = parsed.get("score")
    if isinstance(score, bool) or not isinstance(score, int) or not (0 <= score <= 100):
        raise ValueError(f"Invalid or missing integer 'score' (0..100): {score!r}")

    raw_findings = parsed.get("findings")
    if not isinstance(raw_findings, list):
        raise ValueError("Invalid or missing 'findings' list in model audit JSON")

    normalized_findings: list[dict[str, Any]] = []
    for idx, entry in enumerate(raw_findings):
        if not isinstance(entry, dict):
            raise ValueError(f"findings[{idx}] must be a JSON object")
        axis = str(entry.get("axis") or "").strip()
        if axis not in RUBRIC_AXES:
            raise ValueError(
                f"findings[{idx}].axis {axis!r} not in allowed rubric axes {list(RUBRIC_AXES)}"
            )
        severity = str(entry.get("severity") or "").strip().lower()
        if severity not in VALID_SEVERITIES:
            raise ValueError(
                f"findings[{idx}].severity {severity!r} not in {sorted(VALID_SEVERITIES)}"
            )
        message = str(entry.get("message") or "").strip()
        if not message:
            raise ValueError(f"findings[{idx}].message must be a non-empty string")
        line_val = entry.get("line", 1)
        if isinstance(line_val, bool) or not isinstance(line_val, int) or line_val < 1:
            line_val = 1
        normalized_findings.append(
            {
                "axis": axis,
                "severity": severity,
                "code": f"semantic:{axis}",
                "file": str(entry.get("file") or "."),
                "line": line_val,
                "message": message,
                "evidence": str(entry.get("evidence") or "")[:500],
            }
        )

    summary = str(parsed.get("summary") or "").strip()
    return {
        "verdict": verdict,
        "score": score,
        "summary": summary,
        "findings": normalized_findings,
    }


def _http_post_json(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_sec: int,
) -> dict[str, Any]:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = Request(url, data=encoded, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read(2 * 1024 * 1024)
            return json.loads(raw.decode("utf-8", errors="replace"))
    except HTTPError as exc:
        body_excerpt = ""
        try:
            body_excerpt = exc.read(1024).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        raise RuntimeError(f"Provider HTTP {exc.code}: {body_excerpt[:240]}") from exc
    except URLError as exc:
        raise RuntimeError(f"Provider network error: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Provider HTTP response was not valid JSON: {exc}") from exc


def check_semantic(
    target: Path,
    *,
    provider: str = "openai",
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    dry_run: bool = False,
    min_score: int = 75,
    timeout_sec: int = 60,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run Tier 3 model-neutral BYOK semantic scope audit against Open Rubric v1."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    provider_norm = (provider or "openai").strip().lower()
    environ = env if env is not None else os.environ

    def _fail_closed(
        *,
        code: str,
        message: str,
        resolved_model: str,
        prompt_sha: str = "",
        input_sha: str = "",
        target_kind: str = "unknown",
        analyzed_files: list[str] | None = None,
    ) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "receipt_type": "semantic-scope-tier3",
            "ok": False,
            "dry_run": dry_run,
            "verdict": "fail",
            "score": 0,
            "tier_reached": 0,
            "target": str(target),
            "target_kind": target_kind,
            "rubric_version": RUBRIC_VERSION,
            "provider": provider_norm,
            "model": resolved_model,
            "prompt_sha256": prompt_sha,
            "input_sha256": input_sha,
            "analyzed_files": analyzed_files or [],
            "findings": [
                {
                    "axis": "claim_scope_inflation",
                    "severity": "error",
                    "code": code,
                    "file": ".",
                    "line": 1,
                    "message": message,
                    "evidence": "",
                }
            ],
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
        }

    if provider_norm not in SUPPORTED_PROVIDERS:
        return _fail_closed(
            code="semantic_invalid_provider",
            message=f"Unsupported provider {provider_norm!r}; expected one of: {', '.join(SUPPORTED_PROVIDERS)}",
            resolved_model=model or "",
        )

    resolved_model = (model or "").strip() or DEFAULT_MODELS[provider_norm]

    try:
        target_kind, artifacts, input_sha256 = collect_semantic_artifacts(target)
    except Exception as exc:
        return _fail_closed(
            code="semantic_target_error",
            message=str(exc),
            resolved_model=resolved_model,
        )

    analyzed_files = [rel for rel, _ in artifacts]
    system_prompt, user_prompt, prompt_sha256 = build_semantic_prompts(target_kind, artifacts)

    if dry_run:
        return {
            "schema_version": "1.0",
            "receipt_type": "semantic-scope-tier3",
            "ok": True,
            "dry_run": True,
            "verdict": "dry_run",
            "score": None,
            "tier_reached": 0,
            "target": str(target.resolve()),
            "target_kind": target_kind,
            "rubric_version": RUBRIC_VERSION,
            "rubric": get_open_rubric(),
            "provider": provider_norm,
            "model": resolved_model,
            "prompt_sha256": prompt_sha256,
            "input_sha256": input_sha256,
            "analyzed_files": analyzed_files,
            "findings": [],
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
        }

    key_env_name = PROVIDER_KEY_ENV[provider_norm]
    resolved_key = (api_key or environ.get(key_env_name) or "").strip()
    if not resolved_key:
        return _fail_closed(
            code="semantic_missing_api_key",
            message=(
                f"BYOK API key missing for provider {provider_norm!r}: set environment variable "
                f"{key_env_name} (or pass --dry-run to inspect rubric and hashes offline)"
            ),
            resolved_model=resolved_model,
            prompt_sha=prompt_sha256,
            input_sha=input_sha256,
            target_kind=target_kind,
            analyzed_files=analyzed_files,
        )

    try:
        url, headers, req_payload = _build_provider_request(
            provider_norm,
            resolved_model,
            resolved_key,
            system_prompt,
            user_prompt,
            base_url,
        )
        raw_response = _http_post_json(url, headers, req_payload, timeout_sec=timeout_sec)
        model_text = _extract_provider_text(provider_norm, raw_response)
        audit = parse_semantic_audit_json(model_text)
    except ValueError as exc:
        return _fail_closed(
            code="semantic_parse_error",
            message=str(exc),
            resolved_model=resolved_model,
            prompt_sha=prompt_sha256,
            input_sha=input_sha256,
            target_kind=target_kind,
            analyzed_files=analyzed_files,
        )
    except Exception as exc:
        return _fail_closed(
            code="semantic_provider_error",
            message=str(exc),
            resolved_model=resolved_model,
            prompt_sha=prompt_sha256,
            input_sha=input_sha256,
            target_kind=target_kind,
            analyzed_files=analyzed_files,
        )

    findings = audit["findings"]
    error_findings = [f for f in findings if f["severity"] == "error"]
    score = audit["score"]
    verdict = audit["verdict"]

    # Deterministic Fail-Closed post-check: never allow pass if error findings exist or score < min_score
    passed = verdict == "pass" and score >= min_score and len(error_findings) == 0
    if not passed and verdict == "pass":
        verdict = "fail" if error_findings else "needs_revision"

    return {
        "schema_version": "1.0",
        "receipt_type": "semantic-scope-tier3",
        "ok": passed,
        "dry_run": False,
        "verdict": verdict,
        "score": score,
        "min_score": min_score,
        "summary": audit["summary"],
        "tier_reached": 3 if passed else 0,
        "target": str(target.resolve()),
        "target_kind": target_kind,
        "rubric_version": RUBRIC_VERSION,
        "provider": provider_norm,
        "model": resolved_model,
        "prompt_sha256": prompt_sha256,
        "input_sha256": input_sha256,
        "analyzed_files": analyzed_files,
        "findings": findings,
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
    }
