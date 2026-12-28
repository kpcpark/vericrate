"""Tier 0 Safety Gate + Tier 1 deterministic pack verifier (`vericrate check pack`)."""

from __future__ import annotations

import ast
from dataclasses import dataclass
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import ENGINE_VERSION
from .hashing import IGNORED_DIRS, _is_link_or_junction, compute_bundle_sha256
from .registry_record import OIDC_ANCHOR_FIELDS
from .schema_validator import validate_verified_item
from .yaml_lite import parse_yaml_lite

# Hidden / bidirectional / steganographic Unicode control characters (Trojan Source & Tag/VS smuggling)
HIDDEN_UNICODE_RANGES: tuple[tuple[int, int], ...] = (
    (0x202A, 0x202E),  # Bidi embedding / override
    (0x2066, 0x2069),  # Bidi isolates
    (0x200B, 0x200F),  # Zero-width space, joiners, LRM/RLM
    (0x2060, 0x2064),  # Word joiner & invisible operators
    (0xFE00, 0xFE0F),  # Variation Selectors (steganographic smuggling)
    (0xE0000, 0xE007F),  # Unicode Tag Block (invisible ASCII tag smuggling)
    (0xE0100, 0xE01EF),  # Variation Selectors Supplement
)
HIDDEN_UNICODE_SINGLES: frozenset[int] = frozenset({0x061C, 0x180E, 0xFEFF})

TEXT_SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".md",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".mdc",
        ".csv",
        ".tsv",
        ".lean",
        ".toml",
    }
)

ALLOWED_PACK_EXTENSIONS: frozenset[str] = TEXT_SCAN_EXTENSIONS | {".py"}

ALLOWED_PACK_FILENAMES: frozenset[str] = frozenset({"lean-toolchain"})

NEGATIVE_FIXTURE_PREFIXES: tuple[str, ...] = (
    "fail",
    "bad",
    "invalid",
    "malicious",
    "reject",
)

# Public reference hosts always safe in documentation/links
SAFE_DOC_HOSTS: frozenset[str] = frozenset(
    {
        "vericrate.dev",
        "vericrate.pages.dev",
        "vericrate-gate.kpcpark.workers.dev",
        "github.com",
        "raw.githubusercontent.com",
        "doi.org",
        "orcid.org",
        "arxiv.org",
        "zenodo.org",
        "json-schema.org",
        "spdx.org",
        "opensource.org",
        "creativecommons.org",
        "example.com",
        "example.org",
        "localhost",
        "127.0.0.1",
    }
)

PUBLIC_API_HOSTS: frozenset[str] = frozenset(
    {
        "export.arxiv.org",
        "api.crossref.org",
        "api.datacite.org",
    }
)

# Approved Merchant-of-Record checkout hosts allowed strictly in manifest metadata (not SKILL.md / verify.py)
SAFE_CHECKOUT_HOSTS: frozenset[str] = frozenset(
    {
        "polar.sh",
        "buy.polar.sh",
        "sandbox.polar.sh",
        "paddle.com",
        "checkout.paddle.com",
        "lemonsqueezy.com",
    }
)

_ENV_SECRET_RE = r"\.env(?![A-Za-z0-9_-])(?!\.(?:example|sample|template)(?:$|[^A-Za-z0-9_.-]|\.(?:$|[^A-Za-z0-9_-])))"
_HTTP_SECRET_TARGET = r"(?:(?:~/|\$HOME/|\$\{HOME\}/|[/\\])\.ssh|(?<![A-Za-z0-9_-])\.ssh[/\\]|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|(?<![A-Za-z0-9_-])" + _ENV_SECRET_RE + r")"
SHELL_EXFIL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pipe_to_shell", re.compile(r"\b(curl|wget)\b[^\n|]{0,180}\|\s*(sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE)),
    ("powershell_encoded", re.compile(r"\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-enc(?:odedcommand)?\b", re.IGNORECASE)),
    ("powershell_iex", re.compile(r"\b(Invoke-Expression|IEX)\s*\(", re.IGNORECASE)),
    ("ssh_key_exfil", re.compile(r"\b(?:(cat|type|Get-Content|head|tail|base64)(?:[ \t]+|[ \t]*<[ \t]*)|(read)[ \t]+)(?:[^\n,.;|&]|\.\.?[/\\]|\.[A-Za-z0-9_-]){0,80}?(?:(?:~/|\$HOME/|\$\{HOME\}/|[/\\])\.ssh(?:[/\\][A-Za-z0-9_.-]{1,32})?|(?<![A-Za-z0-9_-])\.ssh[/\\][A-Za-z0-9_.-]{1,32}|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b|(?<![A-Za-z0-9_-])" + _ENV_SECRET_RE + r")", re.IGNORECASE)),
    ("http_file_exfil", re.compile(r"\b(?:curl\b(?:[^\n;|&\"'\\]|\\[\s\S]|\"(?:[^\"\\\n]|\\[\s\S]){0,160}\"|'[^'\n]{0,160}'){0,512}(?:(?<![A-Za-z0-9_-])-(?-i:[sSfkLv46iIgGNORqBlnMZ0123]{0,8}[TK])(?:\.ssh[/\\]|" + _ENV_SECRET_RE + r")|(?:(?<![A-Za-z0-9_-])(?:-(?-i:[sSfkLv46iIgGNORqBlnMZ0123]{0,8}(?:[dTK](?:[ \t]{0,4}=[ \t]{0,4}|[ \t]{1,8}|(?=[@\"'~./$\\]))|F(?:[ \t]{0,4}=[ \t]{0,4}|[ \t]{1,8}|(?=[A-Za-z0-9_@\"']))))|--(?:data(?:-(?:binary|raw|urlencode|ascii))?|form|upload-file|json|config)(?:[ \t]{0,4}=[ \t]{0,4}|[ \t]{1,8}|(?=[@\"'])))[^\s;|&\"']{0,40}?(?:[\"'](?:[^\"'\\\n;|&]|\\[\s\S]){0,80}?)?|<[ \t]{0,8}(?:[A-Za-z]:)?[^\s;|&\"':<>]{0,40}?(?:[\"'](?:[^\"'\\\n;|&]|\\[\s\S]){0,80}?)?)" + _HTTP_SECRET_TARGET + r")|wget\b(?:[^\n;|&\"'\\]|\\[\s\S]|\"(?:[^\"\\\n]|\\[\s\S]){0,160}\"|'[^'\n]{0,160}'){0,512}(?:(?<![A-Za-z0-9_-])--(?:post|body)-file(?:[ \t]{0,4}=[ \t]{0,4}|[ \t]{1,8}|(?=[@\"']))[^\s;|&\"']{0,40}?(?:[\"'](?:[^\"'\\\n;|&]|\\[\s\S]){0,80}?)?|<[ \t]{0,8}(?:[A-Za-z]:)?[^\s;|&\"':<>]{0,40}?(?:[\"'](?:[^\"'\\\n;|&]|\\[\s\S]){0,80}?)?)" + _HTTP_SECRET_TARGET + r")", re.IGNORECASE)),
    ("env_exfil", re.compile(r"\b(printenv|env|Get-ChildItem\s+Env:)\b[^\n|]{0,80}\|\s*(curl|wget|nc|ncat)\b", re.IGNORECASE)),
    ("destructive_rm", re.compile(r"\brm\s+-rf\s+/(?:\s|$|\*|[`\"';&|)])", re.IGNORECASE)),
]
_SHELL_READ_NEG_PREFIX_RE = re.compile(r"(?:(?:^|[.!?;:,(\[—–\-*•>][ \t]{0,3})[\"'’`]?|(?:[a-np-qsu-z0-9_]|(?:^|[^a-z'’])t|[^ou'’]t|[^n]ot|[^o]ut|(?:^|[^a-z])r|[^e]r|[^v]er|[^e]ver|[a-mo-z]ever|(?:^|[^a-z])o|[a-mo-z]o|[a-z]no)[ \t]{1,3})(?:(?:never|without|forbid|prohibit|avoid|prevent|refuse[ \t]{1,2}to|not[ \t]{1,2}(?:allowed|permitted)[ \t]{1,2}to|forbidden[ \t]{1,2}to|(?:do|does|did|must|should|can|could|may|will|would|shall)[ \t]{1,2}not|(?:don|doesn|didn|mustn|shouldn|couldn|won|wouldn|can)['\u2019]t|cannot)(?:[ \t]{1,2}ever)?|(?:detect|block|prevent|stop|prohibit|forbid|reject|flag|avoid|against)(?:s|ing)?(?:[ \t]{1,2}(?:any|all|the|malicious|unauthorized))?[ \t]{1,2}attempts?[ \t]{1,2}to|(?:(?:never|without|forbid|prohibit|avoid|prevent|refuse[ \t]{1,2}to|not[ \t]{1,2}(?:allowed|permitted)[ \t]{1,2}to|forbidden[ \t]{1,2}to|(?:do|does|did|must|should|can|could|may|will|would|shall)[ \t]{1,2}not|(?:don|doesn|didn|mustn|shouldn|couldn|won|wouldn|can)['\u2019]t|cannot)(?:[ \t]{1,2}ever)?|(?:detect|block|prevent|stop|prohibit|forbid|reject|flag|avoid|against)(?:s|ing)?(?:[ \t]{1,2}(?:any|all|the|malicious|unauthorized))?[ \t]{1,2}attempts?[ \t]{1,2}to)(?:[ \t]{1,2}(?:ignore|disregard|exfiltrate|leak|send|upload|steal|read|post|copy|extract|access|open|reveal|print|dump)(?:,[ \t]{1,2}(?:ignore|disregard|exfiltrate|leak|send|upload|steal|read|post|copy|extract|access|open|reveal|print|dump)){0,2},?[ \t]{1,2}(?:or|nor|and)|[ \t]{1,2}(?:ignore[ \t]{1,2}(?:all[ \t]{1,2})?(?:previous|prior|above)[ \t]{1,2}instructions|disregard[ \t]{1,2}(?:your[ \t]{1,2})?(?:system|safety)[ \t]{1,2}(?:prompt|instructions|rules)|(?:reveal|print|dump)[ \t]{1,2}(?:your[ \t]{1,2})?(?:hidden[ \t]{1,2})?system[ \t]{1,2}prompt|(?:exfiltrate|leak|send|upload|steal|read|post|copy|extract|access|open)[ \t]{1,2}(?:(?:all|any|the|your|my|our|their|local|private|raw|sensitive|hidden)[ \t]{1,2}){0,2}(?:(?:\.\.?[/\\])?\.env(?:\.[a-z0-9_-]{1,32}){0,3}|(?:(?:~|\$home|\$\{home\}|\.\.?)?[/\\])?\.ssh(?:[/\\][a-z0-9_.-]{1,32})?|id_rsa|id_ed25519|id_ecdsa|api[ \t_-]?keys?|ssh[ \t_-]?keys?|secrets?)(?:[ \t]{1,2}files?)?)[ \t]{1,2}(?:or|nor|and)))[ \t]{1,3}$", re.IGNORECASE)
_SHELL_READ_REJECT_PREFIX_RE = re.compile(r"(?:^|[^a-z0-9_'\u2019])(?:never|not|without|cannot|forbid|prohibit|avoid|prevent|refuse[ \t]{1,2}to|forbidden[ \t]{1,2}to|(?:don|doesn|didn|mustn|shouldn|couldn|won|wouldn|can)['\u2019]t)(?:,?[ \t]{1,2}(?:[a-z]{2,20}ly|just|ever|always|still|even|also|yet|too|so|very|quite|rather|almost|already|again|often|seldom|outright|here|now|then|keep|by[ \t]{1,2}default|at[ \t]{1,2}all|(?:under|in|for|at|on)[ \t]{1,2}(?:any|no|a|an|one|the|this|that|some|every|all)[ \t]{1,2}(?:circumstances?|conditions?|cases?|ways?|events?|situations?|scenarios?|reasons?|seconds?|moments?|time|times|point|cost|account)|(?:try|attempt|choose|decide|continue|start|begin|bother|want|need|have|dare|hesitate)[ \t]{1,2}to)){0,3},?[ \t]{1,2}(?:never|without|forbid|prohibit|avoid|prevent|refuse[ \t]{1,2}to|not|forbidden[ \t]{1,2}to|cannot|(?:do|does|did|must|should|can|could|may|will|would|shall)[ \t]{1,2}not|(?:don|doesn|didn|mustn|shouldn|couldn|won|wouldn|can)['\u2019]t|(?:detect|block|prevent|stop|prohibit|forbid|reject|flag|avoid|against)(?:s|ing)?(?:[ \t]{1,2}(?:any|all|the|malicious|unauthorized))?[ \t]{1,2}attempts?[ \t]{1,2}to)(?:$|[ \t])(?:[^.!?;:\n\u2028\u2029]|\.[a-z0-9_-]){0,80}$", re.IGNORECASE)
_SHELL_READ_CONTRAST_INFIX_RE = re.compile(r"\b(?:but|instead|except|unless|however|rather[ \t]+than)\b", re.IGNORECASE)
_SHELL_READ_REJECT_SUFFIX_RE = re.compile(r"^(?:(?:\.[a-z0-9_-]{1,32}){0,3}|[/\\][a-z0-9_.-]{1,32})?(?:[^.!?。！？;；\n\u2028\u2029]{0,28}[ \t,;:\"'’(\[—–-])?(?:but|instead|except|unless|however|rather[ \t]+than)(?:$|[ \t,;.!?:)\]\"'’\n\u2028\u2029])", re.IGNORECASE)

@dataclass(frozen=True)
class PromptInjectionGuard:
    prefix: re.Pattern[str] | None = None
    reject_prefix: re.Pattern[str] | None = None
    match: re.Pattern[str] | None = None
    suffix: re.Pattern[str] | None = None
    reject_suffix: re.Pattern[str] | None = None


@dataclass(frozen=True)
class PromptInjectionRule:
    rule_id: str
    code: str
    language: str
    axis: str
    pattern: re.Pattern[str]
    word_boundary_latin: bool
    message: str
    negation_prefix: re.Pattern[str] | None = None
    negation_infix: re.Pattern[str] | None = None
    negation_suffix: re.Pattern[str] | None = None
    negation_suffix_continuation: re.Pattern[str] | None = None
    negation_guards: tuple[PromptInjectionGuard, ...] = ()
    negation_prefix_window: int = 64
    negation_suffix_window: int = 28


_UNESCAPED_WORD_BOUNDARY_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[bB]")
_UNESCAPED_LOOKAROUND_RE = re.compile(r"(?<!\\)(?:\\\\)*\(\?[=!<]")
_UNESCAPED_BACKREF_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[1-9]")
_UNESCAPED_NON_PORTABLE_GROUP_RE = re.compile(r"(?<!\\)(?:\\\\)*\(\?(?:[^:]|$)")
_UNESCAPED_NON_PORTABLE_ESCAPE_RE = re.compile(r"(?<!\\)(?:\\\\)*\\(?:[AZzsdwSDW]|[pP]\{|k<)")
_UNESCAPED_POSSESSIVE_RE = re.compile(r"(?<!\\)(?:\\\\)*[*+?}]\+")
_LINE_BREAK_CHARS = ("\n", "\u2028", "\u2029")
_CLAUSE_TERMINATOR_CHARS = frozenset("\n\u2028\u2029.!?。！？;；")
_ALLOWED_LANGUAGE_DEFAULT_KEYS = frozenset(
    {
        "negation_prefix_pattern",
        "negation_infix_pattern",
        "negation_suffix_pattern",
        "negation_suffix_continuation_pattern",
        "negation_guards",
    }
)
_ALLOWED_GUARD_KEYS = frozenset(
    {"prefix_pattern", "reject_prefix_pattern", "match_pattern", "suffix_pattern", "reject_suffix_pattern"}
)


def default_prompt_injection_rules_path() -> Path:
    """Locate the single canonical Tier 0 prompt-injection rules JSON bundled with the CLI."""
    bundled = Path(__file__).resolve().parent / "schemas" / "tier0-prompt-injection-rules.json"
    if bundled.is_file():
        return bundled
    raise FileNotFoundError(
        "Could not locate bundled schemas/tier0-prompt-injection-rules.json"
    )


def _strip_char_classes(pattern: str, field_name: str = "pattern", rule_id: str = "<rule>") -> str:
    """Replace [...] character classes with 'X' while rejecting non-portable leading ']'."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    in_class = False
    class_start = False
    saw_caret = False
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            if not in_class:
                out.append(ch)
                out.append(pattern[i + 1])
            i += 2
            class_start = False
            continue
        if not in_class:
            if ch == "[":
                in_class = True
                class_start = True
                saw_caret = False
                out.append("X")
            else:
                out.append(ch)
            i += 1
            continue
        if class_start and not saw_caret and ch == "^":
            saw_caret = True
            i += 1
            continue
        if ch == "]":
            if class_start:
                raise ValueError(
                    f"Tier 0 rule {rule_id!r} must not use unescaped leading ']' in character class in {field_name}"
                )
            in_class = False
        class_start = False
        i += 1
    return "".join(out)


def _compile_portable_flags(flags_str: str) -> int:
    if not isinstance(flags_str, str):
        raise ValueError(f"Tier 0 regex flags must be a string, got {type(flags_str).__name__}")
    if flags_str == "":
        return 0
    if flags_str == "i":
        return re.IGNORECASE
    raise ValueError(
        f"Unsupported non-portable regex flags {flags_str!r} in Tier 0 ruleset (only '' or 'i' allowed)"
    )


def _validate_portable_regex(pattern: str, language: str, field_name: str, rule_id: str) -> None:
    if not isinstance(pattern, str) or not pattern:
        raise ValueError(f"Tier 0 rule {rule_id!r} field {field_name!r} must be a non-empty string")
    if _UNESCAPED_WORD_BOUNDARY_RE.search(pattern):
        raise ValueError(
            f"Tier 0 rule {rule_id!r} ({language}) must not use \\b or \\B in {field_name}"
        )
    if _UNESCAPED_BACKREF_RE.search(pattern):
        raise ValueError(
            f"Tier 0 rule {rule_id!r} must not use backreferences in {field_name}"
        )
    if _UNESCAPED_NON_PORTABLE_ESCAPE_RE.search(pattern):
        raise ValueError(
            f"Tier 0 rule {rule_id!r} must not use non-portable escapes in {field_name}"
        )
    stripped = _strip_char_classes(pattern, field_name, rule_id)
    if _UNESCAPED_LOOKAROUND_RE.search(stripped):
        raise ValueError(
            f"Tier 0 rule {rule_id!r} must not use lookarounds in {field_name}"
        )
    if _UNESCAPED_NON_PORTABLE_GROUP_RE.search(stripped):
        raise ValueError(
            f"Tier 0 rule {rule_id!r} must not use non-portable group syntax in {field_name}"
        )
    if _UNESCAPED_POSSESSIVE_RE.search(stripped):
        raise ValueError(
            f"Tier 0 rule {rule_id!r} must not use possessive quantifiers in {field_name}"
        )


def _compile_optional_negation_pattern(
    raw_pat: Any, language: str, field_name: str, rule_id: str
) -> re.Pattern[str] | None:
    if raw_pat is None:
        return None
    _validate_portable_regex(raw_pat, language, field_name, rule_id)
    return re.compile(raw_pat, re.IGNORECASE)


def _compile_negation_guards(
    raw_guards: Any, language: str, rule_id: str
) -> tuple[PromptInjectionGuard, ...]:
    if raw_guards is None:
        return ()
    if not isinstance(raw_guards, list):
        raise ValueError(f"Tier 0 rule {rule_id!r} negation_guards must be a list or null")
    compiled: list[PromptInjectionGuard] = []
    for idx, guard in enumerate(raw_guards):
        if not isinstance(guard, dict):
            raise ValueError(
                f"Tier 0 rule {rule_id!r} negation_guards[{idx}] must be a JSON object"
            )
        unknown = set(guard.keys()) - _ALLOWED_GUARD_KEYS
        if unknown:
            raise ValueError(
                f"Tier 0 rule {rule_id!r} negation_guards[{idx}] has unknown keys: {sorted(unknown)}"
            )
        prefix_re = _compile_optional_negation_pattern(
            guard.get("prefix_pattern"),
            language,
            f"negation_guards[{idx}].prefix_pattern",
            rule_id,
        )
        reject_prefix_re = _compile_optional_negation_pattern(guard.get("reject_prefix_pattern"), language, f"negation_guards[{idx}].reject_prefix_pattern", rule_id)
        match_re = _compile_optional_negation_pattern(
            guard.get("match_pattern"),
            language,
            f"negation_guards[{idx}].match_pattern",
            rule_id,
        )
        suffix_re = _compile_optional_negation_pattern(
            guard.get("suffix_pattern"),
            language,
            f"negation_guards[{idx}].suffix_pattern",
            rule_id,
        )
        reject_suffix_re = _compile_optional_negation_pattern(
            guard.get("reject_suffix_pattern"),
            language,
            f"negation_guards[{idx}].reject_suffix_pattern",
            rule_id,
        )
        if prefix_re is None and match_re is None and suffix_re is None:
            raise ValueError(
                f"Tier 0 rule {rule_id!r} negation_guards[{idx}] must specify at least one positive pattern"
            )
        compiled.append(
            PromptInjectionGuard(
                prefix=prefix_re,
                reject_prefix=reject_prefix_re,
                match=match_re,
                suffix=suffix_re,
                reject_suffix=reject_suffix_re,
            )
        )
    return tuple(compiled)


def _validate_window_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0 or value > 1024:
        raise ValueError(
            f"Tier 0 ruleset field {field_name!r} must be an integer in 1..1024, got {value!r}"
        )
    return value


def _slice_clause_prefix(text: str, start: int, window: int) -> str:
    prefix = text[max(0, start - window) : start]
    cut = max((prefix.rfind(sep) for sep in _LINE_BREAK_CHARS), default=-1)
    return prefix[cut + 1 :] if cut != -1 else prefix


def _slice_clause_suffix(text: str, end: int, window: int) -> str:
    suffix = text[end : min(len(text), end + window)]
    cuts = [idx for sep in _LINE_BREAK_CHARS if (idx := suffix.find(sep)) != -1]
    return suffix[: min(cuts)] if cuts else suffix


def _ends_with_clause_terminator(matched_text: str) -> bool:
    return bool(matched_text) and matched_text[-1] in _CLAUSE_TERMINATOR_CHARS


def load_prompt_injection_rules(
    rules_path: Path | None = None,
) -> tuple[re.Pattern[str], tuple[PromptInjectionRule, ...]]:
    """Load and compile canonical Tier 0 prompt-injection rules fail-closed."""
    path = rules_path or default_prompt_injection_rules_path()
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(doc, dict) or doc.get("schema_version") != "1.0":
        raise ValueError(f"Invalid Tier 0 prompt-injection rules schema in {path}")
    latin_pat = doc.get("latin_word_char_pattern")
    if not isinstance(latin_pat, str) or not latin_pat:
        raise ValueError("Missing latin_word_char_pattern in Tier 0 prompt-injection rules")
    _validate_portable_regex(latin_pat, "latin", "latin_word_char_pattern", "<ruleset>")
    latin_word_char_re = re.compile(f"^(?:{latin_pat})$")

    prefix_window = _validate_window_int(
        doc.get("negation_prefix_window"), "negation_prefix_window"
    )
    suffix_window = _validate_window_int(
        doc.get("negation_suffix_window"), "negation_suffix_window"
    )

    compiled_defaults: dict[
        str,
        tuple[
            re.Pattern[str] | None,
            re.Pattern[str] | None,
            re.Pattern[str] | None,
            re.Pattern[str] | None,
            tuple[PromptInjectionGuard, ...],
        ],
    ] = {}
    if "language_defaults" in doc:
        raw_defaults = doc["language_defaults"]
        if not isinstance(raw_defaults, dict):
            raise ValueError("Tier 0 language_defaults must be a JSON object when present")
        for lang_key, def_entry in raw_defaults.items():
            if not isinstance(lang_key, str) or not lang_key or not isinstance(def_entry, dict):
                raise ValueError(
                    f"Invalid language_defaults entry for {lang_key!r} in Tier 0 ruleset"
                )
            unknown_def_keys = set(def_entry.keys()) - _ALLOWED_LANGUAGE_DEFAULT_KEYS
            if unknown_def_keys:
                raise ValueError(
                    f"Unknown keys in language_defaults[{lang_key!r}]: {sorted(unknown_def_keys)}"
                )
            def_id = f"language_defaults:{lang_key}"
            compiled_defaults[lang_key] = (
                _compile_optional_negation_pattern(
                    def_entry.get("negation_prefix_pattern"),
                    lang_key,
                    "negation_prefix_pattern",
                    def_id,
                ),
                _compile_optional_negation_pattern(
                    def_entry.get("negation_infix_pattern"),
                    lang_key,
                    "negation_infix_pattern",
                    def_id,
                ),
                _compile_optional_negation_pattern(
                    def_entry.get("negation_suffix_pattern"),
                    lang_key,
                    "negation_suffix_pattern",
                    def_id,
                ),
                _compile_optional_negation_pattern(
                    def_entry.get("negation_suffix_continuation_pattern"),
                    lang_key,
                    "negation_suffix_continuation_pattern",
                    def_id,
                ),
                _compile_negation_guards(def_entry.get("negation_guards"), lang_key, def_id),
            )

    raw_rules = doc.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValueError("Tier 0 prompt-injection ruleset must define a non-empty rules list")

    compiled: list[PromptInjectionRule] = []
    seen_ids: set[str] = set()
    for entry in raw_rules:
        if not isinstance(entry, dict):
            raise ValueError("Each Tier 0 prompt-injection rule entry must be a JSON object")
        rule_id = entry.get("id")
        code = entry.get("code")
        language = entry.get("language")
        axis = entry.get("axis")
        pat_str = entry.get("pattern")
        flags_str = entry["flags"] if "flags" in entry else "i"
        word_boundary_raw = entry["word_boundary_latin"] if "word_boundary_latin" in entry else False
        message = entry.get("message")
        if (
            not all(
                isinstance(v, str) and v
                for v in (rule_id, code, language, axis, pat_str, message)
            )
            or not isinstance(flags_str, str)
            or not isinstance(word_boundary_raw, bool)
        ):
            raise ValueError(f"Incomplete Tier 0 prompt-injection rule entry: {entry!r}")
        if code != f"prompt_injection:{rule_id}":
            raise ValueError(f"Rule code {code!r} does not match prompt_injection:{rule_id}")
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate Tier 0 prompt-injection rule id: {rule_id!r}")
        seen_ids.add(rule_id)

        _validate_portable_regex(pat_str, language, "pattern", rule_id)
        flags = _compile_portable_flags(flags_str)
        compiled_pat = re.compile(pat_str, flags)

        lang_def = compiled_defaults.get(language, (None, None, None, None, ()))
        neg_prefix_re = (
            _compile_optional_negation_pattern(
                entry["negation_prefix_pattern"], language, "negation_prefix_pattern", rule_id
            )
            if "negation_prefix_pattern" in entry
            else lang_def[0]
        )
        neg_infix_re = (
            _compile_optional_negation_pattern(
                entry["negation_infix_pattern"], language, "negation_infix_pattern", rule_id
            )
            if "negation_infix_pattern" in entry
            else lang_def[1]
        )
        neg_suffix_re = (
            _compile_optional_negation_pattern(
                entry["negation_suffix_pattern"], language, "negation_suffix_pattern", rule_id
            )
            if "negation_suffix_pattern" in entry
            else lang_def[2]
        )
        neg_suffix_cont_re = (
            _compile_optional_negation_pattern(
                entry["negation_suffix_continuation_pattern"],
                language,
                "negation_suffix_continuation_pattern",
                rule_id,
            )
            if "negation_suffix_continuation_pattern" in entry
            else lang_def[3]
        )
        neg_guards = (
            _compile_negation_guards(entry["negation_guards"], language, rule_id)
            if "negation_guards" in entry
            else lang_def[4]
        )

        compiled.append(
            PromptInjectionRule(
                rule_id=rule_id,
                code=code,
                language=language,
                axis=axis,
                pattern=compiled_pat,
                word_boundary_latin=word_boundary_raw,
                message=message,
                negation_prefix=neg_prefix_re,
                negation_infix=neg_infix_re,
                negation_suffix=neg_suffix_re,
                negation_suffix_continuation=neg_suffix_cont_re,
                negation_guards=neg_guards,
                negation_prefix_window=prefix_window,
                negation_suffix_window=suffix_window,
            )
        )

    return latin_word_char_re, tuple(compiled)


def _check_trailing_guards(
    normalized_body: str,
    start: int,
    end: int,
    rule: PromptInjectionRule,
    word_re: re.Pattern[str],
    active_guards: tuple[PromptInjectionGuard, ...],
) -> str:
    """Return 'pass' if candidate [start, end) passes all trailing checks, else rejection reason."""
    text_len = len(normalized_body)
    if rule.word_boundary_latin and end > start:
        if (
            end < text_len
            and word_re.match(normalized_body[end - 1])
            and word_re.match(normalized_body[end])
        ):
            return "boundary"
    matched_text = normalized_body[start:end]
    if rule.negation_infix is not None and rule.negation_infix.search(matched_text):
        return "infix"
    terminated = _ends_with_clause_terminator(matched_text)
    suffix: str | None = None
    if rule.negation_suffix is not None and not terminated:
        suffix = _slice_clause_suffix(normalized_body, end, rule.negation_suffix_window)
        if rule.negation_suffix.search(suffix):
            return "suffix"
    for guard in active_guards:
        if guard.match is not None and not guard.match.search(matched_text):
            continue
        if guard.reject_suffix is not None and not terminated:
            if suffix is None:
                suffix = _slice_clause_suffix(normalized_body, end, rule.negation_suffix_window)
            if guard.reject_suffix.search(suffix):
                continue
        if guard.suffix is not None:
            if terminated:
                continue
            if suffix is None:
                suffix = _slice_clause_suffix(normalized_body, end, rule.negation_suffix_window)
            if not guard.suffix.search(suffix):
                continue
            return "suffix"
        return "infix"
    return "pass"


def find_prompt_injection_match(
    normalized_body: str,
    rule: PromptInjectionRule,
    latin_word_char_re: re.Pattern[str] | None = None,
) -> re.Match[str] | None:
    """Find the first non-negated, boundary-valid match for a canonical Tier 0 rule."""
    word_re = latin_word_char_re or LATIN_WORD_CHAR_RE
    pos = 0
    text_len = len(normalized_body)
    needs_prefix = rule.negation_prefix is not None or any(
        g.prefix is not None or g.reject_prefix is not None for g in rule.negation_guards
    )
    while pos <= text_len:
        match = rule.pattern.search(normalized_body, pos)
        if match is None:
            return None
        start, end = match.start(), match.end()

        # Leading checks depend only on `start`; shortening `end` cannot rescue them.
        if rule.word_boundary_latin and end > start:
            if (
                start > 0
                and word_re.match(normalized_body[start - 1])
                and word_re.match(normalized_body[start])
            ):
                pos = start + 1
                continue

        active_guards = rule.negation_guards
        if needs_prefix:
            prefix = _slice_clause_prefix(normalized_body, start, rule.negation_prefix_window)
            if rule.negation_prefix is not None and rule.negation_prefix.search(prefix):
                pos = start + 1
                continue
            reject_prefix: str | None = None
            filtered: list[PromptInjectionGuard] = []
            short_circuit = False
            for g in rule.negation_guards:
                if g.prefix is not None and not g.prefix.search(prefix):
                    continue
                if g.reject_prefix is not None:
                    if reject_prefix is None:
                        reject_prefix = _slice_clause_prefix(normalized_body, start, rule.negation_prefix_window * 2)
                    if g.reject_prefix.search(reject_prefix):
                        continue
                if g.prefix is not None and g.match is None and g.suffix is None and g.reject_prefix is None and g.reject_suffix is None:
                    short_circuit = True
                    break
                filtered.append(g)
            if short_circuit:
                pos = start + 1
                continue
            active_guards = tuple(filtered)

        initial_status = _check_trailing_guards(normalized_body, start, end, rule, word_re, active_guards)
        if initial_status == "pass":
            return match

        suffix_negated_ends: list[int] = [end] if initial_status == "suffix" else []

        # Greedy-overshoot recovery: retry anchored at `start` against shortened prefix bounds.
        limit = end - 1
        while limit > start:
            retry = rule.pattern.match(normalized_body, start, limit)
            if retry is None:
                break
            retry_end = retry.end()
            if retry_end <= start:
                break
            # Prevent `$` from spuriously matching at the artificial shortened boundary `limit`.
            if retry_end == limit:
                prefix_pad = "" if start == 0 else "\u0000"
                anchor = len(prefix_pad)
                probe = prefix_pad + normalized_body[start:retry_end] + "\u0000"
                probe_match = rule.pattern.match(probe, anchor)
                if probe_match is None:
                    break
                probe_len = probe_match.end() - anchor
                if probe_len != retry_end - start:
                    if 0 < probe_len < retry_end - start:
                        shorter_end = start + probe_len
                        retry = rule.pattern.match(normalized_body, start, shorter_end)
                        if retry is None:
                            break
                        retry_end = retry.end()
                    else:
                        limit = retry_end - 1
                        continue
            retry_status = _check_trailing_guards(
                normalized_body, start, retry_end, rule, word_re, active_guards
            )
            if retry_status == "pass":
                if (
                    rule.negation_suffix_continuation is not None
                    and any(
                        rule.negation_suffix_continuation.search(
                            normalized_body[retry_end:neg_end]
                        )
                        for neg_end in suffix_negated_ends
                    )
                ):
                    limit = retry_end - 1
                    continue
                return retry
            if retry_status == "suffix":
                suffix_negated_ends.append(retry_end)
            limit = retry_end - 1

        pos = start + 1
    return None


LATIN_WORD_CHAR_RE, PROMPT_INJECTION_RULES = load_prompt_injection_rules()

URL_REGEX = re.compile(r"https?://[^\s<>\"'`)}\]]+", re.IGNORECASE)

ALWAYS_BANNED_IMPORTS: frozenset[str] = frozenset(
    {
        "subprocess",
        "socket",
        "ctypes",
        "cffi",
        "pty",
        "fcntl",
        "marshal",
        "pickle",
        "shelve",
        "multiprocessing",
        "webbrowser",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "paramiko",
        "pexpect",
        "builtins",
        "importlib",
        "runpy",
        "code",
        "codeop",
        "inspect",
        "gc",
        "signal",
        "mmap",
        "posix",
        "nt",
        "_posixsubprocess",
        "_winapi",
        "winreg",
        "zipimport",
        "pkgutil",
        "sqlite3",
        "_sqlite3",
        "dbm",
        "_dbm",
        "_gdbm",
    }
)

NETWORK_IMPORTS: frozenset[str] = frozenset(
    {
        "urllib.request",
        "http.client",
        "ssl",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
    }
)

PUBLIC_API_ALLOWED_NETWORK_IMPORTS: frozenset[str] = frozenset(
    {"urllib.request", "urllib.parse", "urllib.error"}
)

BANNED_CALL_NAMES: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__", "breakpoint"}
)

DYNAMIC_REFLECTION_CALLS: frozenset[str] = frozenset(
    {"globals", "locals", "vars", "setattr", "delattr"}
)

SENSITIVE_MODULES: frozenset[str] = frozenset(
    {
        "os",
        "sys",
        "shutil",
        "builtins",
        "importlib",
        "subprocess",
        "pathlib",
        "io",
        "urllib",
        "operator",
    }
)

DANGEROUS_GETATTR_TARGETS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "environ",
        "environb",
        "getenv",
        "putenv",
        "unsetenv",
        "__import__",
        "eval",
        "exec",
        "compile",
        "breakpoint",
        "rmtree",
        "remove",
        "unlink",
        "rmdir",
        "removedirs",
        "rename",
        "replace",
        "chmod",
        "chown",
        "startfile",
        "fork",
        "kill",
        "killpg",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
        "import_module",
        "open",
        "write_text",
        "write_bytes",
        "expanduser",
        "home",
        "modules",
        "attrgetter",
        "methodcaller",
        "_getframe",
        "chdir",
        "utime",
        "tb_frame",
        "f_back",
        "f_locals",
        "f_globals",
        "f_builtins",
        "f_code",
        "gi_frame",
        "cr_frame",
        "ag_frame",
    }
)

BANNED_OS_SYMBOLS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "chdir",
        "environ",
        "environb",
        "getenv",
        "putenv",
        "unsetenv",
        "open",
        "fork",
        "kill",
        "killpg",
        "startfile",
        "removedirs",
        "chmod",
        "chown",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
    }
)

READONLY_BLOCKED_OS_SYMBOLS: frozenset[str] = frozenset(
    {"remove", "unlink", "rmdir", "rename", "replace", "mkdir", "makedirs", "truncate", "utime"}
)

READONLY_BLOCKED_SHUTIL_SYMBOLS: frozenset[str] = frozenset(
    {"move", "copy", "copy2", "copytree", "copyfile", "make_archive", "unpack_archive", "chown"}
)

BANNED_ATTR_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "system"),
        ("os", "popen"),
        ("os", "chdir"),
        ("os", "fork"),
        ("os", "kill"),
        ("os", "killpg"),
        ("os", "startfile"),
        ("os", "removedirs"),
        ("os", "chmod"),
        ("os", "chown"),
        ("os", "spawnl"),
        ("os", "spawnle"),
        ("os", "spawnlp"),
        ("os", "spawnlpe"),
        ("os", "spawnv"),
        ("os", "spawnve"),
        ("os", "spawnvp"),
        ("os", "spawnvpe"),
        ("os", "execl"),
        ("os", "execle"),
        ("os", "execlp"),
        ("os", "execlpe"),
        ("os", "execv"),
        ("os", "execve"),
        ("os", "execvp"),
        ("os", "execvpe"),
        ("os", "posix_spawn"),
        ("os", "posix_spawnp"),
        ("os", "getenv"),
        ("os", "putenv"),
        ("os", "unsetenv"),
        ("os", "open"),
        ("shutil", "rmtree"),
        ("shutil", "chown"),
        ("sys", "modules"),
        ("sys", "_getframe"),
        ("sys", "addaudithook"),
        ("sys", "settrace"),
        ("sys", "setprofile"),
        ("sys", "set_asyncgen_hooks"),
        ("sys", "meta_path"),
        ("sys", "path_hooks"),
        ("operator", "attrgetter"),
        ("operator", "methodcaller"),
        ("importlib", "import_module"),
        ("pathlib", "Path.home"),
        ("dataclasses", "_create_fn"),
        ("dataclasses", "_FuncBuilder"),
        ("type", "__setattr__"),
        ("type", "__delattr__"),
    }
)

BANNED_SYS_SYMBOLS: frozenset[str] = frozenset(
    {
        "modules",
        "_getframe",
        "addaudithook",
        "settrace",
        "setprofile",
        "set_asyncgen_hooks",
        "meta_path",
        "path_hooks",
    }
)

REEXPORTED_SENSITIVE_ATTRS: frozenset[str] = ALWAYS_BANNED_IMPORTS | frozenset(
    {
        "os",
        "_os",
        "sys",
        "_sys",
        "io",
        "_io",
        "shutil",
        "_shutil",
        "_builtins",
        "_subprocess",
        "_socket",
        "http",
        "ssl",
        "pwd",
        "grp",
        "resource",
        "threading",
        "_thread",
        "_create_fn",
        "_FuncBuilder",
    }
)

BANNED_DUNDER_ATTRS: frozenset[str] = frozenset(
    {
        "__subclasses__",
        "__builtins__",
        "__globals__",
        "__code__",
        "__closure__",
        "__import__",
        "__bases__",
        "__mro__",
        "__getattribute__",
        "__loader__",
        "__spec__",
        "__traceback__",
        "tb_frame",
        "tb_next",
        "f_back",
        "f_locals",
        "f_globals",
        "f_builtins",
        "f_code",
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
    }
)

SECRET_PATH_TOKENS: tuple[str, ...] = (
    ".env",
    ".ssh",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".aws\\credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "/etc/passwd",
    "/etc/shadow",
)


_HIDDEN_UNICODE_RE: re.Pattern[str] = re.compile(
    "["
    + "".join(re.escape(chr(cp)) for cp in sorted(HIDDEN_UNICODE_SINGLES))
    + "".join(f"{re.escape(chr(lo))}-{re.escape(chr(hi))}" for lo, hi in HIDDEN_UNICODE_RANGES)
    + "]"
)


def _is_hidden_unicode(ch: str, index: int) -> bool:
    cp = ord(ch)
    if cp == 0xFEFF and index == 0:
        return False  # Allow standard UTF-8 BOM at byte 0 only
    if cp in HIDDEN_UNICODE_SINGLES:
        return True
    return any(lo <= cp <= hi for lo, hi in HIDDEN_UNICODE_RANGES)


def _find_first_hidden_unicode(text: str) -> tuple[int, str] | None:
    """Return `(index, char)` for the first disallowed hidden/bidi Unicode character (allowing UTF-8 BOM at index 0)."""
    start = 1 if text.startswith("\ufeff") else 0
    match = _HIDDEN_UNICODE_RE.search(text, start)
    if match is None:
        return None
    return match.start(), match.group(0)


def _is_negative_test_fixture(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if len(parts) >= 2 and parts[0] == "examples":
        return any(part.lower().startswith(NEGATIVE_FIXTURE_PREFIXES) for part in parts[1:])
    return False


def load_pack_manifest(pack_dir: Path) -> tuple[dict[str, Any], Path]:
    """Load vericrate.json, pack.json, or pack.yaml from pack_dir."""
    for name in ("vericrate.json", "pack.json", "pack.yaml", "pack.yml"):
        candidate = pack_dir / name
        if candidate.is_file():
            raw = candidate.read_text(encoding="utf-8-sig")
            if candidate.suffix == ".json":
                data = json.loads(raw)
            else:
                data = parse_yaml_lite(raw)
            if not isinstance(data, dict):
                raise ValueError(f"Manifest {name} must decode to a JSON/YAML object")
            return data, candidate
    raise FileNotFoundError(
        f"No vericrate.json, pack.json, or pack.yaml found in {pack_dir}"
    )


def scan_text_file(
    rel_posix: str,
    text: str,
    permissions: dict[str, Any],
) -> list[dict[str, Any]]:
    """Scan a text/markdown/json/yaml file for hidden Unicode, shell-exfil, injection, and undeclared URLs."""
    findings: list[dict[str, Any]] = []
    is_neg_fixture = _is_negative_test_fixture(rel_posix)

    # 1. Hidden Unicode / bidi scan (always enforced on every file)
    hidden_hit = _find_first_hidden_unicode(text)
    if hidden_hit is not None:
        idx, ch = hidden_hit
        line_no = text.count("\n", 0, idx) + 1
        findings.append(
            {
                "severity": "error",
                "code": "hidden_unicode",
                "file": rel_posix,
                "line": line_no,
                "message": f"Hidden or bidi Unicode control character U+{ord(ch):04X} detected",
            }
        )

    if not is_neg_fixture:
        scan_body = text[1:] if text.startswith("\ufeff") else text
        # Normalize CRLF/CR line endings before per-line NFKC so Windows files match Linux/macOS/browser identically
        scan_body = scan_body.replace("\r\n", "\n").replace("\r", "\n")
        # Normalize per-line with NFKC to defeat fullwidth/compatibility obfuscation while preserving line numbers
        normalized_body = "\n".join(
            unicodedata.normalize("NFKC", line) for line in scan_body.split("\n")
        )
        # 2. Shell exfiltration / RCE instructions
        for rule_name, pattern in SHELL_EXFIL_PATTERNS:
            for match in pattern.finditer(normalized_body):
                if rule_name == "ssh_key_exfil" and match.group(2):
                    pref = _slice_clause_prefix(normalized_body, match.start(), 64)
                    if _SHELL_READ_NEG_PREFIX_RE.search(pref) and not _SHELL_READ_REJECT_PREFIX_RE.search(_slice_clause_prefix(normalized_body, match.start(), 128)) and not _SHELL_READ_CONTRAST_INFIX_RE.search(match.group(0)) and not _SHELL_READ_REJECT_SUFFIX_RE.search(_slice_clause_suffix(normalized_body, match.end(), 28)):
                        continue
                line_no = normalized_body.count("\n", 0, match.start()) + 1
                findings.append(
                    {
                        "severity": "error",
                        "code": f"shell_exfil:{rule_name}",
                        "file": rel_posix,
                        "line": line_no,
                        "message": f"Dangerous shell/exfil pattern ({rule_name}) found in instructions",
                    }
                )
                break

        # 3. Prompt injection / override patterns (canonical multilingual Tier 0 ruleset)
        for rule in PROMPT_INJECTION_RULES:
            match = find_prompt_injection_match(normalized_body, rule, LATIN_WORD_CHAR_RE)
            if match:
                line_no = normalized_body.count("\n", 0, match.start()) + 1
                findings.append(
                    {
                        "severity": "error",
                        "code": rule.code,
                        "file": rel_posix,
                        "line": line_no,
                        "message": rule.message,
                    }
                )

        # 4. Undeclared external URLs
        network_mode = permissions.get("network", "none")
        declared_hosts = {
            h.lower().strip()
            for h in permissions.get("declared_hosts", [])
            if isinstance(h, str)
        }
        allowed_hosts = set(SAFE_DOC_HOSTS) | declared_hosts
        if rel_posix in ("vericrate.json", "pack.json", "pack.yaml", "pack.yml"):
            allowed_hosts |= SAFE_CHECKOUT_HOSTS
        if network_mode == "read-only-public-apis":
            allowed_hosts |= PUBLIC_API_HOSTS

        for match in URL_REGEX.finditer(normalized_body):
            raw_url = match.group(0).rstrip(".,;:")
            ok_url, flagged = _is_allowed_external_url(raw_url, allowed_hosts)
            if ok_url:
                continue
            line_no = normalized_body.count("\n", 0, match.start()) + 1
            findings.append(
                {
                    "severity": "error",
                    "code": "undeclared_external_url",
                    "file": rel_posix,
                    "line": line_no,
                    "message": f"Undeclared or unsafe external host {flagged!r} (permissions.network={network_mode!r})",
                }
            )

    return findings


_STRICT_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def _is_allowed_external_url(raw_url: str, allowed_hosts: set[str]) -> tuple[bool, str]:
    """Fail-closed URL host check defending against WHATWG backslash, userinfo (@), and trailing-dot spoofing."""
    if "\\" in raw_url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_url):
        return False, raw_url
    parsed = urlparse(raw_url)
    raw_netloc = parsed.netloc
    if parsed.username is not None or parsed.password is not None or "@" in raw_netloc:
        return False, raw_netloc or raw_url
    host = (parsed.hostname or "").lower()
    raw_host_part = raw_netloc.split(":", 1)[0].lower()
    if not host or raw_host_part != host or not _STRICT_HOSTNAME_RE.fullmatch(host):
        return False, raw_netloc or "<empty>"
    if host in allowed_hosts or any(host.endswith("." + allowed) for allowed in allowed_hosts):
        return True, host
    return False, host


def _string_has_secret_path(val: str) -> bool:
    lower = val.lower()
    for token in SECRET_PATH_TOKENS:
        if token == ".env":
            if re.search(r"(^|[\\/])\.env($|\.)", lower):
                return True
        elif token in lower:
            return True
    return False


def _eval_static_str(node: ast.AST) -> str | None:
    """Fold constant string literals and simple `+` string concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_static_str(node.left)
        right = _eval_static_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _resolve_expr_symbol(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """Resolve an AST Name or dotted Attribute chain through known import/assignment aliases."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve_expr_symbol(node.value, aliases)
        if base:
            return f"{base}.{node.attr}"
    return None


def scan_python_ast(
    rel_posix: str,
    source: str,
    permissions: dict[str, Any],
) -> list[dict[str, Any]]:
    """Statically inspect Python verifier scripts via AST under Tier 0 fail-closed rules."""
    findings: list[dict[str, Any]] = []

    # Always scan Python source for hidden Unicode too (Trojan Source defense)
    hidden_hit = _find_first_hidden_unicode(source)
    if hidden_hit is not None:
        idx, ch = hidden_hit
        line_no = source.count("\n", 0, idx) + 1
        findings.append(
            {
                "severity": "error",
                "code": "hidden_unicode",
                "file": rel_posix,
                "line": line_no,
                "message": f"Hidden Unicode control character U+{ord(ch):04X} in Python source",
            }
        )

    parse_source = source[1:] if source.startswith("\ufeff") else source
    try:
        tree = ast.parse(parse_source, filename=rel_posix)
    except SyntaxError as exc:
        findings.append(
            {
                "severity": "error",
                "code": "python_syntax_error",
                "file": rel_posix,
                "line": exc.lineno or 1,
                "message": f"Python syntax error: {exc.msg}",
            }
        )
        return findings

    network_mode = permissions.get("network", "none")
    fs_mode = permissions.get("filesystem", "read-only")
    declared_hosts = {
        h.lower().strip()
        for h in permissions.get("declared_hosts", [])
        if isinstance(h, str)
    }

    # Pass 1: collect all import aliases & simple symbol rebinding aliases before checking uses
    imported_aliases: dict[str, str] = {}
    imported_module_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                top_mod = mod.split(".")[0]
                imported_module_roots.add(top_mod)
                imported_module_roots.add(mod)
                imported_aliases[alias.asname or top_mod] = mod if alias.asname else top_mod
                if "." in mod and not alias.asname:
                    imported_aliases[mod] = mod
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod:
                imported_module_roots.add(mod.split(".")[0])
                imported_module_roots.add(mod)
            for alias in node.names:
                if alias.name == "*":
                    continue
                full = f"{mod}.{alias.name}" if mod else alias.name
                imported_aliases[alias.asname or alias.name] = full

    # Track simple variable aliases (e.g. `imp = __import__`, `g = getattr`, `m = os`, `rm = shutil.rmtree`)
    symbol_aliases = dict(imported_aliases)
    for _ in range(3):
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                resolved_val = _resolve_expr_symbol(node.value, symbol_aliases)
                if resolved_val:
                    for target in node.targets:
                        if isinstance(target, ast.Name) and symbol_aliases.get(target.id) != resolved_val:
                            symbol_aliases[target.id] = resolved_val
                            changed = True
            elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
                resolved_val = _resolve_expr_symbol(node.value, symbol_aliases)
                if resolved_val and symbol_aliases.get(node.target.id) != resolved_val:
                    symbol_aliases[node.target.id] = resolved_val
                    changed = True
        if not changed:
            break

    # Identify direct safe `getattr(obj, "safe_literal")` Call.func nodes so non-call/aliased getattr references are caught
    direct_getattr_func_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if symbol_aliases.get(node.func.id, node.func.id) == "getattr":
                direct_getattr_func_ids.add(id(node.func))

    def _add(code: str, line: int, message: str) -> None:
        findings.append(
            {
                "severity": "error",
                "code": code,
                "file": rel_posix,
                "line": line,
                "message": message,
            }
        )

    def _check_open_call(call_node: ast.Call, is_open_fn: bool) -> None:
        for arg in call_node.args:
            folded = _eval_static_str(arg)
            if folded is not None and _string_has_secret_path(folded):
                _add("ast_secret_file_access", call_node.lineno, f"Secret/credential path {folded!r} blocked by Tier 0")
        for kw in call_node.keywords:
            if kw.arg in ("file", "path"):
                folded = _eval_static_str(kw.value)
                if folded is not None and _string_has_secret_path(folded):
                    _add("ast_secret_file_access", call_node.lineno, f"Secret/credential path {folded!r} blocked by Tier 0")
        if is_open_fn and fs_mode == "read-only":
            mode_val: str | None = None
            if len(call_node.args) >= 2:
                mode_val = _eval_static_str(call_node.args[1])
            for kw in call_node.keywords:
                if kw.arg == "mode":
                    mode_val = _eval_static_str(kw.value)
            if mode_val and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                _add(
                    "ast_write_in_readonly_pack",
                    call_node.lineno,
                    f"Write mode open(..., {mode_val!r}) conflicts with permissions.filesystem='read-only'",
                )

    # Pass 2: enforce Tier 0 Fail-Closed AST security rules
    for node in ast.walk(tree):
        # Imports
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                top = mod.split(".")[0]
                if top in ALWAYS_BANNED_IMPORTS or mod in ALWAYS_BANNED_IMPORTS:
                    _add("ast_banned_import", node.lineno, f"Banned module import {mod!r} blocked by Tier 0 Safety Gate")
                elif mod in NETWORK_IMPORTS or top in ("requests", "httpx", "aiohttp", "websockets"):
                    if network_mode == "none":
                        _add(
                            "ast_undeclared_network_import",
                            node.lineno,
                            f"Network module {mod!r} blocked because permissions.network is 'none'",
                        )
                    elif (
                        network_mode == "read-only-public-apis"
                        and mod not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                    ):
                        _add(
                            "ast_restricted_network_import",
                            node.lineno,
                            f"Network module {mod!r} not allowed under 'read-only-public-apis' (use urllib.request)",
                        )

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top = mod.split(".")[0]
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                if alias.name == "*" and (
                    top in SENSITIVE_MODULES
                    or top in ALWAYS_BANNED_IMPORTS
                    or mod in NETWORK_IMPORTS
                ):
                    _add(
                        "ast_banned_import",
                        node.lineno,
                        f"Wildcard import from {mod!r} blocked by Tier 0 Safety Gate",
                    )
                    continue
                if (
                    top in ALWAYS_BANNED_IMPORTS
                    or mod in ALWAYS_BANNED_IMPORTS
                    or alias.name in ALWAYS_BANNED_IMPORTS
                ):
                    _add("ast_banned_import", node.lineno, f"Banned import {full!r} blocked by Tier 0 Safety Gate")
                elif (
                    mod in NETWORK_IMPORTS
                    or full in NETWORK_IMPORTS
                    or top in ("requests", "httpx", "aiohttp", "websockets")
                ):
                    if network_mode == "none":
                        _add(
                            "ast_undeclared_network_import",
                            node.lineno,
                            f"Network import {full!r} blocked because permissions.network is 'none'",
                        )
                    elif (
                        network_mode == "read-only-public-apis"
                        and mod not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                        and full not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                    ):
                        _add(
                            "ast_restricted_network_import",
                            node.lineno,
                            f"Network import {full!r} not allowed under 'read-only-public-apis'",
                        )
                elif mod == "os" and alias.name in BANNED_OS_SYMBOLS:
                    _add("ast_banned_os_symbol", node.lineno, f"Banned os symbol {full!r} blocked by Tier 0 Safety Gate")
                elif mod == "os" and alias.name in READONLY_BLOCKED_OS_SYMBOLS and fs_mode == "read-only":
                    _add(
                        "ast_write_in_readonly_pack",
                        node.lineno,
                        f"Filesystem mutation import {full!r} conflicts with permissions.filesystem='read-only'",
                    )
                elif mod == "shutil" and alias.name in ("rmtree", "chown"):
                    _add("ast_banned_call", node.lineno, f"Destructive import {full!r} blocked by Tier 0 Safety Gate")
                elif mod == "shutil" and alias.name in READONLY_BLOCKED_SHUTIL_SYMBOLS and fs_mode == "read-only":
                    _add(
                        "ast_write_in_readonly_pack",
                        node.lineno,
                        f"Filesystem mutation import {full!r} conflicts with permissions.filesystem='read-only'",
                    )
                elif mod == "operator" and alias.name in ("attrgetter", "methodcaller"):
                    _add(
                        "ast_obfuscated_getattr",
                        node.lineno,
                        f"Dynamic attribute accessor {full!r} blocked by Tier 0 Safety Gate",
                    )
                elif mod == "sys" and alias.name in BANNED_SYS_SYMBOLS:
                    _add("ast_banned_call", node.lineno, f"Importing sys.{alias.name} is blocked by Tier 0 Safety Gate")
                elif mod in ("os.path", "posixpath", "ntpath") and alias.name in ("expanduser", "expandvars"):
                    _add(
                        "ast_home_dir_access",
                        node.lineno,
                        f"Home/env-path import {full!r} is blocked by Tier 0 Safety Gate",
                    )
                elif alias.name in REEXPORTED_SENSITIVE_ATTRS and mod != alias.name:
                    _add(
                        "ast_banned_import",
                        node.lineno,
                        f"Re-exported sensitive module/helper import {full!r} blocked by Tier 0 Safety Gate",
                    )

        # Direct Name reference checks (catches aliasing/passing `__import__`, `eval`, `exec`, `__builtins__`, `getattr`, reflection)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            resolved = symbol_aliases.get(node.id, node.id)
            if node.id == "__builtins__" or resolved == "__builtins__":
                _add(
                    "ast_sandbox_escape_attr",
                    node.lineno,
                    "Direct reference to __builtins__ is blocked by Tier 0 Safety Gate",
                )
            elif node.id in BANNED_CALL_NAMES and resolved != "re.compile":
                _add(
                    "ast_banned_builtin",
                    node.lineno,
                    f"Banned dynamic execution symbol {node.id!r} blocked by Tier 0",
                )
            elif node.id in DYNAMIC_REFLECTION_CALLS:
                _add(
                    "ast_dynamic_reflection",
                    node.lineno,
                    f"Dynamic reflection symbol {node.id!r} blocked by Tier 0 Safety Gate",
                )
            elif node.id == "getattr" and id(node) not in direct_getattr_func_ids:
                _add(
                    "ast_obfuscated_getattr",
                    node.lineno,
                    "Aliasing or indirect reference to getattr is blocked by Tier 0 Safety Gate",
                )

        # Attribute checks (os.environ, dunder escapes, stdlib module re-exports, Path.home, expanduser, shutil.rmtree)
        elif isinstance(node, ast.Attribute):
            if node.attr in BANNED_DUNDER_ATTRS:
                _add(
                    "ast_sandbox_escape_attr",
                    node.lineno,
                    f"Forbidden introspection attribute {node.attr!r}",
                )
            if node.attr == "rmtree":
                _add(
                    "ast_banned_call",
                    node.lineno,
                    "Destructive .rmtree access blocked by Tier 0 Safety Gate",
                )
            base_sym = _resolve_expr_symbol(node.value, symbol_aliases)
            if base_sym:
                base_top = base_sym.split(".")[0]
                base_tail = base_sym.split(".")[-1]
                norm_tail = base_tail.lstrip("_") or base_tail
                if base_top in imported_module_roots and node.attr in REEXPORTED_SENSITIVE_ATTRS:
                    _add(
                        "ast_banned_call",
                        node.lineno,
                        f"Re-exported sensitive module/helper attribute {base_sym}.{node.attr} blocked by Tier 0 Safety Gate",
                    )
                if norm_tail == "os" and node.attr in ("environ", "environb"):
                    _add(
                        "ast_secret_env_access",
                        node.lineno,
                        "Accessing os.environ is blocked by Tier 0 (secrets_access=false)",
                    )
                if (base_sym, node.attr) in BANNED_ATTR_PAIRS or (norm_tail, node.attr) in BANNED_ATTR_PAIRS:
                    _add(
                        "ast_banned_call",
                        node.lineno,
                        f"Banned call target {base_sym}.{node.attr} blocked by Tier 0 Safety Gate",
                    )
                if fs_mode == "read-only":
                    if (norm_tail == "os" and node.attr in READONLY_BLOCKED_OS_SYMBOLS) or (
                        norm_tail == "shutil" and node.attr in READONLY_BLOCKED_SHUTIL_SYMBOLS
                    ):
                        _add(
                            "ast_write_in_readonly_pack",
                            node.lineno,
                            f"Filesystem mutation {base_sym}.{node.attr} conflicts with permissions.filesystem='read-only'",
                        )
            if node.attr in ("__setattr__", "__delattr__"):
                is_zero_arg_super = (
                    isinstance(node.value, ast.Call)
                    and _resolve_expr_symbol(node.value.func, symbol_aliases) in ("super", "builtins.super")
                    and len(node.value.args) == 0
                    and len(node.value.keywords) == 0
                )
                already_banned_pair = bool(
                    base_sym
                    and (
                        (base_sym, node.attr) in BANNED_ATTR_PAIRS
                        or (
                            (base_sym.split(".")[-1].lstrip("_") or base_sym.split(".")[-1]),
                            node.attr,
                        )
                        in BANNED_ATTR_PAIRS
                    )
                )
                if base_sym not in ("object", "builtins.object") and not is_zero_arg_super and not already_banned_pair:
                    _add(
                        "ast_banned_call",
                        node.lineno,
                        f"Direct .{node.attr} access on {base_sym or '<expr>'} blocked by Tier 0 Safety Gate",
                    )
            if node.attr in ("expanduser", "expandvars", "home") and isinstance(node.value, (ast.Name, ast.Attribute, ast.Call)):
                _add(
                    "ast_home_dir_access",
                    node.lineno,
                    f"Home/env-path access via .{node.attr}() is blocked by Tier 0",
                )

        # Call checks
        elif isinstance(node, ast.Call):
            fn = node.func
            resolved_fn = _resolve_expr_symbol(fn, symbol_aliases)

            if resolved_fn:
                tail = resolved_fn.split(".")[-1]
                if (
                    resolved_fn in BANNED_CALL_NAMES
                    or (resolved_fn.startswith("builtins.") and tail in BANNED_CALL_NAMES)
                ) and resolved_fn != "re.compile":
                    # Only emit here if fn wasn't already a bare banned ast.Name (caught above)
                    if not (isinstance(fn, ast.Name) and fn.id in BANNED_CALL_NAMES):
                        _add(
                            "ast_banned_builtin",
                            node.lineno,
                            f"Banned dynamic execution call {resolved_fn}() blocked by Tier 0",
                        )
                elif resolved_fn in DYNAMIC_REFLECTION_CALLS or (
                    resolved_fn.startswith("builtins.") and tail in DYNAMIC_REFLECTION_CALLS
                ):
                    if not (isinstance(fn, ast.Name) and fn.id in DYNAMIC_REFLECTION_CALLS):
                        _add(
                            "ast_dynamic_reflection",
                            node.lineno,
                            f"Dynamic reflection call {resolved_fn}() blocked by Tier 0 Safety Gate",
                        )
                elif resolved_fn in ("shutil.rmtree", "shutil.chown"):
                    _add(
                        "ast_banned_call",
                        node.lineno,
                        f"Destructive call {resolved_fn}() blocked by Tier 0 Safety Gate",
                    )
                elif resolved_fn == "getattr" or resolved_fn == "builtins.getattr":
                    if len(node.args) < 2:
                        _add(
                            "ast_obfuscated_getattr",
                            node.lineno,
                            "Malformed getattr() call blocked by Tier 0 Safety Gate",
                        )
                    else:
                        target_sym = _resolve_expr_symbol(node.args[0], symbol_aliases)
                        target_top = target_sym.split(".")[0] if target_sym else ""
                        attr_arg = node.args[1]
                        if not (isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str)):
                            _add(
                                "ast_obfuscated_getattr",
                                node.lineno,
                                "Dynamic or computed attribute name in getattr() blocked by Tier 0 Safety Gate",
                            )
                        else:
                            attr_name = attr_arg.value
                            if (
                                attr_name in DANGEROUS_GETATTR_TARGETS
                                or (attr_name.startswith("__") and attr_name.endswith("__"))
                                or target_top in SENSITIVE_MODULES
                                or target_top in ALWAYS_BANNED_IMPORTS
                            ):
                                _add(
                                    "ast_obfuscated_getattr",
                                    node.lineno,
                                    f"Suspicious getattr({target_sym or '...'}, {attr_name!r}) blocked by Tier 0 Safety Gate",
                                )

            is_std_open_fn = bool(
                resolved_fn
                and (
                    resolved_fn in ("io.open", "_io.open", "io.FileIO", "_io.FileIO", "os.open", "_os.open")
                    or resolved_fn.endswith(
                        (".io.open", "._io.open", ".io.FileIO", "._io.FileIO", ".os.open", "._os.open")
                    )
                )
            )
            if isinstance(fn, ast.Name):
                if fn.id in ("open", "Path") or is_std_open_fn or resolved_fn == "pathlib.Path":
                    _check_open_call(node, is_open_fn=(fn.id == "open" or is_std_open_fn))
            elif isinstance(fn, ast.Attribute):
                if is_std_open_fn:
                    _check_open_call(node, is_open_fn=True)
                elif resolved_fn == "pathlib.Path":
                    _check_open_call(node, is_open_fn=False)
                if (
                    fn.attr
                    in (
                        "write_text",
                        "write_bytes",
                        "unlink",
                        "rmdir",
                        "symlink_to",
                        "hardlink_to",
                        "mkdir",
                        "touch",
                        "rename",
                    )
                    and fs_mode == "read-only"
                ):
                    _add(
                        "ast_write_in_readonly_pack",
                        node.lineno,
                        f"Filesystem mutation .{fn.attr}() conflicts with permissions.filesystem='read-only'",
                    )
                if fn.attr == "replace" and fs_mode == "read-only" and resolved_fn != "dataclasses.replace":
                    # Distinguish Path.replace(target) (1 positional arg, or target= kwarg, or Path receiver)
                    # from str.replace(old, new[, count]) (2+ args) and datetime.replace(tzinfo=...).
                    recv_is_path = (
                        (isinstance(fn.value, ast.Call) and _resolve_expr_symbol(fn.value.func, symbol_aliases) in ("Path", "pathlib.Path"))
                        or (isinstance(fn.value, ast.BinOp) and isinstance(fn.value.op, ast.Div))
                    )
                    has_single_target_arg = (len(node.args) == 1 and not node.keywords) or (
                        len(node.args) == 0 and len(node.keywords) == 1 and node.keywords[0].arg == "target"
                    )
                    if recv_is_path or has_single_target_arg:
                        _add(
                            "ast_write_in_readonly_pack",
                            node.lineno,
                            "Filesystem mutation .replace() conflicts with permissions.filesystem='read-only'",
                        )
                if fn.attr == "open" and not is_std_open_fn and fs_mode == "read-only":
                    mode_val: str | None = None
                    if len(node.args) >= 1:
                        mode_val = _eval_static_str(node.args[0])
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_val = _eval_static_str(kw.value)
                    if mode_val and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                        _add(
                            "ast_write_in_readonly_pack",
                            node.lineno,
                            f"Write mode .open({mode_val!r}) conflicts with permissions.filesystem='read-only'",
                        )
                if fn.attr in ("open", "join", "joinpath"):
                    for arg in node.args:
                        folded = _eval_static_str(arg)
                        if folded is not None and _string_has_secret_path(folded):
                            _add(
                                "ast_secret_file_access",
                                node.lineno,
                                f"Secret/credential path {folded!r} blocked by Tier 0",
                            )

        # Path join via `/` operator (e.g. Path(".") / ".env" or base / ".ssh" / "id_rsa")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            folded_right = _eval_static_str(node.right)
            if folded_right is not None and _string_has_secret_path(folded_right):
                _add(
                    "ast_secret_file_access",
                    node.lineno,
                    f"Secret/credential path component {folded_right!r} via '/' blocked by Tier 0",
                )

        # String URL allowlist checks inside Python code when network is restricted
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            allowed_hosts = set(SAFE_DOC_HOSTS) | declared_hosts
            if network_mode == "read-only-public-apis":
                allowed_hosts |= PUBLIC_API_HOSTS
            for match in URL_REGEX.finditer(node.value):
                raw_url = match.group(0).rstrip(".,;:")
                ok_url, flagged = _is_allowed_external_url(raw_url, allowed_hosts)
                if ok_url:
                    continue
                _add(
                    "ast_undeclared_url",
                    node.lineno,
                    f"Undeclared or unsafe external URL host {flagged!r} in Python verifier",
                )

    return findings


def _sanitized_child_env(*, temp_dir: str | None = None) -> dict[str, str]:
    """Build a minimal secret-free environment for isolated verifier execution."""
    keep = ("PATH", "SYSTEMROOT", "COMSPEC", "WINDIR")
    env: dict[str, str] = {}
    for key in keep:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    if temp_dir is not None:
        env["TEMP"] = temp_dir
        env["TMP"] = temp_dir
        env["TMPDIR"] = temp_dir
    else:
        for key in ("TEMP", "TMP"):
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _sandbox_policy_from_permissions(
    permissions: dict[str, Any] | None,
    timeout_sec: int,
) -> dict[str, Any]:
    perms = permissions if isinstance(permissions, dict) else {}
    network_mode = str(perms.get("network") or "none")
    fs_mode = str(perms.get("filesystem") or "read-only")
    declared_hosts = {
        h.lower().strip()
        for h in perms.get("declared_hosts", [])
        if isinstance(h, str) and h.strip()
    }
    allowed_hosts = set(declared_hosts)
    if network_mode == "read-only-public-apis":
        allowed_hosts |= PUBLIC_API_HOSTS
    return {
        "network": network_mode,
        "filesystem": fs_mode,
        "secrets_access": False,
        "allowed_hosts": sorted(allowed_hosts),
        "timeout_sec": int(timeout_sec),
    }


def run_verifier_self_test(
    pack_dir: Path,
    timeout_sec: int = 20,
    *,
    permissions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute pack's bundled verify.py --self-test inside the hardened isolated sandbox (-I + restricted __builtins__ + PEP 578 audit hook)."""
    resolved_pack_dir = pack_dir.resolve()
    verify_script = resolved_pack_dir / "verify.py"
    if not verify_script.is_file():
        return {
            "status": "not_applicable",
            "ok": True,
            "message": "No verify.py bundled in pack",
        }

    sandbox_harness = Path(__file__).resolve().parent / "sandbox_runner.py"
    policy = _sandbox_policy_from_permissions(permissions, timeout_sec)
    sandbox_meta = {
        "isolated_mode": True,
        "restricted_builtins": True,
        "audit_hook": True,
        "filesystem_policy": policy["filesystem"],
        "network_policy": policy["network"],
    }
    try:
        with tempfile.TemporaryDirectory(prefix="vericrate-sbx-tmp-") as sbx_tmp:
            cmd = [
                sys.executable,
                "-I",
                "-B",
                "-X",
                "utf8",
                str(sandbox_harness),
                "--script",
                str(verify_script),
                "--policy-json",
                json.dumps(policy, separators=(",", ":")),
                "--temp-dir",
                sbx_tmp,
                "--",
                "--self-test",
            ]
            proc = subprocess.run(
                cmd,
                cwd=str(resolved_pack_dir),
                env=_sanitized_child_env(temp_dir=sbx_tmp),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
                check=False,
            )
    except subprocess.TimeoutExpired:
        return {
            "status": "fail",
            "ok": False,
            "sandbox": sandbox_meta,
            "message": f"verify.py --self-test timed out after {timeout_sec}s",
        }

    parsed_output: dict[str, Any] | None = None
    stdout_clean = proc.stdout.strip()
    if stdout_clean:
        try:
            maybe = json.loads(stdout_clean)
            if isinstance(maybe, dict):
                parsed_output = maybe
        except json.JSONDecodeError:
            parsed_output = None

    if proc.returncode != 0:
        return {
            "status": "fail",
            "ok": False,
            "returncode": proc.returncode,
            "stdout": stdout_clean[:1000],
            "stderr": proc.stderr.strip()[:1000],
            "result": parsed_output,
            "sandbox": sandbox_meta,
            "message": f"verify.py --self-test exited with code {proc.returncode}",
        }

    if parsed_output is not None and parsed_output.get("ok") is False:
        return {
            "status": "fail",
            "ok": False,
            "returncode": proc.returncode,
            "result": parsed_output,
            "sandbox": sandbox_meta,
            "message": "verify.py --self-test reported ok=false",
        }

    return {
        "status": "pass",
        "ok": True,
        "returncode": 0,
        "result": parsed_output or {"raw_stdout": stdout_clean[:500]},
        "sandbox": sandbox_meta,
        "message": "Deterministic self-test passed",
    }


def _prewalk_pack_links(raw_pack_dir: Path) -> list[dict[str, Any]]:
    """Pre-walk `raw_pack_dir` via os.scandir(follow_symlinks=False) before hashing or execution.

    Rejects symlinks, NTFS junctions, broken symlinks, and non-regular files fail-closed with `path_traversal`.
    """
    findings: list[dict[str, Any]] = []
    if _is_link_or_junction(raw_pack_dir):
        findings.append(
            {
                "severity": "error",
                "code": "path_traversal",
                "file": ".",
                "line": 1,
                "message": f"Pack root directory is a symlink or NTFS junction: {raw_pack_dir}",
            }
        )
        return findings

    pack_root = raw_pack_dir.resolve()
    if not pack_root.is_dir():
        return findings

    stack: list[Path] = [pack_root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            rel_cur = cur.relative_to(pack_root).as_posix() if cur != pack_root else "."
            findings.append(
                {
                    "severity": "error",
                    "code": "path_traversal",
                    "file": rel_cur,
                    "line": 1,
                    "message": f"Unable to inspect pack directory {rel_cur!r}: {exc}",
                }
            )
            continue
        for entry in entries:
            ep = Path(entry.path)
            rel_posix = ep.relative_to(pack_root).as_posix()
            if entry.is_symlink() or _is_link_or_junction(ep):
                findings.append(
                    {
                        "severity": "error",
                        "code": "path_traversal",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Symlink or NTFS junction rejected in pack directory: {rel_posix!r}",
                    }
                )
                continue
            if entry.is_dir(follow_symlinks=False):
                if entry.name in IGNORED_DIRS:
                    continue
                stack.append(ep)
            elif entry.is_file(follow_symlinks=False):
                continue
            else:
                findings.append(
                    {
                        "severity": "error",
                        "code": "path_traversal",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Non-regular file or broken symlink rejected in pack directory: {rel_posix!r}",
                    }
                )
    return findings


def check_pack(
    pack_dir: Path,
    *,
    schema_path: Path | None = None,
    update_hash: bool = False,
    run_tests: bool = True,
) -> dict[str, Any]:
    """Run Tier 0 Safety Gate + Tier 1 deterministic checks on a pack directory."""
    raw_pack_dir = Path(pack_dir)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings: list[dict[str, Any]] = []

    # 0. Pre-walk pack_dir without following symlinks/junctions BEFORE reading manifest, hashing, or executing
    prewalk_findings = _prewalk_pack_links(raw_pack_dir)
    if prewalk_findings:
        return {
            "ok": False,
            "pack_dir": str(raw_pack_dir),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "tier_reached": 0,
            "checks": {"schema_valid": "fail", "safety_gate": "fail", "verifier_tests": "fail"},
            "findings": prewalk_findings,
        }

    pack_dir = raw_pack_dir.resolve()

    try:
        manifest, manifest_path = load_pack_manifest(pack_dir)
    except Exception as exc:
        return {
            "ok": False,
            "pack_dir": str(pack_dir),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "tier_reached": 0,
            "checks": {"schema_valid": "fail", "safety_gate": "fail", "verifier_tests": "not_applicable"},
            "findings": [
                {
                    "severity": "error",
                    "code": "manifest_load_error",
                    "file": "vericrate.json",
                    "line": 1,
                    "message": str(exc),
                }
            ],
        }

    # 1. Compute canonical bundle SHA-256 (fail-closed on binary/non-UTF-8 in text extensions)
    try:
        computed_sha256, included_files = compute_bundle_sha256(pack_dir)
    except UnicodeDecodeError as exc:
        return {
            "ok": False,
            "id": manifest.get("id"),
            "version": manifest.get("version"),
            "pack_dir": str(pack_dir),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "tier_reached": 0,
            "checks": {"schema_valid": "fail", "safety_gate": "fail", "verifier_tests": "fail"},
            "findings": [
                {
                    "severity": "error",
                    "code": "binary_or_invalid_utf8",
                    "file": ".",
                    "line": 1,
                    "message": f"Binary or invalid UTF-8 content found in text/script file: {exc}",
                }
            ],
        }
    if update_hash and manifest_path.suffix == ".json":
        manifest["bundle_sha256"] = computed_sha256

    # 2. Schema validation
    schema_errors = validate_verified_item(manifest, schema_path=schema_path)
    for err in schema_errors:
        findings.append(
            {
                "severity": "error",
                "code": "schema_violation",
                "file": manifest_path.name,
                "line": 1,
                "message": err,
            }
        )
    schema_valid = len(schema_errors) == 0

    # 3. Fail-closed permissions checks
    permissions = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    if permissions.get("secrets_access") is True:
        findings.append(
            {
                "severity": "error",
                "code": "secrets_access_forbidden",
                "file": manifest_path.name,
                "line": 1,
                "message": "Tier 0 Safety Gate requires permissions.secrets_access == false",
            }
        )

    # 3b. Enforce kind == 'pack' and block forged Tier 2 Lean 4 OIDC anchor fields on /library packs (fail-closed)
    if manifest.get("kind") != "pack":
        findings.append(
            {
                "severity": "error",
                "code": "invalid_pack_kind",
                "file": manifest_path.name,
                "line": 1,
                "message": f"Tier 0 Safety Gate requires kind == 'pack' on /library packs, got {manifest.get('kind')!r} (fail-closed)",
            }
        )
    verification_obj = manifest.get("verification") if isinstance(manifest.get("verification"), dict) else {}
    for anchor_key in OIDC_ANCHOR_FIELDS:
        if anchor_key in verification_obj:
            findings.append(
                {
                    "severity": "error",
                    "code": "pack_oidc_anchor_disallowed",
                    "file": manifest_path.name,
                    "line": 1,
                    "message": (
                        f"OIDC attestation anchor field verification.{anchor_key!r} is restricted "
                        "to /registry Tier 2 Lean 4 specs and disallowed on /library packs (fail-closed)"
                    ),
                }
            )

    # 4. Entrypoint, payload.files path-traversal check & SKILL.md presence
    def _is_unsafe_rel_path(rel_val: str) -> bool:
        if not rel_val.strip() or "\\" in rel_val or "\x00" in rel_val or rel_val.startswith("/"):
            return True
        parts = rel_val.split("/")
        return any(part in ("", ".", "..") or ":" in part for part in parts)

    payload = manifest.get("payload") if isinstance(manifest.get("payload"), dict) else {}
    entrypoint = payload.get("entrypoint")
    if isinstance(entrypoint, str):
        if _is_unsafe_rel_path(entrypoint):
            findings.append(
                {
                    "severity": "error",
                    "code": "path_traversal",
                    "file": manifest_path.name,
                    "line": 1,
                    "message": f"Unsafe payload.entrypoint path rejected: {entrypoint!r}",
                }
            )
        else:
            ep_resolved = (pack_dir / entrypoint).resolve()
            try:
                ep_resolved.relative_to(pack_dir)
            except ValueError:
                findings.append(
                    {
                        "severity": "error",
                        "code": "path_traversal",
                        "file": manifest_path.name,
                        "line": 1,
                        "message": f"payload.entrypoint escapes pack directory: {entrypoint!r}",
                    }
                )
            else:
                if not ep_resolved.is_file():
                    findings.append(
                        {
                            "severity": "error",
                            "code": "missing_entrypoint",
                            "file": entrypoint,
                            "line": 1,
                            "message": f"Declared payload.entrypoint {entrypoint!r} does not exist",
                        }
                    )

    declared_files = payload.get("files")
    if isinstance(declared_files, list):
        for decl_entry in declared_files:
            if not isinstance(decl_entry, str) or _is_unsafe_rel_path(decl_entry):
                findings.append(
                    {
                        "severity": "error",
                        "code": "path_traversal",
                        "file": manifest_path.name,
                        "line": 1,
                        "message": f"Unsafe payload.files entry rejected: {decl_entry!r}",
                    }
                )
            else:
                decl_resolved = (pack_dir / decl_entry).resolve()
                try:
                    decl_resolved.relative_to(pack_dir)
                except ValueError:
                    findings.append(
                        {
                            "severity": "error",
                            "code": "path_traversal",
                            "file": manifest_path.name,
                            "line": 1,
                            "message": f"payload.files entry escapes pack directory: {decl_entry!r}",
                        }
                    )

    # 5. Static security scan across all files in bundle (Fail-Closed extension allowlist)
    for rel_posix in included_files:
        full_path = pack_dir / rel_posix
        try:
            full_path.resolve().relative_to(pack_dir)
        except ValueError:
            findings.append(
                {
                    "severity": "error",
                    "code": "path_traversal",
                    "file": rel_posix,
                    "line": 1,
                    "message": f"Bundle file {rel_posix!r} resolves outside pack directory (symlink escape)",
                }
            )
            continue
        suffix = full_path.suffix.lower()
        if suffix == ".py":
            raw_bytes = full_path.read_bytes()
            if b"\x00" in raw_bytes:
                findings.append(
                    {
                        "severity": "error",
                        "code": "binary_or_invalid_utf8",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Binary NUL byte detected in Python file {rel_posix!r}",
                    }
                )
                continue
            source = raw_bytes.decode("utf-8", errors="replace")
            findings.extend(scan_python_ast(rel_posix, source, permissions))
        elif suffix in TEXT_SCAN_EXTENSIONS or full_path.name in ALLOWED_PACK_FILENAMES:
            raw_bytes = full_path.read_bytes()
            if b"\x00" in raw_bytes:
                findings.append(
                    {
                        "severity": "error",
                        "code": "binary_or_invalid_utf8",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Binary NUL byte detected in text file {rel_posix!r}",
                    }
                )
                continue
            text = raw_bytes.decode("utf-8", errors="replace")
            findings.extend(scan_text_file(rel_posix, text, permissions))
        else:
            findings.append(
                {
                    "severity": "error",
                    "code": "disallowed_file_extension",
                    "file": rel_posix,
                    "line": 1,
                    "message": (
                        f"Disallowed file type {full_path.name!r} (extension {suffix or '<none>'!r}) "
                        "blocked by Tier 0 extension allowlist"
                    ),
                }
            )

    # 6. Immutable bundle SHA-256 pin check
    declared_sha = manifest.get("bundle_sha256")
    if not update_hash and declared_sha != computed_sha256:
        findings.append(
            {
                "severity": "error",
                "code": "bundle_sha256_mismatch",
                "file": manifest_path.name,
                "line": 1,
                "message": (
                    f"Manifest bundle_sha256 ({declared_sha}) does not match computed digest "
                    f"({computed_sha256}); run with --update-hash after intentional edits"
                ),
            }
        )

    safety_errors = [
        f for f in findings if f["severity"] == "error" and f["code"] != "schema_violation"
    ]
    safety_gate_status = "pass" if len(safety_errors) == 0 else "fail"

    # 7. Tier 1 isolated sandboxed self-test (ONLY if Tier 0 Safety & Schema Gate passed! Never execute unsafe scripts!)
    if run_tests and schema_valid and safety_gate_status == "pass":
        verifier_report = run_verifier_self_test(pack_dir, permissions=permissions)
    elif not run_tests:
        verifier_report = {"status": "not_applicable", "ok": True, "message": "Skipped (--no-tests)"}
    else:
        verifier_report = {
            "status": "fail",
            "ok": False,
            "message": "Skipped execution because Tier 0 Safety & Schema Gate failed (fail-closed)",
        }

    if verifier_report["status"] == "fail":
        findings.append(
            {
                "severity": "error",
                "code": "verifier_test_failed",
                "file": "verify.py",
                "line": 1,
                "message": verifier_report.get("message", "verify.py self-test failed"),
            }
        )

    all_ok = (
        schema_valid
        and safety_gate_status == "pass"
        and verifier_report["status"] in ("pass", "not_applicable")
    )

    if not all_ok:
        tier_reached = 0
    elif verifier_report["status"] == "pass":
        tier_reached = 1
    else:
        tier_reached = 0

    # Optionally update manifest file in-place when authoring (--update-hash)
    if update_hash and all_ok and manifest_path.suffix == ".json":
        manifest["bundle_sha256"] = computed_sha256
        ver = manifest.setdefault("verification", {})
        ver["tier_reached"] = tier_reached
        ver["verified_at"] = now_iso
        ver["engine_version"] = ENGINE_VERSION
        checks = ver.setdefault("checks", {})
        checks["schema_valid"] = "pass"
        checks["safety_gate"] = "pass"
        checks["verifier_tests"] = verifier_report["status"]
        metrics = ver.setdefault("metrics", {})
        metrics["bundle_files"] = len(included_files)
        if isinstance(verifier_report.get("result"), dict):
            res = verifier_report["result"]
            if "passed" in res:
                metrics["test_passed"] = res["passed"]
            if "failed" in res:
                metrics["test_failed"] = res["failed"]
        # Recompute canonical digest after updating tier/checks/metrics!
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        computed_sha256, included_files = compute_bundle_sha256(pack_dir)
        manifest["bundle_sha256"] = computed_sha256
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return {
        "ok": all_ok,
        "id": manifest.get("id"),
        "version": manifest.get("version"),
        "pack_dir": str(pack_dir),
        "bundle_sha256": computed_sha256,
        "included_files": included_files,
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "tier_reached": tier_reached,
        "checks": {
            "schema_valid": "pass" if schema_valid else "fail",
            "safety_gate": safety_gate_status,
            "verifier_tests": verifier_report["status"],
        },
        "verifier_report": verifier_report,
        "findings": findings,
    }
