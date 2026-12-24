"""Fast static Lean 4 / Palomar pre-flight checker (`vericrate check lean`)."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION
from .lean_common import IGNORED_LEAN_DIRS, is_within_root as _is_within_root
from .lean_meta_scripts import is_eligible_meta_script_rel, verify_meta_scripts_isolation
from .palomar_yaml import VALID_PALOMAR_RELATIONSHIPS, validate_formalization_yaml

ALLOWED_STATEMENT_IMPORT_PREFIXES: tuple[str, ...] = (
    "Mathlib",
    "Std",
    "Init",
    "Batteries",
    "Aesop",
    "Qq",
)

_LEAN_CMD_BOUNDARY = r"(?<![.\w'!?«`])"

TRUST_BOUNDARY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sorry", re.compile(r"\b(?:sorry|sorryAx)\b")),
    ("custom_axiom", re.compile(rf"{_LEAN_CMD_BOUNDARY}axiom\s+")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("trust_compiler", re.compile(r"\b(?:ofReduceBool|ofReduceNat|trustCompiler)\b")),
    ("unsafe", re.compile(rf"{_LEAN_CMD_BOUNDARY}unsafe\s+")),
    ("implemented_by", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bimplemented_by\b")),
    ("extern_attr", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bextern\b")),
    ("csimp_attr", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bcsimp\b")),
    ("partial_def", re.compile(rf"{_LEAN_CMD_BOUNDARY}partial\s+(?:unsafe\s+)?def\b")),
    ("io_call", re.compile(r"\bIO\.")),
    ("run_cmd", re.compile(rf"{_LEAN_CMD_BOUNDARY}(?:run_cmd|run_elab|run_meta)\b")),
    ("dbg_trace", re.compile(r"\bdbg_trace\b")),
    (
        "interpolated_str_syntax",
        re.compile(r"\b(?:interpolatedStr|interpolatedStrNoAntiquot|interpolatedStrFn)\b"),
    ),
]

TACTIC_PROOF_PATTERN = re.compile(r":=\s*by\b")
_TOKEN_BOUNDARY_PREV_CHARS: frozenset[str] = frozenset({".", "`"})
_ALWAYS_INTERP_PREFIXES: tuple[str, ...] = ("println!", "s!", "f!")
_LEAN_IMPORT_INTERP_PREFIXES: tuple[str, ...] = (
    "throwError",
    "m!",
    "reportIssue!",
    "reportDbgIssue!",
    "reportEMatchIssue!",
)
_LEAN_IMPORT_AT_INTERP_KEYWORDS: tuple[str, ...] = ("throwErrorAt",)
_LEAN_IMPORT_NAMED_INTERP_KEYWORDS: tuple[str, ...] = (
    "throwNamedError",
    "logNamedError",
    "logNamedWarning",
)
_LEAN_IMPORT_NAMED_AT_INTERP_KEYWORDS: tuple[str, ...] = (
    "throwNamedErrorAt",
    "logNamedErrorAt",
    "logNamedWarningAt",
)
_BUILTIN_INTERP_SHADOW_ATOMS: frozenset[str] = frozenset(
    {
        "s!",
        "f!",
        "m!",
        "println!",
        "throwError",
        "throwErrorAt",
        "throwNamedError",
        "throwNamedErrorAt",
        "logNamedError",
        "logNamedErrorAt",
        "logNamedWarning",
        "logNamedWarningAt",
        "reportIssue!",
        "reportDbgIssue!",
        "reportEMatchIssue!",
        "Macro.trace[",
        "trace[",
        "trace_goal[",
    }
)
_CUSTOM_TOKEN_COLLISION_RE = re.compile(
    r"(r#*$|(?:println!|throwError(?:At)?|(?:throw|log)Named(?:Error|Warning)(?:At)?|report(?:Dbg|EMatch)?Issue!|(?:Macro\.)?trace\[[^\]]*\]?|trace_goal\[[^\]]*\]?|[sfm]!)$)"
)
_SYNTAX_DECL_KEYWORDS: frozenset[str] = frozenset(
    {
        "syntax",
        "macro",
        "notation",
        "prefix",
        "infix",
        "infixl",
        "infixr",
        "postfix",
        "elab",
        "binder_predicate",
    }
)
_LEAN_COMMAND_STARTERS: frozenset[str] = frozenset(
    {
        "def",
        "theorem",
        "lemma",
        "example",
        "axiom",
        "abbrev",
        "opaque",
        "structure",
        "inductive",
        "class",
        "instance",
        "namespace",
        "section",
        "end",
        "open",
        "variable",
        "universe",
        "set_option",
        "import",
        "attribute",
        "private",
        "protected",
        "public",
        "local",
        "scoped",
        "noncomputable",
        "partial",
        "unsafe",
        "meta",
        "mutual",
        "run_cmd",
        "run_elab",
        "run_meta",
        "macro_rules",
        "elab_rules",
        "declare_syntax_cat",
        "initialize",
        "builtin_initialize",
        "export",
        "deriving",
        "module",
        "prelude",
    }
) | _SYNTAX_DECL_KEYWORDS
# Non-reserved identifiers that Lean 4 allows as `declare_syntax_cat` names in body code
# (`lemma` is a Mathlib macro; `module`/`prelude` are file-header-only directives) must NOT
# prematurely terminate `in_header_decl` inside `_extract_custom_syntax_info`.
_SYNTAX_HEADER_END_STARTERS: frozenset[str] = _LEAN_COMMAND_STARTERS - frozenset(
    {"lemma", "module", "prelude"}
)
_HEADER_MODIFIER_KEYWORDS: frozenset[str] = frozenset({"public", "private", "meta"})
_LEAN_AT_CLAUSE_TERMINATORS: frozenset[str] = (
    frozenset({"else", "then", "in", "where", "with", "catch", "finally"}) | _LEAN_COMMAND_STARTERS
)
_LEAN_AT_TERM_STARTERS: frozenset[str] = frozenset(
    {"if", "match", "fun", "let", "have", "show", "do", "by"}
)
_LEAN_AT_CLOSE_DELIMS: frozenset[str] = frozenset({")", "]", "}", "⟩", "›", ",", ";"})
_LEAN_AT_UNPARSEABLE_MAX_TERM_STARTERS: frozenset[str] = frozenset(
    {"StateRefT", "inferInstanceAs", "haveI", "letI", "fun"}
)
_LEAN_AT_BENIGN_COMBINATORS: tuple[str, ...] = (
    "++",
    "<|>",
    ">>=",
    ">>",
    "|>",
    "<*>",
    "<*",
    "*>",
    "&&",
    "||",
    ":",
)
_STX_QUOT_CATS: frozenset[str] = frozenset({"stx", "syntax", "macroArg", "notationItem"})
_LEAN_M_INTERP_EXACT_MODULES: frozenset[str] = frozenset(
    {
        "Lean",
        "Lean.AddDecl",
        "Lean.Attributes",
        "Lean.AutoDecl",
        "Lean.BuiltinDocAttr",
        "Lean.Class",
        "Lean.CoreM",
        "Lean.DeclarationRange",
        "Lean.DefEqAttrib",
        "Lean.ErrorExplanation",
        "Lean.Exception",
        "Lean.ExtraModUses",
        "Lean.IdentifierSuggestion",
        "Lean.KeyedDeclsAttribute",
        "Lean.LabelAttribute",
        "Lean.Log",
        "Lean.Message",
        "Lean.MonadEnv",
        "Lean.ReducibilityAttrs",
        "Lean.Replay",
        "Lean.ReservedNameAction",
        "Lean.ResolveName",
        "Lean.ScopedEnvExtension",
        "Lean.Shell",
        "Lean.Structure",
        "Lean.SubExpr",
        "Lean.Util.Trace",
    }
)
_LEAN_M_INTERP_PREFIXES: tuple[str, ...] = (
    "Lean.Message.",
    "Lean.Exception.",
    "Lean.Log.",
    "Lean.CoreM.",
    "Lean.Meta.",
    "Lean.Elab.",
    "Lean.Parser.",
    "Lean.ParserCompiler.",
    "Lean.Linter.",
    "Lean.Server.",
    "Lean.Widget.",
    "Lean.PrettyPrinter.",
    "Lean.Compiler.",
    "Lean.Language.",
    "Lean.LibrarySuggestions.",
    "Lean.PostprocessTraces.",
)
_LEAN_M_INTERP_PREFIX_ROOTS: frozenset[str] = frozenset(
    p[:-1] for p in _LEAN_M_INTERP_PREFIXES
)
# Verified leaf modules inside the above Lean 4.36.0 subpackages that do NOT transitively import Lean.Message.
_LEAN_M_NON_INTERP_SUBMODULES: frozenset[str] = frozenset(
    {
        "Lean.Compiler.BorrowedAnnotation",
        "Lean.Compiler.ClosedTermCache",
        "Lean.Compiler.FFI",
        "Lean.Compiler.IR.LLVMBindings",
        "Lean.Compiler.LCNF.ConfigOptions",
        "Lean.Compiler.LCNF.PublicDeclsExt",
        "Lean.Compiler.LCNF.Simp.Config",
        "Lean.Compiler.MetaAttr",
        "Lean.Compiler.ModPkgExt",
        "Lean.Compiler.NameDemangling",
        "Lean.Compiler.NameMangling",
        "Lean.Compiler.NoncomputableAttr",
        "Lean.Compiler.Old",
        "Lean.Elab.ConfigEval.Commands",
        "Lean.Elab.InfoTree.Basic",
        "Lean.Elab.InfoTree.Types",
        "Lean.Elab.RecAppSyntax",
        "Lean.Elab.Tactic.Omega.MinNatAbs",
        "Lean.Linter.CodeQuality.Basic",
        "Lean.Meta.ArgsPacker.Basic",
        "Lean.Meta.DiscrTree.Types",
        "Lean.Meta.Match.MVarRenaming",
        "Lean.Meta.MonadSimp",
        "Lean.Meta.Sym.Arith.Poly",
        "Lean.Meta.Sym.Arith.ToExpr",
        "Lean.Meta.Sym.Arith.VarRename",
        "Lean.Meta.Sym.ExprPtr",
        "Lean.Meta.Sym.LitValues",
        "Lean.Meta.Sym.Offset",
        "Lean.Meta.Tactic.BVDecide.LRAT.Trim",
        "Lean.Meta.Tactic.FVarSubst",
        "Lean.Meta.Tactic.Grind.AC.Seq",
        "Lean.Meta.Tactic.Grind.AC.ToExpr",
        "Lean.Meta.Tactic.Grind.AC.VarRename",
        "Lean.Meta.Tactic.Grind.Arith.Cutsat.VarRename",
        "Lean.Meta.Tactic.Grind.Arith.Linear.ToExpr",
        "Lean.Meta.Tactic.Grind.Arith.Linear.VarRename",
        "Lean.Meta.Tactic.Grind.Arith.Types",
        "Lean.Meta.Tactic.Grind.CastLike",
        "Lean.Meta.Tactic.Grind.CheckResult",
        "Lean.Meta.Tactic.Grind.VarRename",
        "Lean.Meta.TransparencyMode",
        "Lean.PrettyPrinter.Delaborator.Options",
        "Lean.Server.AsyncList",
        "Lean.Server.Completion.CompletionItemCompression",
        "Lean.Server.RequestCancellation",
        "Lean.Server.Rpc.Basic",
        "Lean.Server.ServerTask",
        "Lean.Server.Test.Refs",
        "Lean.Widget.TaggedText",
        "Lean.Widget.Types",
    }
)
HEX64_PATTERN = re.compile(r"\b[0-9a-fA-F]{64}\b")
LEAN_CHAR_LITERAL_RE = re.compile(
    r"'(?:[^'\\\r\n]|\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[^\r\n]))'"
)


def _walk_repo_lean_entries(
    repo_dir: Path,
) -> tuple[list[Path], list[Path], list[tuple[Path, str]]]:
    """Walk `repo_dir` without following directory symlinks (skipping `IGNORED_LEAN_DIRS`).

    Returns `(lean_files, internal_symlink_dirs, escaping_symlinks)` sorted deterministically:
      - `lean_files`: regular or in-root symlinked `.lean` file paths inside `repo_dir`
      - `internal_symlink_dirs`: symlinked directories resolving safely inside `repo_dir`
      - `escaping_symlinks`: `(path, reason)` for escaping, dangling, cyclic, or unreadable symlinks/entries
    """
    resolved_root = repo_dir.resolve()
    lean_files: list[Path] = []
    internal_symlink_dirs: list[Path] = []
    escaping_symlinks: list[tuple[Path, str]] = []

    stack: list[Path] = [resolved_root]
    while stack:
        cur_dir = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            escaping_symlinks.append((cur_dir, "Unable to scan directory safely inside repository root"))
            continue

        subdirs: list[Path] = []
        for entry in entries:
            if entry.name in IGNORED_LEAN_DIRS:
                continue
            entry_path = Path(entry.path)
            try:
                is_link = entry.is_symlink() or entry_path.is_symlink()
            except OSError:
                escaping_symlinks.append((entry_path, "Unable to inspect path safely inside repository root"))
                continue

            if is_link:
                if not _is_within_root(entry_path, resolved_root):
                    escaping_symlinks.append(
                        (
                            entry_path,
                            "resolves outside repository root, is dangling, or forms a loop (fail-closed)",
                        )
                    )
                    continue
                try:
                    is_dir_target = entry_path.is_dir()
                except OSError:
                    escaping_symlinks.append(
                        (entry_path, "Unable to inspect symlink target safely inside repository root")
                    )
                    continue
                if is_dir_target:
                    try:
                        resolved_target = entry_path.resolve(strict=True)
                        if cur_dir.resolve(strict=False).is_relative_to(resolved_target):
                            escaping_symlinks.append(
                                (entry_path, "forms a directory symlink cycle inside repository root (fail-closed)")
                            )
                            continue
                    except (OSError, RuntimeError):
                        escaping_symlinks.append(
                            (entry_path, "forms a symlink loop or unreadable directory target (fail-closed)")
                        )
                        continue
                    internal_symlink_dirs.append(entry_path)
                elif entry.name.endswith(".lean"):
                    lean_files.append(entry_path)
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                escaping_symlinks.append((entry_path, "Unable to inspect path safely inside repository root"))
                continue

            if is_dir:
                subdirs.append(entry_path)
            elif entry.name.endswith(".lean"):
                lean_files.append(entry_path)

        # Push in reverse order so DFS visits alphabetically
        for sd in reversed(subdirs):
            stack.append(sd)

    lean_files.sort(key=lambda p: p.relative_to(resolved_root).as_posix())
    internal_symlink_dirs.sort(key=lambda p: p.relative_to(resolved_root).as_posix())
    escaping_symlinks.sort(key=lambda item: item[0].relative_to(resolved_root).as_posix())
    return lean_files, internal_symlink_dirs, escaping_symlinks


def _is_lean_letter_like(ch: str) -> bool:
    """Exact port of Lean 4 `isLetterLike` (`Init/Meta/Defs.lean`)."""
    cp = ord(ch)
    return (
        (0x03B1 <= cp <= 0x03C9 and cp != 0x03BB)
        or (0x0391 <= cp <= 0x03A9 and cp != 0x03A0 and cp != 0x03A3)
        or (0x03CA <= cp <= 0x03FB)
        or (0x1F00 <= cp <= 0x1FFE)
        or (0x2100 <= cp <= 0x214F)
        or (0x1D49C <= cp <= 0x1D59F)
        or (0x00C0 <= cp <= 0x00FF and cp != 0x00D7 and cp != 0x00F7)
        or (0x0100 <= cp <= 0x017F)
    )


def _is_lean_subscript_alnum(ch: str) -> bool:
    """Exact port of Lean 4 `isSubScriptAlnum` (`Init/Meta/Defs.lean`)."""
    cp = ord(ch)
    return (
        (0x2080 <= cp <= 0x2089)
        or (0x2090 <= cp <= 0x209C)
        or (0x1D62 <= cp <= 0x1D6A)
        or cp == 0x2C7C
    )


def _is_lean_id_first(ch: str) -> bool:
    return ch.isalpha() or ch == "_" or _is_lean_letter_like(ch)


def _is_lean_id_rest(ch: str) -> bool:
    """Exact port of Lean 4 `isIdRest` (`Init/Meta/Defs.lean`)."""
    return (
        ch.isalnum()
        or ch in ("_", "'", "!", "?")
        or _is_lean_letter_like(ch)
        or _is_lean_subscript_alnum(ch)
    )


def _is_token_start(source: str, idx: int) -> bool:
    """Return True iff `source[idx]` is not continuing a preceding Lean identifier,
    dotted projection, or backtick Name literal.

    Note: `»` is intentionally NOT excluded because Lean 4's `identFnAux`
    (`Lean/Parser/Basic.lean`) terminates a guillemet token immediately at `»` unless `.`
    follows, and Lean 4 rejects `«`/`»` inside syntax atoms (`error: invalid atom`).
    """
    if idx <= 0:
        return True
    prev = source[idx - 1]
    return not _is_lean_id_rest(prev) and prev not in _TOKEN_BOUNDARY_PREV_CHARS


def _is_interp_prefix_follower(source: str, end: int) -> bool:
    n = len(source)
    if end >= n:
        return False
    after = source[end]
    if after == '"' or after.isspace():
        return True
    if after == "-" and end + 1 < n and source[end + 1] == "-":
        return True
    if after == "/" and end + 1 < n and source[end + 1] == "-":
        return True
    return False


def _is_shadowed_interp_atom(atom: str) -> bool:
    return (
        atom in _BUILTIN_INTERP_SHADOW_ATOMS
        or atom.startswith("Macro.trace[")
        or atom.startswith("trace[")
        or atom.startswith("trace_goal[")
    )


def _is_colliding_custom_token(atom: str) -> bool:
    """Return True iff `atom` has a non-empty, non-identifier prefix directly before a
    Lean 4 raw-string (`r#*`) or built-in interpolated-string prefix."""
    m = _CUSTOM_TOKEN_COLLISION_RE.search(atom)
    if m is None or m.start() == 0:
        return False
    prev = atom[m.start() - 1]
    return not _is_lean_id_rest(prev) and prev not in _TOKEN_BOUNDARY_PREV_CHARS


def _skip_lean_ws_and_comments(source: str, pos: int) -> int:
    """Advance `pos` past Lean whitespace, `--` line comments, and nested `/- ... -/` block comments."""
    n = len(source)
    i = pos
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and nxt == "-":
            nl = source.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and nxt == "-":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "-":
                    depth += 1
                    i += 2
                elif source[i] == "-" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        break
    return i


def _skip_lean_dotted_ident(source: str, pos: int) -> int:
    """Skip a Lean dotted identifier (supporting `«...»` segments), returning end offset or -1."""
    peeked = _peek_header_token(source, pos)
    if peeked is None:
        return -1
    return peeked[1]


def _skip_lean_raw_str(source: str, start: int) -> int:
    """Skip a Lean 4 raw string literal `r#*"..."#*` starting at `start`, returning end offset or -1."""
    n = len(source)
    rj = start + 1
    while rj < n and source[rj] == "#":
        rj += 1
    if rj >= n or source[rj] != '"':
        return -1
    hashes = rj - (start + 1)
    rk = rj + 1
    while rk < n:
        ce = rk + 1 + hashes
        if source[rk] == '"' and (
            hashes == 0 or (ce <= n and source[rk + 1 : ce] == "#" * hashes)
        ):
            return ce
        rk += 1
    return -1


def _skip_lean_plain_str(source: str, start: int) -> int:
    """Skip a Lean 4 plain string literal starting at opening `"` at `start`, returning end offset or -1."""
    n = len(source)
    j = start + 1
    while j < n:
        if source[j] == "\\" and j + 1 < n:
            j += 2
            continue
        if source[j] == '"':
            return j + 1
        j += 1
    return -1


def _skip_lean_balanced(
    source: str,
    start: int,
    open_ch: str,
    close_ch: str,
    *,
    allow_m: bool = True,
    ordered_custom_tokens: tuple[str, ...] = (),
    _depth: int = 0,
) -> int:
    """Skip a balanced delimiter group starting at `start`, respecting Lean comments, strings,
    raw strings, char literals, guillemets, and nested interpolated strings."""
    n = len(source)
    depth = 1
    j = start + 1
    interp_mode = False
    interp_stack: list[int] = []
    expect_interp_str = False
    pending_interp_quote_indices: set[int] = set()
    while j < n and depth > 0:
        c = source[j]
        nc = source[j + 1] if j + 1 < n else ""
        if interp_mode:
            if c == "\\" and j + 1 < n:
                j += 2
            elif c == '"':
                interp_mode = False
                j += 1
            elif c == "{":
                interp_stack.append(0)
                interp_mode = False
                j += 1
            else:
                j += 1
            continue
        if c == "-" and nc == "-":
            nl = source.find("\n", j + 2)
            j = n if nl == -1 else nl + 1
            continue
        if c == "/" and nc == "-":
            bd = 1
            j += 2
            while j < n and bd > 0:
                if source[j] == "/" and j + 1 < n and source[j + 1] == "-":
                    bd += 1
                    j += 2
                elif source[j] == "-" and j + 1 < n and source[j + 1] == "/":
                    bd -= 1
                    j += 2
                else:
                    j += 1
            continue
        if c == "«":
            expect_interp_str = False
            eg = source.find("»", j + 1)
            if eg == -1:
                return -1
            j = eg + 1
            continue
        if c == "r" and _is_token_start(source, j):
            raw_end = _skip_lean_raw_str(source, j)
            if raw_end != -1:
                expect_interp_str = False
                j = raw_end
                continue
            rj = j + 1
            while rj < n and source[rj] == "#":
                rj += 1
            if rj < n and source[rj] == '"':
                return -1
        if ordered_custom_tokens:
            clen = _match_custom_token(source, j, ordered_custom_tokens)
            if clen > 0:
                expect_interp_str = False
                j += clen
                continue
        if _depth < 16:
            c_interp = _match_complex_interp_prefix(
                source,
                j,
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth + 1,
            )
            if c_interp is not None:
                kw_len, q_idx = c_interp
                expect_interp_str = False
                pending_interp_quote_indices.add(q_idx)
                j += kw_len
                continue
        ip_len = _match_builtin_interp_prefix(source, j, allow_m=allow_m)
        if ip_len > 0:
            expect_interp_str = True
            j += ip_len
            continue
        if interp_stack:
            if c == "{":
                expect_interp_str = False
                interp_stack[-1] += 1
                j += 1
                continue
            if c == "}":
                expect_interp_str = False
                if interp_stack[-1] == 0:
                    interp_stack.pop()
                    interp_mode = True
                else:
                    interp_stack[-1] -= 1
                j += 1
                continue
        if c == "'" and (j == 0 or not _is_lean_id_rest(source[j - 1])):
            cm = LEAN_CHAR_LITERAL_RE.match(source, j)
            if cm is not None:
                expect_interp_str = False
                j = cm.end()
                continue
        if c == '"':
            is_pending = j in pending_interp_quote_indices
            if is_pending:
                pending_interp_quote_indices.discard(j)
            if expect_interp_str or is_pending:
                interp_mode = True
                expect_interp_str = False
                j += 1
                continue
            expect_interp_str = False
            ps_end = _skip_lean_plain_str(source, j)
            if ps_end == -1:
                return -1
            j = ps_end
            continue
        if c == open_ch:
            expect_interp_str = False
            depth += 1
        elif c == close_ch:
            expect_interp_str = False
            depth -= 1
        elif not c.isspace():
            expect_interp_str = False
        j += 1
    return j if (depth == 0 and not interp_mode and not interp_stack) else -1


def _skip_lean_interp_str(
    source: str,
    quote_pos: int,
    *,
    allow_m: bool = True,
    ordered_custom_tokens: tuple[str, ...] = (),
    _depth: int = 0,
) -> int:
    """Skip a Lean 4 interpolated string literal starting at opening `"` at `quote_pos`, returning end offset or -1."""
    n = len(source)
    j = quote_pos + 1
    while j < n:
        c = source[j]
        if c == "\\" and j + 1 < n:
            j += 2
            continue
        if c == '"':
            return j + 1
        if c == "{":
            j = _skip_lean_balanced(
                source,
                j,
                "{",
                "}",
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth,
            )
            if j == -1:
                return -1
            continue
        j += 1
    return -1


def _skip_lean_max_term_prefixes(source: str, pos: int) -> int:
    """Advance `pos` past built-in Lean 4 `term:max` leading prefixes (`@`, `↑`, `⇑`, `↥`, `no_index`)."""
    n = len(source)
    i = pos
    while i < n:
        if source[i] in ("@", "\u2191", "\u21d1", "\u21a5"):
            i = _skip_lean_ws_and_comments(source, i + 1)
            continue
        if (
            source.startswith("no_index", i)
            and _is_token_start(source, i)
            and (i + 8 >= n or not _is_lean_id_rest(source[i + 8]))
        ):
            ws_after = _skip_lean_ws_and_comments(source, i + 8)
            if ws_after > i + 8:
                i = ws_after
                continue
        break
    return i


def _skip_lean_max_term(
    source: str,
    pos: int,
    *,
    allow_m: bool = True,
    ordered_custom_tokens: tuple[str, ...] = (),
    _depth: int = 0,
) -> int:
    """Skip a single Lean 4 `term:max` argument (for `throwErrorAt` / `*Named*At`), returning end offset or -1."""
    n = len(source)
    i = _skip_lean_max_term_prefixes(source, pos)
    if i >= n:
        return -1
    ch = source[i]
    is_num_lit = False

    def _skip_balanced(start: int, open_ch: str, close_ch: str) -> int:
        return _skip_lean_balanced(
            source,
            start,
            open_ch,
            close_ch,
            allow_m=allow_m,
            ordered_custom_tokens=ordered_custom_tokens,
            _depth=_depth,
        )

    delim_pairs = {"(": ")", "[": "]", "{": "}", "⟨": "⟩", "‹": "›"}
    if ch in delim_pairs:
        i = _skip_balanced(i, ch, delim_pairs[ch])
        if i == -1:
            return -1
    elif ch == "\u00b7":
        i += 1
    elif ch == "#" and i + 1 < n and source[i + 1] == "[":
        i = _skip_balanced(i + 1, "[", "]")
        if i == -1:
            return -1
    elif ch == "." and i + 1 < n and (
        source[i + 1] == "«" or _is_lean_id_first(source[i + 1]) or source[i + 1] == "("
    ):
        if source[i + 1] == "(":
            i = _skip_balanced(i + 1, "(", ")")
        else:
            i = _skip_lean_dotted_ident(source, i + 1)
        if i == -1:
            return -1
    elif ch == "$" and i + 1 < n:
        if source[i + 1] in delim_pairs:
            i = _skip_balanced(i + 1, source[i + 1], delim_pairs[source[i + 1]])
        else:
            i = _skip_lean_dotted_ident(source, i + 1)
        if i == -1:
            return -1
        if (
            i + 1 < n
            and source[i] == ":"
            and (source[i + 1] == "«" or _is_lean_id_first(source[i + 1]))
        ):
            i = _skip_lean_dotted_ident(source, i + 1)
            if i == -1:
                return -1
    elif ch == "?" and i + 1 < n and (source[i + 1] == "«" or _is_lean_id_first(source[i + 1])):
        i = _skip_lean_dotted_ident(source, i + 1)
        if i == -1:
            return -1
    elif ch == "`" and i + 1 < n:
        if source[i + 1] == "`" and i + 2 < n and (
            source[i + 2] == "«" or _is_lean_id_first(source[i + 2])
        ):
            i = _skip_lean_dotted_ident(source, i + 2)
        elif source[i + 1] in ("(", "["):
            i = _skip_balanced(i + 1, source[i + 1], delim_pairs[source[i + 1]])
        elif source[i + 1] == "«" or _is_lean_id_first(source[i + 1]):
            i = _skip_lean_dotted_ident(source, i + 1)
        else:
            return -1
        if i == -1:
            return -1
    elif ch == "r" and _is_token_start(source, i):
        raw_end = _skip_lean_raw_str(source, i)
        if raw_end != -1:
            i = raw_end
        else:
            i = _skip_lean_dotted_ident(source, i)
            if i == -1:
                return -1
    elif ch == '"':
        i = _skip_lean_plain_str(source, i)
        if i == -1:
            return -1
    elif ch == "'" and (i == 0 or not _is_lean_id_rest(source[i - 1])):
        cm = LEAN_CHAR_LITERAL_RE.match(source, i)
        if cm is None:
            return -1
        i = cm.end()
    elif (
        ch in ("s", "f", "m")
        and _is_token_start(source, i)
        and i + 1 < n
        and source[i + 1] == "!"
        and (ch != "m" or allow_m)
        and _is_interp_prefix_follower(source, i + 2)
    ):
        q_pos = _skip_lean_ws_and_comments(source, i + 2)
        if q_pos < n and source[q_pos] == '"':
            i = _skip_lean_interp_str(
                source,
                q_pos,
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth,
            )
            if i == -1:
                return -1
        else:
            i = _skip_lean_dotted_ident(source, i)
            if i == -1:
                return -1
    elif ch == "«" or _is_lean_id_first(ch):
        i = _skip_lean_dotted_ident(source, i)
        if i == -1:
            return -1
    elif ch.isdigit():
        is_num_lit = True
        if ch == "0" and i + 1 < n and source[i + 1] in ("x", "X", "b", "B", "o", "O"):
            i += 2
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
        else:
            while i < n and (source[i].isdigit() or source[i] == "_"):
                i += 1
            if i + 1 < n and source[i] == "." and source[i + 1].isdigit():
                is_num_lit = False
                i += 2
                while i < n and (source[i].isdigit() or source[i] == "_"):
                    i += 1
            if i < n and source[i] in ("e", "E"):
                exp_j = i + 1
                if exp_j < n and source[exp_j] in ("+", "-"):
                    exp_j += 1
                if exp_j < n and source[exp_j].isdigit():
                    is_num_lit = False
                    i = exp_j + 1
                    while i < n and (source[i].isdigit() or source[i] == "_"):
                        i += 1
    else:
        return -1

    while i < n:
        if source[i] == "." and i + 1 < n:
            if source[i + 1].isdigit():
                is_num_lit = False
                i += 2
                while i < n and source[i].isdigit():
                    i += 1
                continue
            if source[i + 1] == "{":
                is_num_lit = False
                nxt_end = _skip_balanced(i + 1, "{", "}")
                if nxt_end == -1:
                    return -1
                i = nxt_end
                continue
            if source[i + 1] == "«" or _is_lean_id_first(source[i + 1]):
                is_num_lit = False
                nxt_end = _skip_lean_dotted_ident(source, i + 1)
                if nxt_end == -1:
                    break
                i = nxt_end
                continue
        elif source[i] == "[":
            is_num_lit = False
            nxt_end = _skip_balanced(i, "[", "]")
            if nxt_end == -1:
                return -1
            i = nxt_end
            if i < n and source[i] == "'":
                if _depth >= 16:
                    return -1
                proof_pos = _skip_lean_ws_and_comments(source, i + 1)
                proof_end = _skip_lean_max_term(
                    source,
                    proof_pos,
                    allow_m=allow_m,
                    ordered_custom_tokens=ordered_custom_tokens,
                    _depth=_depth + 1,
                )
                if proof_end == -1:
                    return -1
                i = proof_end
            continue
        elif source[i] == "#":
            if i + 2 < n and source[i + 1] == "'" and not source[i + 2].isspace():
                if _depth >= 16:
                    return -1
                is_num_lit = False
                rhs_end = _skip_lean_max_term(
                    source,
                    i + 2,
                    allow_m=allow_m,
                    ordered_custom_tokens=ordered_custom_tokens,
                    _depth=_depth + 1,
                )
                if rhs_end == -1:
                    return -1
                i = rhs_end
                continue
            if is_num_lit and i + 1 < n and not source[i + 1].isspace():
                if _depth >= 16:
                    return -1
                is_num_lit = False
                rhs_end = _skip_lean_max_term(
                    source,
                    i + 1,
                    allow_m=allow_m,
                    ordered_custom_tokens=ordered_custom_tokens,
                    _depth=_depth + 1,
                )
                if rhs_end == -1:
                    return -1
                i = rhs_end
                continue
        elif source[i] in ("!", "?"):
            is_num_lit = False
            i += 1
            continue
        elif source.startswith("\u207b\u00b9", i):
            is_num_lit = False
            i += 2
            continue
        else:
            ws_i = _skip_lean_ws_and_comments(source, i)
            if ws_i > i and source.startswith("\u207b\u00b9", ws_i):
                is_num_lit = False
                i = ws_i + 2
                continue
        break
    return i


def _has_bare_string_ahead(source: str, pos: int) -> bool:
    """Return True iff a bare string literal `"` appears at or after `pos` (outside comments,
    guillemets, char literals, and raw string literals)."""
    n = len(source)
    i = pos
    while i < n:
        next_i = _skip_lean_ws_and_comments(source, i)
        if next_i != i:
            i = next_i
            continue
        ch = source[i]
        if ch == "«":
            eg = source.find("»", i + 1)
            if eg == -1:
                return False
            i = eg + 1
            continue
        if ch == "'" and (i == 0 or not _is_lean_id_rest(source[i - 1])):
            cm = LEAN_CHAR_LITERAL_RE.match(source, i)
            if cm is not None:
                i = cm.end()
                continue
        if ch == "r" and _is_token_start(source, i):
            raw_end = _skip_lean_raw_str(source, i)
            if raw_end != -1:
                i = raw_end
                continue
            rj = i + 1
            while rj < n and source[rj] == "#":
                rj += 1
            if rj < n and source[rj] == '"':
                return False
        if ch == '"':
            return True
        i += 1
    return False


def _skip_named_error_ident(source: str, pos: int) -> int:
    """Skip a `*Named*At` error-name identifier (dotted ident or `$ident[:cat]` antiquotation)."""
    n = len(source)
    if pos >= n:
        return -1
    if source[pos] == "$" and pos + 1 < n:
        end = _skip_lean_dotted_ident(source, pos + 1)
        if end == -1:
            return -1
        if (
            end + 1 < n
            and source[end] == ":"
            and (source[end + 1] == "«" or _is_lean_id_first(source[end + 1]))
        ):
            return _skip_lean_dotted_ident(source, end + 1)
        return end
    return _skip_lean_dotted_ident(source, pos)


def _peek_ident_word(source: str, pos: int) -> str | None:
    """Return the Lean identifier word starting at `pos`, or None."""
    n = len(source)
    if pos >= n or not _is_lean_id_first(source[pos]):
        return None
    j = pos + 1
    while j < n and _is_lean_id_rest(source[j]):
        j += 1
    return source[pos:j]


def _matches_custom_syntax_atom_span(
    source: str, start: int, end: int, custom_syntax_atoms: frozenset[str]
) -> bool:
    if not custom_syntax_atoms or start >= end:
        return False
    if source[start:end] in custom_syntax_atoms:
        return True
    i = _skip_lean_max_term_prefixes(source, start)
    return i < end and source[i:end] in custom_syntax_atoms


def _match_bracket_trace_quote(source: str, idx: int, prefix: str) -> int:
    """If `source[idx:]` starts with `prefix` (e.g. `Macro.trace[` or `trace[`) followed by
    a trace-class identifier, `]`, whitespace/comments, and `"`, return the index of `"`; else -1."""
    if not source.startswith(prefix, idx):
        return -1
    n = len(source)
    j = idx + len(prefix)
    has_ident = False
    while j < n:
        c = source[j]
        nxt_c = source[j + 1] if j + 1 < n else ""
        if c == "]":
            if not has_ident:
                return -1
            q = _skip_lean_ws_and_comments(source, j + 1)
            return q if (q < n and source[q] == '"') else -1
        if c == "-" and nxt_c == "-":
            nl_pos = source.find("\n", j + 2)
            if nl_pos == -1:
                return -1
            j = nl_pos + 1
            continue
        if c == "/" and nxt_c == "-":
            depth = 1
            j += 2
            while j < n and depth > 0:
                if source[j] == "/" and j + 1 < n and source[j + 1] == "-":
                    depth += 1
                    j += 2
                elif source[j] == "-" and j + 1 < n and source[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            continue
        if c == "«":
            close_g = source.find("»", j + 1)
            if close_g == -1 or "\n" in source[j:close_g]:
                return -1
            has_ident = True
            j = close_g + 1
            continue
        if c in ('"', "["):
            return -1
        if not c.isspace():
            has_ident = True
        j += 1
    return -1


def _match_complex_interp_prefix(
    source: str,
    idx: int,
    *,
    allow_m: bool,
    ordered_custom_tokens: tuple[str, ...] = (),
    custom_syntax_atoms: frozenset[str] = frozenset(),
    has_untrusted_max_term_syntax: bool = False,
    unparseable_offsets: list[int] | None = None,
    _depth: int = 0,
) -> tuple[int, int] | None:
    """Match a bracketed or multi-argument built-in `interpolatedStr` prefix at `idx`
    (`Macro.trace[...]`, and when `allow_m=True`: `trace[...]`, `trace_goal[...]`,
    `throwErrorAt <term>`, `{throw,log}Named{Error,Warning} <ident>`,
    `{throw,log}Named{Error,Warning}At <term> <ident>`).

    Returns `(keyword_len, opening_quote_idx)` if an interpolated string literal starts at
    `opening_quote_idx`, or None otherwise. When `unparseable_offsets` is provided and an
    `*At` macro receives a `term:max` argument that cannot be parsed cleanly ahead of a bare
    string literal, appends `idx` for fail-closed reporting.
    """
    if not _is_token_start(source, idx):
        return None
    n = len(source)

    q = _match_bracket_trace_quote(source, idx, "Macro.trace[")
    if q != -1:
        return len("Macro.trace["), q

    if not allow_m:
        return None

    q = _match_bracket_trace_quote(source, idx, "trace[")
    if q != -1:
        return len("trace["), q

    q = _match_bracket_trace_quote(source, idx, "trace_goal[")
    if q != -1:
        return len("trace_goal["), q

    kw_col = idx - (source.rfind("\n", 0, idx) + 1)
    ordered_syntax_atoms: tuple[str, ...] = (
        tuple(sorted(custom_syntax_atoms, key=lambda t: (-len(t), t)))
        if custom_syntax_atoms
        else ()
    )

    def _kw_matches(kw: str) -> int:
        end = idx + len(kw)
        if end < n and source[idx:end] == kw and not _is_lean_id_rest(source[end]):
            return end
        return -1

    def _flag_if_string_ahead(scan_pos: int) -> None:
        if unparseable_offsets is not None and _has_bare_string_ahead(source, scan_pos):
            unparseable_offsets.append(idx)

    def _starts_custom_syntax_atom(pos: int) -> bool:
        if not ordered_syntax_atoms or pos >= n:
            return False
        return _match_custom_token(source, pos, ordered_syntax_atoms) > 0

    def _is_unparseable_builtin_max_starter(pos: int) -> bool:
        pos = _skip_lean_max_term_prefixes(source, pos)
        if pos >= n:
            return False
        if source[pos] == "\u03bb":
            return True
        word = _peek_ident_word(source, pos)
        return word is not None and word in _LEAN_AT_UNPARSEABLE_MAX_TERM_STARTERS

    def _is_expr_boundary(pos: int) -> bool:
        if pos >= n:
            return True
        ch_b = source[pos]
        if ch_b in _LEAN_AT_CLOSE_DELIMS or ch_b == "|":
            return True
        if source[pos : pos + 2] in (":=", "=>"):
            return True
        return False

    def _is_same_or_deeper_line(prev_end: int, pos: int) -> bool:
        if "\n" not in source[prev_end:pos]:
            return True
        cur_col = pos - (source.rfind("\n", 0, pos) + 1)
        return cur_col > kw_col

    def _has_suspicious_quote_continuation(
        quote_pos: int, *, expect_named_ident: bool
    ) -> bool:
        """Return True iff the string literal at `quote_pos` is followed by another bare string
        literal (or custom syntax / named-error ident ahead of a bare string), indicating `quote_pos`
        may belong to a custom `term:max` argument rather than the `*At` macro's own `interpolatedStr`."""
        if _depth >= 16:
            return True
        after_str = _skip_lean_interp_str(
            source,
            quote_pos,
            allow_m=allow_m,
            ordered_custom_tokens=ordered_custom_tokens,
            _depth=_depth + 1,
        )
        if after_str == -1:
            return True
        after_q = _skip_lean_ws_and_comments(source, after_str)
        if after_q >= n:
            return False
        if source[after_q] == '"':
            return True
        if has_untrusted_max_term_syntax and (
            not _is_expr_boundary(after_q)
            or _starts_custom_syntax_atom(after_q)
            or source[after_q] == "|"
            or source[after_q : after_q + 2] in (":=", "=>")
        ):
            if _has_bare_string_ahead(source, after_q):
                return True
        same_or_deeper = _is_same_or_deeper_line(after_str, after_q)
        if _starts_custom_syntax_atom(after_q) and (
            same_or_deeper or not _is_expr_boundary(after_q)
        ):
            if _has_bare_string_ahead(source, after_q):
                return True
        if expect_named_ident and same_or_deeper:
            id_end = _skip_named_error_ident(source, after_q)
            if id_end != -1:
                id_q = _skip_lean_ws_and_comments(source, id_end)
                if id_q < n and source[id_q] == '"':
                    return True
        return False

    def _check_extra_max_term_chain(
        start_end: int, start_q: int, *, multiline_already: bool = False
    ) -> bool:
        """Scan any continuation of `term:max` arguments.
        Returns True iff a bare string literal `"` (or unparseable / custom syntax ahead of `"`) is reached."""
        cur_end = start_end
        cur_q = start_q
        for _ in range(16):
            if cur_q >= n:
                return False
            if source[cur_q] == '"':
                return True
            same_or_deeper = _is_same_or_deeper_line(cur_end, cur_q)
            if _starts_custom_syntax_atom(cur_q):
                if same_or_deeper or multiline_already or not _is_expr_boundary(cur_q):
                    return _has_bare_string_ahead(source, cur_q)
            if not has_untrusted_max_term_syntax and _is_expr_boundary(cur_q):
                return False
            if not has_untrusted_max_term_syntax and not same_or_deeper and not multiline_already:
                return False
            word_q = _peek_ident_word(source, cur_q)
            if (
                not has_untrusted_max_term_syntax
                and word_q is not None
                and word_q in _LEAN_AT_CLAUSE_TERMINATORS
                and word_q not in custom_syntax_atoms
            ):
                return False
            nxt_p = _skip_lean_max_term(
                source,
                cur_q,
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth,
            )
            if nxt_p == -1:
                if any(
                    source.startswith(comb, cur_q) for comb in _LEAN_AT_BENIGN_COMBINATORS
                ):
                    return False
                return _has_bare_string_ahead(source, cur_q)
            if _matches_custom_syntax_atom_span(source, cur_q, nxt_p, custom_syntax_atoms):
                return _has_bare_string_ahead(source, nxt_p)
            nxt_q = _skip_lean_ws_and_comments(source, nxt_p)
            if nxt_q < n and source[nxt_q] == '"':
                return True
            if nxt_q == nxt_p and nxt_q < n:
                if _starts_custom_syntax_atom(nxt_p):
                    return _has_bare_string_ahead(source, nxt_p)
                if source[nxt_p] not in _LEAN_AT_CLOSE_DELIMS and source[nxt_p] != "(":
                    return _has_bare_string_ahead(source, nxt_p)
            cur_end = nxt_p
            cur_q = nxt_q
        return _has_bare_string_ahead(source, cur_q)

    for kw in _LEAN_IMPORT_AT_INTERP_KEYWORDS:
        end = _kw_matches(kw)
        if end != -1:
            arg_start = _skip_lean_ws_and_comments(source, end)
            if _starts_custom_syntax_atom(arg_start) or _is_unparseable_builtin_max_starter(
                arg_start
            ):
                _flag_if_string_ahead(arg_start)
                return None
            if not has_untrusted_max_term_syntax and _is_expr_boundary(arg_start):
                return None
            p1 = _skip_lean_max_term(
                source,
                arg_start,
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth,
            )
            if p1 == -1:
                _flag_if_string_ahead(arg_start)
                return None
            if _matches_custom_syntax_atom_span(source, arg_start, p1, custom_syntax_atoms):
                _flag_if_string_ahead(p1)
                return None
            q1 = _skip_lean_ws_and_comments(source, p1)
            if q1 < n and source[q1] == '"':
                if _has_suspicious_quote_continuation(q1, expect_named_ident=False):
                    if unparseable_offsets is not None:
                        unparseable_offsets.append(idx)
                    return None
                return len(kw), q1
            if q1 >= n:
                return None
            if has_untrusted_max_term_syntax:
                _flag_if_string_ahead(p1 if q1 == p1 else q1)
                return None
            if q1 == p1:
                if _starts_custom_syntax_atom(p1):
                    _flag_if_string_ahead(p1)
                    return None
                if source[p1] in _LEAN_AT_CLOSE_DELIMS:
                    return None
                if source[p1] != "(":
                    _flag_if_string_ahead(p1)
                    return None
            if _starts_custom_syntax_atom(q1):
                _flag_if_string_ahead(q1)
                return None
            if _is_expr_boundary(q1):
                return None
            word1 = _peek_ident_word(source, q1)
            if word1 is not None and word1 not in custom_syntax_atoms:
                if word1 in _LEAN_AT_CLAUSE_TERMINATORS or word1 in _LEAN_AT_TERM_STARTERS:
                    return None
            m_pos = q1
            if source[m_pos] == "\u2190" and "\u2190" not in custom_syntax_atoms:
                m_pos = _skip_lean_ws_and_comments(source, m_pos + 1)
                if m_pos < n and source[m_pos] == '"':
                    if unparseable_offsets is not None:
                        unparseable_offsets.append(idx)
                    return None
            p2 = _skip_lean_max_term(
                source,
                m_pos,
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth,
            )
            if p2 == -1:
                _flag_if_string_ahead(m_pos)
                return None
            if _matches_custom_syntax_atom_span(source, m_pos, p2, custom_syntax_atoms):
                _flag_if_string_ahead(p2)
                return None
            q2 = _skip_lean_ws_and_comments(source, p2)
            if q2 < n and source[q2] == '"':
                if unparseable_offsets is not None:
                    unparseable_offsets.append(idx)
                return None
            if q2 == p2 and q2 < n:
                if _starts_custom_syntax_atom(p2):
                    _flag_if_string_ahead(p2)
                    return None
                if source[p2] not in _LEAN_AT_CLOSE_DELIMS and source[p2] != "(":
                    _flag_if_string_ahead(p2)
                    return None
            q1_dedent = not _is_same_or_deeper_line(p1, q1)
            if _check_extra_max_term_chain(p2, q2, multiline_already=q1_dedent):
                if unparseable_offsets is not None:
                    unparseable_offsets.append(idx)
            return None

    for kw in _LEAN_IMPORT_NAMED_AT_INTERP_KEYWORDS:
        end = _kw_matches(kw)
        if end != -1:
            arg_start = _skip_lean_ws_and_comments(source, end)
            if _starts_custom_syntax_atom(arg_start) or _is_unparseable_builtin_max_starter(
                arg_start
            ):
                _flag_if_string_ahead(arg_start)
                return None
            if not has_untrusted_max_term_syntax and _is_expr_boundary(arg_start):
                return None
            p1 = _skip_lean_max_term(
                source,
                arg_start,
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth,
            )
            if p1 == -1:
                _flag_if_string_ahead(arg_start)
                return None
            if _matches_custom_syntax_atom_span(source, arg_start, p1, custom_syntax_atoms):
                _flag_if_string_ahead(p1)
                return None
            q1 = _skip_lean_ws_and_comments(source, p1)
            if q1 >= n:
                return None
            if q1 == p1:
                if _starts_custom_syntax_atom(p1):
                    _flag_if_string_ahead(p1)
                    return None
                if not has_untrusted_max_term_syntax and source[p1] in _LEAN_AT_CLOSE_DELIMS:
                    return None
                _flag_if_string_ahead(p1)
                return None
            if _starts_custom_syntax_atom(q1):
                _flag_if_string_ahead(q1)
                return None
            if not has_untrusted_max_term_syntax and _is_expr_boundary(q1):
                return None
            p2 = _skip_named_error_ident(source, q1)
            if p2 == -1:
                _flag_if_string_ahead(q1)
                return None
            if _matches_custom_syntax_atom_span(source, q1, p2, custom_syntax_atoms):
                _flag_if_string_ahead(p2)
                return None
            q2 = _skip_lean_ws_and_comments(source, p2)
            if q2 < n and source[q2] == '"':
                if _has_suspicious_quote_continuation(q2, expect_named_ident=True):
                    if unparseable_offsets is not None:
                        unparseable_offsets.append(idx)
                    return None
                return len(kw), q2
            if q2 >= n:
                return None
            if has_untrusted_max_term_syntax:
                _flag_if_string_ahead(p2 if q2 == p2 else q2)
                return None
            if q2 == p2:
                if _starts_custom_syntax_atom(p2):
                    _flag_if_string_ahead(p2)
                    return None
                if source[p2] in _LEAN_AT_CLOSE_DELIMS:
                    return None
                if source[p2] != "(":
                    _flag_if_string_ahead(p2)
                    return None
            if _starts_custom_syntax_atom(q2):
                _flag_if_string_ahead(q2)
                return None
            if _is_expr_boundary(q2):
                return None
            p3 = _skip_lean_max_term(
                source,
                q2,
                allow_m=allow_m,
                ordered_custom_tokens=ordered_custom_tokens,
                _depth=_depth,
            )
            if p3 == -1:
                _flag_if_string_ahead(q2)
                return None
            if _matches_custom_syntax_atom_span(source, q2, p3, custom_syntax_atoms):
                _flag_if_string_ahead(p3)
                return None
            q3 = _skip_lean_ws_and_comments(source, p3)
            if q3 < n and source[q3] == '"':
                if unparseable_offsets is not None:
                    unparseable_offsets.append(idx)
                return None
            if q3 == p3 and q3 < n:
                if _starts_custom_syntax_atom(p3):
                    _flag_if_string_ahead(p3)
                    return None
                if source[p3] not in _LEAN_AT_CLOSE_DELIMS and source[p3] != "(":
                    _flag_if_string_ahead(p3)
                    return None
            q1_dedent = (not _is_same_or_deeper_line(p1, q1)) or (
                not _is_same_or_deeper_line(p2, q2)
            )
            if _check_extra_max_term_chain(p3, q3, multiline_already=q1_dedent):
                if unparseable_offsets is not None:
                    unparseable_offsets.append(idx)
            return None

    for kw in _LEAN_IMPORT_NAMED_INTERP_KEYWORDS:
        end = _kw_matches(kw)
        if end != -1:
            p = _skip_lean_ws_and_comments(source, end)
            p = _skip_named_error_ident(source, p)
            if p != -1:
                q = _skip_lean_ws_and_comments(source, p)
                if q < n and source[q] == '"':
                    return len(kw), q
            return None

    return None


def _match_builtin_interp_prefix(source: str, idx: int, *, allow_m: bool) -> int:
    """Return length of a direct built-in Lean 4 `interpolatedStr` prefix (`s!`, `f!`,
    `println!`, or `m!` / `throwError` / `reportIssue!` / `reportDbgIssue!` /
    `reportEMatchIssue!` when Lean message syntax is imported) at `idx`, or 0 otherwise."""
    if not _is_token_start(source, idx):
        return 0
    n = len(source)
    prefixes = (
        (*_ALWAYS_INTERP_PREFIXES, *_LEAN_IMPORT_INTERP_PREFIXES)
        if allow_m
        else _ALWAYS_INTERP_PREFIXES
    )
    for prefix in prefixes:
        end = idx + len(prefix)
        if end <= n and source[idx:end] == prefix:
            return len(prefix) if _is_interp_prefix_follower(source, end) else 0
    return 0


def _normalize_import_module(raw_mod: str) -> str:
    return ".".join(part.strip("«»") for part in raw_mod.split("."))


def _imports_lean_message_syntax(mod_name: str) -> bool:
    """Return True iff Lean 4 module `mod_name` transitively brings `Lean.Message` (`m!` / `throwError`) into scope."""
    norm = _normalize_import_module(mod_name)
    if norm in _LEAN_M_INTERP_EXACT_MODULES or norm in _LEAN_M_INTERP_PREFIX_ROOTS:
        return True
    if norm in _LEAN_M_NON_INTERP_SUBMODULES:
        return False
    return norm.startswith(_LEAN_M_INTERP_PREFIXES)


def _decode_simple_lean_str(raw: str) -> str:
    """Best-effort decode of a Lean 4 string literal body for custom syntax atom extraction."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        esc = raw[i + 1]
        if esc in ("\\", '"', "'"):
            out.append(esc)
            i += 2
        elif esc == "n":
            out.append("\n")
            i += 2
        elif esc == "r":
            out.append("\r")
            i += 2
        elif esc == "t":
            out.append("\t")
            i += 2
        elif esc == "\n":
            # Lean 4 string line continuation: `\` + newline + leading spaces/tabs are stripped
            i += 2
            while i < n and raw[i] in (" ", "\t"):
                i += 1
        elif esc == "\r" and i + 2 < n and raw[i + 2] == "\n":
            i += 3
            while i < n and raw[i] in (" ", "\t"):
                i += 1
        elif esc == "x" and i + 3 < n and all(c in "0123456789abcdefABCDEF" for c in raw[i + 2 : i + 4]):
            out.append(chr(int(raw[i + 2 : i + 4], 16)))
            i += 4
        elif esc == "u" and i + 5 < n and all(c in "0123456789abcdefABCDEF" for c in raw[i + 2 : i + 6]):
            out.append(chr(int(raw[i + 2 : i + 6], 16)))
            i += 6
        else:
            out.append(esc)
            i += 2
    return "".join(out)


def _starts_non_reserved_symbol(source: str, pos: int) -> bool:
    """Return True iff `source[pos:]` starts a Lean 4 `nonReservedSymbol` (`&` >> strLit)."""
    n = len(source)
    if pos >= n or source[pos] != "&":
        return False
    if pos + 1 < n and source[pos + 1] == "&":
        return False
    k2 = _skip_lean_ws_and_comments(source, pos + 1)
    if k2 >= n:
        return False
    if source[k2] == '"':
        return True
    if source[k2] == "r":
        rj = k2 + 1
        while rj < n and source[rj] == "#":
            rj += 1
        return rj < n and source[rj] == '"'
    return False


def _extract_custom_syntax_info(
    source: str,
    *,
    extra_allow_m: bool = False,
    extra_custom_tokens: frozenset[str] = frozenset(),
    extra_syntax_atoms: frozenset[str] = frozenset(),
    extra_stx_cat_atoms: frozenset[str] = frozenset(),
) -> tuple[frozenset[str], list[tuple[int, str]], frozenset[str], frozenset[str], bool]:
    """Scan Lean 4 `syntax`/`macro`/`notation`/`prefix`/`infix*`/`postfix`/`elab`/`binder_predicate`
    headers and `` `(stx| ...) `` syntax quotations (outside comments, strings, raw strings,
    interpolated strings, and guillemets) for:
      1. multi-char custom token atoms colliding with raw-string (`r#*`) or interpolated-string
         prefixes (so `lex_lean_source` can consume them atomically like Lean's `TokenTable`),
      2. custom syntax rules that reuse built-in interpolated-string atoms (`s!`, `f!`, `m!`,
         `println!`, `throwError`, `reportIssue!`, `reportDbgIssue!`, `reportEMatchIssue!`,
         `Macro.trace[`, `trace[`, `trace_goal[`), returned as `(line_no, atom)` for fail-closed reporting,
      3. declared custom syntax atoms (used to flag custom `term:max` / `stx` syntax),
      4. custom `stx`-category atoms (from `_STX_QUOT_CATS` targets, `syntax <ident> := ...`
         abbreviations, and `` `(stx| ...) `` quotations) so header terminators matching them do
         not prematurely exit `in_header_decl`, and
      5. whether the file declares any untrusted `term:max` / trailing-`term` / zero-atom `: term`
         custom rule (`has_untrusted_max_term_syntax`).
    """
    custom_tokens: set[str] = set()
    syntax_atoms: set[str] = set()
    stx_cat_atoms: set[str] = set()
    known_syntax_atoms: set[str] = set(extra_syntax_atoms)
    ordered_syntax_atoms: tuple[str, ...] = tuple(
        sorted(known_syntax_atoms, key=lambda t: (-len(t), t))
    )
    known_stx_cat_atoms: set[str] = set(extra_stx_cat_atoms)
    ordered_stx_cat_atoms: tuple[str, ...] = tuple(
        sorted(known_stx_cat_atoms, key=lambda t: (-len(t), t))
    )
    known_custom_tokens: set[str] = set(extra_custom_tokens)
    ordered_custom_tokens: tuple[str, ...] = tuple(
        sorted(known_custom_tokens, key=lambda t: (-len(t), t))
    )
    shadowed_atoms: list[tuple[int, str]] = []
    has_untrusted_max_term_syntax = False
    n = len(source)
    i = 0
    line = 1
    block_depth = 0
    in_header_decl = False
    in_stx_quot = False
    paren_depth = 0
    stx_quot_paren_depth = 0
    header_kw = ""
    header_is_abbrev = False
    header_atoms: list[str] = []
    header_target_cat: str | None = None
    header_has_high_prec = False
    header_is_trailing_term = False
    header_seen_first_item = False
    interp_mode = False
    interp_stack: list[int] = []  # brace depth per nested interpolation hole
    expect_interp_str = False
    pending_interp_quote_indices: set[int] = set()
    has_lean_m_import = bool(extra_allow_m) or any(
        _imports_lean_message_syntax(imp) for imp in _extract_header_imports(source)
    )

    def _add_syntax_atom(atom: str) -> None:
        nonlocal ordered_syntax_atoms
        if not atom:
            return
        syntax_atoms.add(atom)
        if atom not in known_syntax_atoms:
            known_syntax_atoms.add(atom)
            ordered_syntax_atoms = tuple(sorted(known_syntax_atoms, key=lambda t: (-len(t), t)))

    def _add_stx_cat_atom(atom: str) -> None:
        nonlocal ordered_stx_cat_atoms
        if not atom:
            return
        stx_cat_atoms.add(atom)
        if atom not in known_stx_cat_atoms:
            known_stx_cat_atoms.add(atom)
            ordered_stx_cat_atoms = tuple(
                sorted(known_stx_cat_atoms, key=lambda t: (-len(t), t))
            )

    def _add_custom_token(atom: str) -> None:
        nonlocal ordered_custom_tokens
        custom_tokens.add(atom)
        if atom not in known_custom_tokens:
            known_custom_tokens.add(atom)
            ordered_custom_tokens = tuple(sorted(known_custom_tokens, key=lambda t: (-len(t), t)))

    def _finish_header_decl() -> None:
        nonlocal in_header_decl, in_stx_quot, paren_depth, stx_quot_paren_depth
        nonlocal header_kw, header_is_abbrev, header_atoms, header_target_cat
        nonlocal header_has_high_prec, header_is_trailing_term, header_seen_first_item
        nonlocal has_untrusted_max_term_syntax
        if in_header_decl and not in_stx_quot and not header_is_abbrev:
            if header_target_cat in _STX_QUOT_CATS:
                for atom in header_atoms:
                    _add_stx_cat_atom(atom)
            targets_term = (
                header_kw in ("notation", "prefix", "infix", "infixl", "infixr", "postfix")
            ) or (header_kw in ("syntax", "macro", "elab") and header_target_cat == "term")
            if targets_term and (
                header_has_high_prec
                or header_is_trailing_term
                or (header_kw in ("syntax", "macro", "notation", "elab") and not header_atoms)
            ):
                has_untrusted_max_term_syntax = True
        in_header_decl = False
        in_stx_quot = False
        paren_depth = 0
        stx_quot_paren_depth = 0
        header_kw = ""
        header_is_abbrev = False
        header_atoms = []
        header_target_cat = None
        header_has_high_prec = False
        header_is_trailing_term = False
        header_seen_first_item = False

    def _note_header_first_ident(norm_word: str, word_end: int) -> None:
        nonlocal header_is_trailing_term, header_seen_first_item
        if in_stx_quot or header_is_abbrev or paren_depth != 0 or header_seen_first_item:
            return
        if header_kw == "notation":
            header_is_trailing_term = True
        elif header_kw in ("syntax", "macro", "elab"):
            if norm_word == "term" or norm_word in known_stx_cat_atoms:
                header_is_trailing_term = True
            elif (
                word_end < n
                and source[word_end] == ":"
                and not source.startswith(":=", word_end)
            ):
                b_start = _skip_lean_ws_and_comments(source, word_end + 1)
                b_tok = _peek_header_token(source, b_start)
                if b_tok is not None:
                    b_norm = _normalize_import_module(b_tok[0])
                    if b_norm == "term" or b_norm in known_stx_cat_atoms:
                        header_is_trailing_term = True
        header_seen_first_item = True

    def _consume_stx_cat_terminator() -> int:
        if not ordered_stx_cat_atoms:
            return 0
        return _match_custom_token(source, i, ordered_stx_cat_atoms)

    def _skip_plain_string(pos: int) -> tuple[int, str, int]:
        # pos points to opening '"'
        j = pos + 1
        nl = 0
        while j < n:
            c = source[j]
            if c == "\\" and j + 1 < n:
                if source[j + 1] == "\n":
                    nl += 1
                    j += 2
                elif source[j + 1] == "\r" and j + 2 < n and source[j + 2] == "\n":
                    nl += 1
                    j += 3
                else:
                    j += 2
                continue
            if c == '"':
                return j + 1, source[pos + 1 : j], nl
            if c == "\n":
                nl += 1
            j += 1
        return n, source[pos + 1 :], nl

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            elif ch == "\n":
                line += 1
                i += 1
            else:
                i += 1
            continue

        if interp_mode:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    line += 1
                    i += 2
                elif nxt == "\r" and i + 2 < n and source[i + 2] == "\n":
                    line += 1
                    i += 3
                else:
                    i += 2
            elif ch == '"':
                interp_mode = False
                i += 1
            elif ch == "{":
                interp_stack.append(0)
                interp_mode = False
                i += 1
            elif ch == "\n":
                line += 1
                i += 1
            else:
                i += 1
            continue

        if ch == "-" and nxt == "-":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            i += 2
            continue
        if ch == "«":
            expect_interp_str = False
            end_g = source.find("»", i + 1)
            if end_g == -1:
                break
            if in_header_decl and not interp_stack:
                _note_header_first_ident(_normalize_import_module(source[i : end_g + 1]), end_g + 1)
            line += source.count("\n", i, end_g + 1)
            i = end_g + 1
            continue

        if in_header_decl and not interp_stack:
            at_top = (stx_quot_paren_depth == 0) if in_stx_quot else (paren_depth == 0)
            if in_stx_quot:
                if ch == "(":
                    expect_interp_str = False
                    stx_quot_paren_depth += 1
                    i += 1
                    continue
                if ch == ")":
                    expect_interp_str = False
                    if stx_quot_paren_depth > 0:
                        stx_quot_paren_depth -= 1
                    if stx_quot_paren_depth == 0 and ")" not in known_stx_cat_atoms:
                        _finish_header_decl()
                    i += 1
                    continue
            else:
                if ch in ("(", "[", "{"):
                    expect_interp_str = False
                    if ch == "(" and paren_depth == 0 and not header_is_abbrev and not header_seen_first_item:
                        inner_pos = _skip_lean_ws_and_comments(source, i + 1)
                        opt_word = _peek_ident_word(source, inner_pos)
                        is_header_opt = False
                        if opt_word in ("name", "priority"):
                            after_opt = _skip_lean_ws_and_comments(
                                source, inner_pos + len(opt_word)
                            )
                            if (
                                after_opt + 1 < n
                                and source[after_opt : after_opt + 2] == ":="
                            ):
                                is_header_opt = True
                        if not is_header_opt:
                            if opt_word == "term":
                                header_is_trailing_term = True
                            header_seen_first_item = True
                    paren_depth += 1
                    i += 1
                    continue
                if ch in (")", "]", "}"):
                    expect_interp_str = False
                    if paren_depth == 0:
                        stx_len = _consume_stx_cat_terminator()
                        if stx_len > 0:
                            line += source.count("\n", i, i + stx_len)
                            i += stx_len
                            continue
                        _finish_header_decl()
                        i += 1
                        continue
                    paren_depth -= 1
                    i += 1
                    continue
            if at_top and ch == "=" and nxt == ">":
                expect_interp_str = False
                stx_len = _consume_stx_cat_terminator()
                if stx_len > 0:
                    line += source.count("\n", i, i + stx_len)
                    i += stx_len
                    continue
                _finish_header_decl()
                i += 2
                continue
            if at_top and ch == ":" and nxt == "=":
                expect_interp_str = False
                stx_len = _consume_stx_cat_terminator()
                if stx_len > 0:
                    line += source.count("\n", i, i + stx_len)
                    i += stx_len
                    continue
                _finish_header_decl()
                i += 2
                continue
            if (
                at_top
                and ch == "|"
                and (i == 0 or source[i - 1] != "<")
                and nxt != ">"
            ):
                expect_interp_str = False
                stx_len = _consume_stx_cat_terminator()
                if stx_len > 0:
                    line += source.count("\n", i, i + stx_len)
                    i += stx_len
                    continue
                _finish_header_decl()
                i += 1
                continue
            if at_top and (ch == "#" or (ch == "@" and nxt == "[")):
                expect_interp_str = False
                stx_len = _consume_stx_cat_terminator()
                if stx_len > 0:
                    line += source.count("\n", i, i + stx_len)
                    i += stx_len
                    continue
                _finish_header_decl()
                continue
            if (
                not in_stx_quot
                and not header_is_abbrev
                and paren_depth == 0
                and ch == ":"
                and nxt != "="
            ):
                is_attached_colon = i > 0 and (
                    _is_lean_id_rest(source[i - 1]) or source[i - 1] == "»"
                )
                if not is_attached_colon:
                    cat_start = _skip_lean_ws_and_comments(source, i + 1)
                    cat_peek = _peek_header_token(source, cat_start)
                    if cat_peek is not None:
                        header_target_cat = _normalize_import_module(cat_peek[0])
            if ch == "'" and (i == 0 or not _is_lean_id_rest(source[i - 1])):
                cm = LEAN_CHAR_LITERAL_RE.match(source, i)
                if cm is not None:
                    expect_interp_str = False
                    i = cm.end()
                    continue
            if ch == "r" and _is_token_start(source, i):
                j = i + 1
                while j < n and source[j] == "#":
                    j += 1
                if j < n and source[j] == '"':
                    expect_interp_str = False
                    atom_line = line
                    hashes = j - (i + 1)
                    k = j + 1
                    body_end = n
                    while k < n:
                        if source[k] == "\n":
                            line += 1
                        close_end = k + 1 + hashes
                        if source[k] == '"' and (
                            hashes == 0 or (close_end <= n and source[k + 1 : close_end] == "#" * hashes)
                        ):
                            body_end = k
                            k = close_end
                            break
                        k += 1
                    atom = source[j + 1 : body_end].strip()
                    _add_syntax_atom(atom)
                    if in_stx_quot or header_is_abbrev:
                        _add_stx_cat_atom(atom)
                    else:
                        if atom:
                            header_atoms.append(atom)
                        if paren_depth == 0:
                            header_seen_first_item = True
                    if _is_shadowed_interp_atom(atom):
                        shadowed_atoms.append((atom_line, atom))
                    elif _is_colliding_custom_token(atom):
                        _add_custom_token(atom)
                    i = k
                    continue
            if ordered_custom_tokens:
                custom_len = _match_custom_token(source, i, ordered_custom_tokens)
                if custom_len > 0:
                    expect_interp_str = False
                    line += source.count("\n", i, i + custom_len)
                    i += custom_len
                    continue
            complex_interp = _match_complex_interp_prefix(
                source,
                i,
                allow_m=has_lean_m_import,
                ordered_custom_tokens=ordered_custom_tokens,
            )
            if complex_interp is not None:
                kw_len, quote_idx = complex_interp
                expect_interp_str = False
                pending_interp_quote_indices.add(quote_idx)
                line += source.count("\n", i, i + kw_len)
                i += kw_len
                continue
            interp_prefix_len = _match_builtin_interp_prefix(
                source, i, allow_m=has_lean_m_import
            )
            if interp_prefix_len > 0:
                expect_interp_str = True
                line += source.count("\n", i, i + interp_prefix_len)
                i += interp_prefix_len
                continue
            if ch == '"':
                is_pending_interp = i in pending_interp_quote_indices
                if is_pending_interp:
                    pending_interp_quote_indices.discard(i)
                if expect_interp_str or is_pending_interp:
                    interp_mode = True
                    expect_interp_str = False
                    i += 1
                    continue
                expect_interp_str = False
                atom_line = line
                next_i, raw_body, nl = _skip_plain_string(i)
                atom = _decode_simple_lean_str(raw_body).strip()
                _add_syntax_atom(atom)
                if in_stx_quot or header_is_abbrev:
                    _add_stx_cat_atom(atom)
                else:
                    if atom:
                        header_atoms.append(atom)
                    if paren_depth == 0:
                        header_seen_first_item = True
                if _is_shadowed_interp_atom(atom):
                    shadowed_atoms.append((atom_line, atom))
                elif _is_colliding_custom_token(atom):
                    _add_custom_token(atom)
                line += nl
                i = next_i
                continue
            if at_top and _is_lean_id_first(ch) and _is_token_start(source, i):
                expect_interp_str = False
                j = i + 1
                while j < n and _is_lean_id_rest(source[j]):
                    j += 1
                word = source[i:j]
                is_attached_binder = (
                    j < n and source[j] == ":" and word not in _SYNTAX_DECL_KEYWORDS
                )
                if (
                    word in _SYNTAX_HEADER_END_STARTERS
                    and not is_attached_binder
                    and word not in known_stx_cat_atoms
                ):
                    _finish_header_decl()
                    if word in _SYNTAX_DECL_KEYWORDS:
                        continue
                    i = j
                    continue
                _note_header_first_ident(word, j)
                i = j
                continue
            if ch == "\n":
                line += 1
            elif not ch.isspace():
                expect_interp_str = False
            i += 1
            continue

        # Not currently inside a syntax-defining header (or inside an interpolation hole):
        # skip raw strings, colliding custom tokens, interpolated strings, plain strings, char literals
        if ch == "r" and _is_token_start(source, i):
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                expect_interp_str = False
                hashes = j - (i + 1)
                k = j + 1
                while k < n:
                    if source[k] == "\n":
                        line += 1
                    close_end = k + 1 + hashes
                    if source[k] == '"' and (
                        hashes == 0 or (close_end <= n and source[k + 1 : close_end] == "#" * hashes)
                    ):
                        k = close_end
                        break
                    k += 1
                i = k
                continue

        if ordered_custom_tokens:
            custom_len = _match_custom_token(source, i, ordered_custom_tokens)
            if custom_len > 0:
                expect_interp_str = False
                line += source.count("\n", i, i + custom_len)
                i += custom_len
                continue

        complex_interp = _match_complex_interp_prefix(
            source,
            i,
            allow_m=has_lean_m_import,
            ordered_custom_tokens=ordered_custom_tokens,
        )
        if complex_interp is not None:
            kw_len, quote_idx = complex_interp
            expect_interp_str = False
            pending_interp_quote_indices.add(quote_idx)
            line += source.count("\n", i, i + kw_len)
            i += kw_len
            continue

        interp_prefix_len = _match_builtin_interp_prefix(source, i, allow_m=has_lean_m_import)
        if interp_prefix_len > 0:
            expect_interp_str = True
            line += source.count("\n", i, i + interp_prefix_len)
            i += interp_prefix_len
            continue

        if interp_stack:
            if ch == "{":
                expect_interp_str = False
                interp_stack[-1] += 1
                i += 1
                continue
            if ch == "}":
                expect_interp_str = False
                if interp_stack[-1] == 0:
                    interp_stack.pop()
                    interp_mode = True
                else:
                    interp_stack[-1] -= 1
                i += 1
                continue

        if ch == '"':
            is_pending_interp = i in pending_interp_quote_indices
            if is_pending_interp:
                pending_interp_quote_indices.discard(i)
            if expect_interp_str or is_pending_interp:
                interp_mode = True
                expect_interp_str = False
                i += 1
                continue
            expect_interp_str = False
            next_i, _, nl = _skip_plain_string(i)
            line += nl
            i = next_i
            continue

        if ch == "'" and (i == 0 or not _is_lean_id_rest(source[i - 1])):
            cm = LEAN_CHAR_LITERAL_RE.match(source, i)
            if cm is not None:
                expect_interp_str = False
                i = cm.end()
                continue

        if not interp_stack and ch == "`" and nxt == "(":
            cat_start = _skip_lean_ws_and_comments(source, i + 2)
            cat_peek = _peek_header_token(source, cat_start)
            if cat_peek is not None and _normalize_import_module(cat_peek[0]) in _STX_QUOT_CATS:
                bar_pos = _skip_lean_ws_and_comments(source, cat_peek[1])
                if bar_pos < n and source[bar_pos] == "|":
                    expect_interp_str = False
                    in_header_decl = True
                    in_stx_quot = True
                    paren_depth = 0
                    stx_quot_paren_depth = 1
                    header_kw = ""
                    header_is_abbrev = False
                    header_atoms = []
                    header_target_cat = None
                    header_has_high_prec = False
                    header_is_trailing_term = False
                    header_seen_first_item = False
                    line += source.count("\n", i, bar_pos + 1)
                    i = bar_pos + 1
                    continue

        if _is_lean_id_first(ch) and _is_token_start(source, i):
            expect_interp_str = False
            j = i + 1
            while j < n and _is_lean_id_rest(source[j]):
                j += 1
            word = source[i:j]
            if not interp_stack and word in _SYNTAX_DECL_KEYWORDS:
                k = _skip_lean_ws_and_comments(source, j)
                next_ch = source[k] if k < n else ""
                if (
                    next_ch not in ("=", ".", ",", ")", "]", "}", "+", "-", "*", "/", "<", ">", "&", "|")
                    or _starts_non_reserved_symbol(source, k)
                    or (
                        bool(ordered_syntax_atoms)
                        and _match_custom_token(source, k, ordered_syntax_atoms) > 0
                    )
                ):
                    in_header_decl = True
                    in_stx_quot = False
                    paren_depth = 0
                    stx_quot_paren_depth = 0
                    header_kw = word
                    header_is_abbrev = False
                    header_atoms = []
                    header_target_cat = None
                    header_has_high_prec = False
                    header_is_trailing_term = word in (
                        "postfix",
                        "infix",
                        "infixl",
                        "infixr",
                    )
                    header_seen_first_item = False
                    if word == "syntax":
                        # `syntax <ident> := <stxItem>+` syntax abbreviation: advance past `:=`
                        # so atoms on the RHS are scanned while subsequent `:=` still ends headers.
                        abbrev_name = _peek_header_token(source, k)
                        if abbrev_name is not None:
                            after_abbrev = _skip_lean_ws_and_comments(source, abbrev_name[1])
                            if after_abbrev + 1 < n and source[after_abbrev : after_abbrev + 2] == ":=":
                                header_is_abbrev = True
                                _add_stx_cat_atom(_normalize_import_module(abbrev_name[0]))
                                line += source.count("\n", i, after_abbrev + 2)
                                i = after_abbrev + 2
                                continue
                    if j < n and source[j] == ":" and not source.startswith(":=", j):
                        p_start = _skip_lean_ws_and_comments(source, j + 1)
                        if p_start < n and source[p_start] == "(":
                            header_has_high_prec = True
                            prec_end = _skip_lean_balanced(
                                source,
                                p_start,
                                "(",
                                ")",
                                allow_m=has_lean_m_import,
                                ordered_custom_tokens=ordered_custom_tokens,
                            )
                            if prec_end != -1:
                                line += source.count("\n", i, prec_end)
                                i = prec_end
                                continue
                        elif p_start < n and source[p_start].isdigit():
                            num_end = p_start + 1
                            while num_end < n and source[num_end].isdigit():
                                num_end += 1
                            if int(source[p_start:num_end]) >= 1024:
                                header_has_high_prec = True
                            line += source.count("\n", i, num_end)
                            i = num_end
                            continue
                        elif p_start < n and (
                            _is_lean_id_first(source[p_start]) or source[p_start] == "«"
                        ):
                            prec_tok = _peek_header_token(source, p_start)
                            if prec_tok is not None:
                                prec_name = _normalize_import_module(prec_tok[0])
                                if prec_name not in ("min", "min1", "arg"):
                                    header_has_high_prec = True
                                line += source.count("\n", i, prec_tok[1])
                                i = prec_tok[1]
                                continue
                    i = j
                    continue
            i = j
            continue

        if ch == "\n":
            line += 1
        elif not ch.isspace():
            expect_interp_str = False
        i += 1

    if in_header_decl:
        _finish_header_decl()

    return (
        frozenset(custom_tokens),
        shadowed_atoms,
        frozenset(syntax_atoms),
        frozenset(stx_cat_atoms),
        has_untrusted_max_term_syntax,
    )


def _collect_repo_custom_tokens(
    repo_dir: Path,
    *,
    lean_files: list[Path] | None = None,
    raw_texts: list[str] | None = None,
    raw_by_rel: list[tuple[str, str]] | None = None,
    m_files: frozenset[str] | None = None,
) -> frozenset[str]:
    """Pre-collect custom multi-char syntax tokens across safe in-root `.lean` files.

    Runs to a bounded fixed point so cross-file custom token definitions (e.g., `+s!`
    in `Helper.lean` used before `prefix:max "+r"` in `Main.lean`) are propagated before
    `lex_lean_source` and `discover_lean_theorems`.
    """

    def _collect_fixed_point(
        items: list[tuple[str | None, str]],
        resolved_m: frozenset[str],
    ) -> frozenset[str]:
        tokens: set[str] = set()
        atoms: set[str] = set()
        stx_atoms: set[str] = set()
        max_passes = max(2, len(items) + 1)
        for _ in range(max_passes):
            prev_counts = (len(tokens), len(atoms), len(stx_atoms))
            seeded_tokens = frozenset(tokens)
            seeded_atoms = frozenset(atoms)
            seeded_stx_atoms = frozenset(stx_atoms)
            for rel_posix, raw in items:
                file_tokens, _, file_atoms, file_stx_atoms, _ = _extract_custom_syntax_info(
                    raw,
                    extra_allow_m=(rel_posix is not None and rel_posix in resolved_m),
                    extra_custom_tokens=seeded_tokens,
                    extra_syntax_atoms=seeded_atoms,
                    extra_stx_cat_atoms=seeded_stx_atoms,
                )
                tokens.update(file_tokens)
                atoms.update(file_atoms)
                stx_atoms.update(file_stx_atoms)
            if (len(tokens), len(atoms), len(stx_atoms)) == prev_counts:
                break
        return frozenset(tokens)

    if raw_by_rel is not None:
        resolved_m = (
            m_files if m_files is not None else _resolve_transitive_lean_m_files(raw_by_rel)
        )
        return _collect_fixed_point([(rel, raw) for rel, raw in raw_by_rel], resolved_m)

    if raw_texts is not None:
        return _collect_fixed_point([(None, raw) for raw in raw_texts], frozenset())

    resolved_root = repo_dir.resolve()
    files = lean_files
    if files is None:
        files, _, _ = _walk_repo_lean_entries(resolved_root)
    loaded: list[tuple[str, str]] = []
    for path in files:
        if not _is_within_root(path, resolved_root):
            continue
        try:
            if not path.is_file():
                continue
            raw = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        loaded.append((path.relative_to(resolved_root).as_posix(), raw))
    resolved_m = m_files if m_files is not None else _resolve_transitive_lean_m_files(loaded)
    return _collect_fixed_point([(rel, raw) for rel, raw in loaded], resolved_m)


def _extract_header_imports_with_lines(source: str) -> list[tuple[int, str]]:
    """Extract `(line_no, normalized_module)` pairs from a Lean 4 file's header `import` directives."""
    imports: list[tuple[int, str]] = []
    i = 0
    n = len(source)
    state = "start"
    while i < n:
        i = _skip_lean_ws_and_comments(source, i)
        if i >= n:
            break
        if source[i] == "\ufeff":
            i += 1
            continue
        peeked = _peek_header_token(source, i)
        if peeked is None:
            break
        tok_text, tok_end = peeked
        if state == "start":
            if tok_text in ("module", "prelude"):
                i = tok_end
                continue
            if tok_text in _HEADER_MODIFIER_KEYWORDS:
                state = "after_mod"
                i = tok_end
                continue
            if tok_text == "import":
                state = "after_import"
                i = tok_end
                continue
            break
        if state == "after_mod":
            if tok_text in _HEADER_MODIFIER_KEYWORDS:
                i = tok_end
                continue
            if tok_text == "import":
                state = "after_import"
                i = tok_end
                continue
            break
        if state == "after_import":
            if tok_text == "all":
                state = "after_import_all"
                i = tok_end
                continue
            line_no = source.count("\n", 0, i) + 1
            imports.append((line_no, _normalize_import_module(tok_text)))
            state = "start"
            i = tok_end
            continue
        if state == "after_import_all":
            line_no = source.count("\n", 0, i) + 1
            imports.append((line_no, _normalize_import_module(tok_text)))
            state = "start"
            i = tok_end
            continue
    return imports


def _extract_header_imports(source: str) -> list[str]:
    """Extract normalized module names from a Lean 4 file's header `import` directives."""
    return [mod for _, mod in _extract_header_imports_with_lines(source)]


def _resolve_transitive_lean_m_files(
    raw_by_rel: list[tuple[str, str]],
) -> frozenset[str]:
    """Return repo-relative `.lean` paths that directly or transitively (via repo-local
    imports) bring Lean message / trace / named-error interpolation syntax into scope."""
    imports_by_rel: dict[str, list[str]] = {}
    mod_to_rels: dict[str, set[str]] = {}
    has_m: set[str] = set()

    for rel_posix, raw in raw_by_rel:
        imps = _extract_header_imports(raw)
        imports_by_rel[rel_posix] = imps
        if any(_imports_lean_message_syntax(imp) for imp in imps):
            has_m.add(rel_posix)
        if rel_posix.endswith(".lean"):
            parts = rel_posix[:-5].split("/")
            for k in range(len(parts)):
                candidate = ".".join(parts[k:])
                if candidate:
                    mod_to_rels.setdefault(candidate, set()).add(rel_posix)

    changed = True
    while changed:
        changed = False
        for rel_posix, imps in imports_by_rel.items():
            if rel_posix in has_m:
                continue
            for imp in imps:
                targets = mod_to_rels.get(imp)
                if targets and (targets & has_m):
                    has_m.add(rel_posix)
                    changed = True
                    break
    return frozenset(has_m)


@dataclass(frozen=True)
class _TransitiveSyntaxScope:
    """Per-file transitive custom syntax metadata propagated across repo-local imports."""

    syntax_atoms: frozenset[str] = frozenset()
    stx_cat_atoms: frozenset[str] = frozenset()
    has_untrusted_max_term_syntax: bool = False


def _collect_transitive_syntax_scopes(
    raw_by_rel: list[tuple[str, str]],
    *,
    m_files: frozenset[str],
    extra_custom_tokens: frozenset[str],
) -> dict[str, _TransitiveSyntaxScope]:
    """Return per-file custom syntax atoms, `stx`-category atoms, and untrusted `term:max`
    syntax flags declared in each file and its transitively imported repo-local modules."""
    imports_by_rel: dict[str, list[str]] = {}
    mod_to_rels: dict[str, set[str]] = {}
    atoms_by_rel: dict[str, set[str]] = {}
    stx_atoms_by_rel: dict[str, set[str]] = {}
    untrusted_by_rel: dict[str, bool] = {}

    for rel_posix, raw in raw_by_rel:
        imports_by_rel[rel_posix] = _extract_header_imports(raw)
        atoms_by_rel[rel_posix] = set()
        stx_atoms_by_rel[rel_posix] = set()
        untrusted_by_rel[rel_posix] = False
        if rel_posix.endswith(".lean"):
            parts = rel_posix[:-5].split("/")
            for k in range(len(parts)):
                candidate = ".".join(parts[k:])
                if candidate:
                    mod_to_rels.setdefault(candidate, set()).add(rel_posix)

    raw_map = dict(raw_by_rel)
    changed = True
    while changed:
        changed = False
        for rel_posix, imps in imports_by_rel.items():
            cur_atoms = atoms_by_rel[rel_posix]
            cur_stx_atoms = stx_atoms_by_rel[rel_posix]
            cur_untrusted = untrusted_by_rel[rel_posix]
            before = (len(cur_atoms), len(cur_stx_atoms), cur_untrusted)
            imported_atoms: set[str] = set()
            imported_stx_atoms: set[str] = set()
            imported_untrusted = False
            for imp in imps:
                for target in mod_to_rels.get(imp, ()):
                    imported_atoms.update(atoms_by_rel.get(target, ()))
                    imported_stx_atoms.update(stx_atoms_by_rel.get(target, ()))
                    if untrusted_by_rel.get(target, False):
                        imported_untrusted = True
            cur_atoms.update(imported_atoms)
            cur_stx_atoms.update(imported_stx_atoms)
            _, _, file_atoms, file_stx_atoms, file_untrusted = _extract_custom_syntax_info(
                raw_map[rel_posix],
                extra_allow_m=(rel_posix in m_files),
                extra_custom_tokens=extra_custom_tokens,
                extra_syntax_atoms=frozenset(imported_atoms),
                extra_stx_cat_atoms=frozenset(imported_stx_atoms),
            )
            cur_atoms.update(file_atoms)
            cur_stx_atoms.update(file_stx_atoms)
            if imported_untrusted or file_untrusted:
                untrusted_by_rel[rel_posix] = True
            if (len(cur_atoms), len(cur_stx_atoms), untrusted_by_rel[rel_posix]) != before:
                changed = True

    return {
        rel: _TransitiveSyntaxScope(
            syntax_atoms=frozenset(atoms_by_rel[rel]),
            stx_cat_atoms=frozenset(stx_atoms_by_rel[rel]),
            has_untrusted_max_term_syntax=untrusted_by_rel[rel],
        )
        for rel in atoms_by_rel
    }


def _peek_header_token(source: str, idx: int) -> tuple[str, int] | None:
    """Read a Lean 4 header keyword or dotted module identifier (supporting `«...»` segments)
    at `idx`, returning `(token_text, end_idx)` or None if no valid single-line token starts here."""
    n = len(source)
    if idx >= n:
        return None
    i = idx
    parts: list[str] = []
    while True:
        if i >= n:
            return None
        ch = source[i]
        if ch == "«":
            end_g = source.find("»", i + 1)
            if end_g == -1 or "\n" in source[i : end_g + 1]:
                return None
            parts.append(source[i : end_g + 1])
            i = end_g + 1
        elif _is_lean_id_first(ch):
            start = i
            i += 1
            while i < n and _is_lean_id_rest(source[i]):
                i += 1
            parts.append(source[start:i])
        else:
            return None

        if i + 1 < n and source[i] == "." and (source[i + 1] == "«" or _is_lean_id_first(source[i + 1])):
            parts.append(".")
            i += 1
            continue
        break
    return "".join(parts), i


def _match_custom_token(source: str, idx: int, ordered_tokens: tuple[str, ...]) -> int:
    """Return length of the longest custom syntax token matching at `idx`, or 0."""
    n = len(source)
    for tok in ordered_tokens:
        end = idx + len(tok)
        if end > n or source[idx:end] != tok:
            continue
        if _is_lean_id_rest(tok[0]) and not _is_token_start(source, idx):
            continue
        if _is_lean_id_rest(tok[-1]) and end < n and _is_lean_id_rest(source[end]):
            continue
        return len(tok)
    return 0


@dataclass(frozen=True)
class LeanLexResult:
    """Result of lexing Lean 4 source for comments, strings, raw strings, interpolations, and guillemets."""

    text: str
    unclosed_comment: bool = False
    unclosed_string: bool = False
    unclosed_guillemet: bool = False
    unclosed_comment_line: int = 1
    unclosed_string_line: int = 1
    unclosed_guillemet_line: int = 1
    shadowed_interp_atoms: tuple[tuple[int, str], ...] = ()
    unparseable_interp_lines: tuple[int, ...] = ()

    @property
    def has_unclosed(self) -> bool:
        return self.unclosed_comment or self.unclosed_string or self.unclosed_guillemet


def lex_lean_source(
    source: str,
    *,
    strip_strings: bool = True,
    extra_custom_tokens: frozenset[str] = frozenset(),
    use_local_custom_tokens: bool = True,
    extra_allow_m: bool = False,
    extra_syntax_atoms: frozenset[str] = frozenset(),
    extra_stx_cat_atoms: frozenset[str] = frozenset(),
    extra_has_untrusted_max_term_syntax: bool = False,
) -> LeanLexResult:
    """Lex Lean 4 source, stripping `--` line comments and nested `/- ... -/` block comments
    (and optionally string/raw-string/char literals) while:
      - treating `«...»` guillemet-escaped identifiers atomically,
      - supporting `r#*"..."#*` raw string literals (without backslash escaping; matching Lean 4
        `tokenFnAux` precedence ahead of custom `TokenTable` entries),
      - recognizing custom multi-char syntax atoms (e.g., `+r`, `x′r`, `+s!`) atomically like
        Lean's `TokenTable`,
      - keeping live `{...}` expressions strictly inside Lean 4's built-in interpolated string
        prefixes (`s!`, `f!`, `println!`, `Macro.trace[...]`, and when Lean message syntax is
        imported directly or transitively: `m!`, `throwError`, `throwErrorAt`, `reportIssue!`,
        `reportDbgIssue!`, `reportEMatchIssue!`, `trace[...]`, `trace_goal[...]`,
        `throwNamedError*`, `logNamedError*`, `logNamedWarning*`),
      - preserving line numbers across `\\` + newline continuations,
      - reporting any unclosed comment, string, or guillemet at EOF, plus `shadowed_interp_atoms`
        and `unparseable_interp_lines` for fail-closed handling.
    """
    (
        local_custom_tokens,
        shadowed_atoms,
        local_syntax_atoms,
        _,
        local_has_untrusted_max_term_syntax,
    ) = _extract_custom_syntax_info(
        source,
        extra_allow_m=extra_allow_m,
        extra_custom_tokens=extra_custom_tokens if use_local_custom_tokens else frozenset(),
        extra_syntax_atoms=extra_syntax_atoms if use_local_custom_tokens else frozenset(),
        extra_stx_cat_atoms=extra_stx_cat_atoms if use_local_custom_tokens else frozenset(),
    )
    all_custom_tokens = (
        (local_custom_tokens | extra_custom_tokens)
        if use_local_custom_tokens
        else extra_custom_tokens
    )
    all_syntax_atoms = (
        (local_syntax_atoms | extra_syntax_atoms)
        if use_local_custom_tokens
        else extra_syntax_atoms
    )
    all_has_untrusted_max_term_syntax = (
        (local_has_untrusted_max_term_syntax or extra_has_untrusted_max_term_syntax)
        if use_local_custom_tokens
        else extra_has_untrusted_max_term_syntax
    )
    ordered_custom_tokens = tuple(sorted(all_custom_tokens, key=lambda t: (-len(t), t)))
    unparseable_offsets: list[int] = []
    unparseable_lines: list[int] = []

    out: list[str] = []
    i = 0
    n = len(source)
    line = 1
    block_depth = 0
    block_start_line = 1
    string_mode: str | None = None  # "plain" or "interp"
    raw_hash_count: int | None = None
    string_start_line = 1
    interp_stack: list[tuple[int, int]] = []  # (brace_depth, interp_start_line)
    expect_interp_str = False
    pending_interp_quote_indices: set[int] = set()
    # Token-level Lean 4 header FSM: updates `has_lean_m_import` immediately (including same-line
    # `import Lean def ...` and multiline `public meta\nimport all «Lean».«Message»`).
    header_state = "start"  # "start" | "after_mod" | "after_import" | "after_import_all" | "done"
    has_lean_m_import = bool(extra_allow_m)
    unclosed_guillemet = False
    guillemet_start_line = 1

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                line += 1
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if raw_hash_count is not None:
            close_end = i + 1 + raw_hash_count
            if ch == '"' and (
                raw_hash_count == 0
                or (
                    close_end <= n
                    and source[i + 1 : close_end] == "#" * raw_hash_count
                )
            ):
                if strip_strings:
                    out.append('"' + (" " * raw_hash_count))
                else:
                    out.append(source[i:close_end])
                i = close_end
                raw_hash_count = None
            elif ch == "\n":
                line += 1
                out.append("\n")
                i += 1
            else:
                out.append(" " if strip_strings else ch)
                i += 1
            continue

        if string_mode is not None:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    line += 1
                    out.append(" \n" if strip_strings else "\\\n")
                    i += 2
                elif nxt == "\r" and i + 2 < n and source[i + 2] == "\n":
                    line += 1
                    out.append("  \n" if strip_strings else "\\\r\n")
                    i += 3
                else:
                    out.append("  " if strip_strings else (ch + nxt))
                    i += 2
            elif ch == '"':
                string_mode = None
                out.append('"')
                i += 1
            elif string_mode == "interp" and ch == "{":
                interp_stack.append((0, string_start_line))
                string_mode = None
                out.append("{")
                i += 1
            elif ch == "\n":
                line += 1
                out.append("\n")
                i += 1
            else:
                out.append(" " if strip_strings else ch)
                i += 1
            continue

        # Comments first so header FSM ignores comments transparently
        if ch == "-" and nxt == "-":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            block_start_line = line
            out.append("  ")
            i += 2
            continue

        # Token-level Lean 4 header import tracking (runs only before the first non-header token)
        if header_state != "done" and ch != "\ufeff" and not ch.isspace():
            peeked = _peek_header_token(source, i)
            if peeked is not None:
                tok_text, tok_end = peeked
                if header_state == "start":
                    if tok_text in ("module", "prelude"):
                        out.append(tok_text)
                        i = tok_end
                        continue
                    if tok_text in _HEADER_MODIFIER_KEYWORDS:
                        header_state = "after_mod"
                        out.append(tok_text)
                        i = tok_end
                        continue
                    if tok_text == "import":
                        header_state = "after_import"
                        out.append(tok_text)
                        i = tok_end
                        continue
                    header_state = "done"
                elif header_state == "after_mod":
                    if tok_text in _HEADER_MODIFIER_KEYWORDS:
                        out.append(tok_text)
                        i = tok_end
                        continue
                    if tok_text == "import":
                        header_state = "after_import"
                        out.append(tok_text)
                        i = tok_end
                        continue
                    header_state = "done"
                elif header_state == "after_import":
                    if tok_text == "all":
                        header_state = "after_import_all"
                        out.append(tok_text)
                        i = tok_end
                        continue
                    if _imports_lean_message_syntax(tok_text):
                        has_lean_m_import = True
                    header_state = "start"
                    out.append(tok_text)
                    i = tok_end
                    continue
                elif header_state == "after_import_all":
                    if _imports_lean_message_syntax(tok_text):
                        has_lean_m_import = True
                    header_state = "start"
                    out.append(tok_text)
                    i = tok_end
                    continue
            else:
                header_state = "done"

        # Normal Lean code — handle guillemet identifiers, custom syntax tokens, raw strings, and interp prefixes
        if ch == "«":
            expect_interp_str = False
            guillemet_start_line = line
            end_idx = source.find("»", i + 1)
            if end_idx == -1:
                unclosed_guillemet = True
                out.append(source[i:])
                line += source.count("\n", i)
                i = n
                break
            seg = source[i : end_idx + 1]
            out.append(seg)
            line += seg.count("\n")
            i = end_idx + 1
            continue

        # Raw string literals (`r#*"..."#*`) run BEFORE custom TokenTable matching (Lean/Parser/Basic.lean:1061)
        if ch == "r" and _is_token_start(source, i):
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                expect_interp_str = False
                raw_hash_count = j - (i + 1)
                string_start_line = line
                if strip_strings:
                    out.append(" " * (j - i) + '"')
                else:
                    out.append(source[i : j + 1])
                i = j + 1
                continue

        if ordered_custom_tokens:
            custom_len = _match_custom_token(source, i, ordered_custom_tokens)
            if custom_len > 0:
                expect_interp_str = False
                seg = source[i : i + custom_len]
                out.append(seg)
                line += seg.count("\n")
                i += custom_len
                continue

        before_unparseable = len(unparseable_offsets)
        complex_interp = _match_complex_interp_prefix(
            source,
            i,
            allow_m=has_lean_m_import,
            ordered_custom_tokens=ordered_custom_tokens,
            custom_syntax_atoms=all_syntax_atoms,
            has_untrusted_max_term_syntax=all_has_untrusted_max_term_syntax,
            unparseable_offsets=unparseable_offsets,
        )
        if len(unparseable_offsets) > before_unparseable:
            if not unparseable_lines or unparseable_lines[-1] != line:
                unparseable_lines.append(line)
        if complex_interp is not None:
            kw_len, quote_idx = complex_interp
            expect_interp_str = False
            pending_interp_quote_indices.add(quote_idx)
            seg = source[i : i + kw_len]
            out.append(seg)
            line += seg.count("\n")
            i += kw_len
            continue

        interp_prefix_len = _match_builtin_interp_prefix(source, i, allow_m=has_lean_m_import)
        if interp_prefix_len > 0:
            expect_interp_str = True
            seg = source[i : i + interp_prefix_len]
            out.append(seg)
            line += seg.count("\n")
            i += interp_prefix_len
            continue

        if interp_stack:
            if ch == "{":
                expect_interp_str = False
                depth, sline = interp_stack[-1]
                interp_stack[-1] = (depth + 1, sline)
                out.append("{")
                i += 1
                continue
            if ch == "}":
                expect_interp_str = False
                depth, sline = interp_stack[-1]
                if depth == 0:
                    interp_stack.pop()
                    string_mode = "interp"
                    string_start_line = sline
                else:
                    interp_stack[-1] = (depth - 1, sline)
                out.append("}")
                i += 1
                continue

        if ch == "'" and (i == 0 or not _is_lean_id_rest(source[i - 1])):
            char_match = LEAN_CHAR_LITERAL_RE.match(source, i)
            if char_match is not None:
                expect_interp_str = False
                if strip_strings:
                    out.append(" " * (char_match.end() - i))
                else:
                    out.append(source[i : char_match.end()])
                i = char_match.end()
                continue
        if ch == '"':
            is_pending_interp = i in pending_interp_quote_indices
            if is_pending_interp:
                pending_interp_quote_indices.discard(i)
            string_mode = "interp" if (expect_interp_str or is_pending_interp) else "plain"
            expect_interp_str = False
            string_start_line = line
            out.append('"')
            i += 1
            continue

        if ch == "\n":
            line += 1
        elif not ch.isspace():
            expect_interp_str = False
        out.append(ch)
        i += 1

    unclosed_str = (
        (string_mode is not None)
        or (raw_hash_count is not None)
        or bool(interp_stack)
    )
    final_str_line = (
        string_start_line
        if (string_mode is not None or raw_hash_count is not None)
        else (interp_stack[-1][1] if interp_stack else 1)
    )
    return LeanLexResult(
        text="".join(out),
        unclosed_comment=block_depth > 0,
        unclosed_string=unclosed_str,
        unclosed_guillemet=unclosed_guillemet,
        unclosed_comment_line=block_start_line,
        unclosed_string_line=final_str_line,
        unclosed_guillemet_line=guillemet_start_line,
        shadowed_interp_atoms=tuple(shadowed_atoms),
        unparseable_interp_lines=tuple(unparseable_lines),
    )


def strip_lean_comments_and_strings(source: str) -> str:
    """Strip Lean 4 `--` line comments, nested `/- ... -/` block comments, char literals, and string/raw-string
    literals while preserving live interpolated `{...}` expressions and newlines."""
    return lex_lean_source(source, strip_strings=True).text


def strip_lean_comments_only(source: str) -> str:
    """Strip Lean 4 `--` line comments and nested `/- ... -/` block comments while preserving string literals."""
    return lex_lean_source(source, strip_strings=False).text


def _check_statement_file(rel_posix: str, cleaned: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Check proof-free isolation (no `:= by`)
    for match in TACTIC_PROOF_PATTERN.finditer(cleaned):
        line_no = cleaned.count("\n", 0, match.start()) + 1
        findings.append(
            {
                "severity": "error",
                "code": "statement_contains_proof",
                "file": rel_posix,
                "line": line_no,
                "message": "Proof-free Statement file must not contain tactic proof (`:= by`)",
            }
        )
    # Check imports are Mathlib/Std/Init/Batteries/Aesop/Qq only (incl. Lean 4 `module`,
    # same-line `import Init import Evil`, and multiline `import\nEvil` header forms)
    for line_no, mod in _extract_header_imports_with_lines(cleaned):
        if not any(
            mod == prefix or mod.startswith(prefix + ".")
            for prefix in ALLOWED_STATEMENT_IMPORT_PREFIXES
        ):
            findings.append(
                {
                    "severity": "error",
                    "code": "statement_non_mathlib_import",
                    "file": rel_posix,
                    "line": line_no,
                    "message": f"Statement file imports non-standard module {mod!r}; keep Statement.lean Mathlib-only",
                }
            )
    return findings


def _check_formalization_yaml(yaml_path: Path, repo_dir: Path) -> list[dict[str, Any]]:
    _, yaml_findings = validate_formalization_yaml(yaml_path, repo_dir)
    return yaml_findings


def _check_review_guide_hashes(
    guide_path: Path,
    statement_files: list[Path],
    repo_dir: Path,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not guide_path.is_file() or not statement_files:
        return findings

    guide_text = guide_path.read_text(encoding="utf-8", errors="replace")
    digests_in_guide = {m.group(0).lower() for m in HEX64_PATTERN.finditer(guide_text)}
    if not digests_in_guide:
        return findings

    actual_digests: set[str] = set()
    for stmt in statement_files:
        raw_bytes = stmt.read_bytes()
        lf_bytes = raw_bytes.replace(b"\r\n", b"\n")
        actual_digests.add(hashlib.sha256(raw_bytes).hexdigest().lower())
        actual_digests.add(hashlib.sha256(lf_bytes).hexdigest().lower())

    if not (digests_in_guide & actual_digests):
        findings.append(
            {
                "severity": "error",
                "code": "review_guide_sha256_mismatch",
                "file": guide_path.relative_to(repo_dir).as_posix(),
                "line": 1,
                "message": (
                    "64-hex SHA-256 digest(s) in REVIEW_GUIDE.md do not match any *Statement.lean file"
                ),
            }
        )
    return findings


def _check_safe_repo_file(
    file_path: Path,
    repo_dir: Path,
    findings: list[dict[str, Any]],
    *,
    flagged_paths: set[str] | None = None,
) -> bool:
    """Return True iff `file_path` is a safe regular file resolving inside `repo_dir`.

    Emits a fail-closed `symlink_escape` error finding before any read if `file_path`
    is a symlink escaping `repo_dir`, dangling, or forming a symlink loop.
    """
    rel = file_path.relative_to(repo_dir).as_posix()
    try:
        is_link = file_path.is_symlink()
    except OSError:
        is_link = False

    if is_link:
        if not _is_within_root(file_path, repo_dir):
            if flagged_paths is None or rel not in flagged_paths:
                if flagged_paths is not None:
                    flagged_paths.add(rel)
                findings.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": rel,
                        "line": 1,
                        "message": (
                            f"Symlink {rel!r} resolves outside repository root, is dangling, or forms a loop (fail-closed)"
                        ),
                    }
                )
            return False

    try:
        if not file_path.is_file():
            return False
    except OSError:
        if flagged_paths is None or rel not in flagged_paths:
            if flagged_paths is not None:
                flagged_paths.add(rel)
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel,
                    "line": 1,
                    "message": f"Unable to inspect path {rel!r} safely inside repository root (fail-closed)",
                }
            )
        return False

    if not _is_within_root(file_path, repo_dir):
        if flagged_paths is None or rel not in flagged_paths:
            if flagged_paths is not None:
                flagged_paths.add(rel)
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel,
                    "line": 1,
                    "message": f"Path {rel!r} resolves outside repository root (fail-closed)",
                }
            )
        return False

    return True


def check_lean_repo(
    repo_dir: Path,
    *,
    allow_meta_scripts: bool = False,
) -> dict[str, Any]:
    """Run fast static Lean 4 / Palomar pre-flight checks on a repository directory."""
    repo_dir = repo_dir.resolve()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not repo_dir.is_dir():
        return {
            "ok": False,
            "repo_dir": str(repo_dir),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "error": f"Directory not found: {repo_dir}",
            "findings": [],
        }

    findings: list[dict[str, Any]] = []
    flagged_symlinks: set[str] = set()
    walked_lean, internal_symlink_dirs, escaping_symlinks = _walk_repo_lean_entries(repo_dir)
    for esc_path, reason in escaping_symlinks:
        rel_esc = esc_path.relative_to(repo_dir).as_posix()
        if rel_esc not in flagged_symlinks:
            flagged_symlinks.add(rel_esc)
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel_esc,
                    "line": 1,
                    "message": f"Symlink {rel_esc!r} {reason}",
                }
            )
    lean_files: list[Path] = []
    for path in walked_lean:
        if not _check_safe_repo_file(path, repo_dir, findings, flagged_paths=flagged_symlinks):
            continue
        lean_files.append(path)

    statement_files: list[Path] = []
    challenge_files: list[Path] = []
    solution_files: list[Path] = []
    total_lines = 0
    sorry_count = 0
    custom_axiom_count = 0
    native_decide_count = 0

    # Pre-collect custom multi-char syntax tokens and repo-local transitive `Lean.Message` imports
    # across all repo `.lean` files so cross-file definitions and transitive imports are handled accurately.
    raw_by_path: list[tuple[Path, str, str]] = []
    for path in lean_files:
        rel_posix = path.relative_to(repo_dir).as_posix()
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        raw_by_path.append((path, rel_posix, raw))
    raw_by_rel = [(rel_posix, raw) for _, rel_posix, raw in raw_by_path]
    isolated_meta_scripts: frozenset[str] = frozenset()
    declared_lake_libraries: list[str] = []
    declared_lake_package: str | None = None
    meta_scripts_isolated = False

    if allow_meta_scripts:
        non_script_raw = [(rel, raw) for rel, raw in raw_by_rel if not is_eligible_meta_script_rel(rel)]
        lib_m_files = _resolve_transitive_lean_m_files(non_script_raw)
        lib_tokens = _collect_repo_custom_tokens(repo_dir, raw_by_rel=non_script_raw, m_files=lib_m_files)
        lib_scopes = _collect_transitive_syntax_scopes(
            non_script_raw, m_files=lib_m_files, extra_custom_tokens=lib_tokens
        )
        non_script_imports: list[tuple[str, list[tuple[int, str]]]] = []
        for rel_p, raw_src in non_script_raw:
            if rel_p == "lakefile.lean":
                continue
            sc = lib_scopes.get(rel_p, _TransitiveSyntaxScope())
            lx = lex_lean_source(
                raw_src,
                strip_strings=True,
                extra_custom_tokens=lib_tokens,
                extra_allow_m=(rel_p in lib_m_files),
                extra_syntax_atoms=sc.syntax_atoms,
                extra_stx_cat_atoms=sc.stx_cat_atoms,
                extra_has_untrusted_max_term_syntax=sc.has_untrusted_max_term_syntax,
            ).text
            imps = list(_extract_header_imports_with_lines(lx))
            if lib_tokens:
                lx_std = lex_lean_source(
                    raw_src,
                    strip_strings=True,
                    extra_custom_tokens=frozenset(),
                    use_local_custom_tokens=False,
                    extra_allow_m=(rel_p in lib_m_files),
                    extra_syntax_atoms=sc.syntax_atoms,
                    extra_stx_cat_atoms=sc.stx_cat_atoms,
                    extra_has_untrusted_max_term_syntax=sc.has_untrusted_max_term_syntax,
                ).text
                if lx_std != lx:
                    imps.extend(_extract_header_imports_with_lines(lx_std))
            non_script_imports.append((rel_p, imps))
        iso = verify_meta_scripts_isolation(
            repo_dir,
            lean_files,
            non_script_imports,
            lex_fn=lex_lean_source,
            imports_fn=_extract_header_imports_with_lines,
            internal_symlink_dirs=internal_symlink_dirs,
        )
        declared_lake_libraries = list(iso.declared_libraries)
        declared_lake_package = iso.package_name
        if iso.ok:
            isolated_meta_scripts = iso.isolated_scripts
            meta_scripts_isolated = True
        else:
            findings.extend(iso.findings)

    transitive_m_files = _resolve_transitive_lean_m_files(raw_by_rel)
    frozen_repo_tokens = _collect_repo_custom_tokens(
        repo_dir, raw_by_rel=raw_by_rel, m_files=transitive_m_files
    )
    transitive_syntax_scopes = _collect_transitive_syntax_scopes(
        raw_by_rel, m_files=transitive_m_files, extra_custom_tokens=frozen_repo_tokens
    )
    if meta_scripts_isolated:
        active_lib_tokens = lib_tokens
        active_lib_scopes = lib_scopes
        active_lib_m = lib_m_files
    else:
        active_lib_tokens = frozen_repo_tokens
        active_lib_scopes = transitive_syntax_scopes
        active_lib_m = transitive_m_files

    for path, rel_posix, raw in raw_by_path:
        total_lines += len(raw.splitlines())
        is_isolated_script = rel_posix in isolated_meta_scripts
        file_tokens = frozen_repo_tokens if is_isolated_script else active_lib_tokens
        file_has_m = (rel_posix in transitive_m_files) if is_isolated_script else (rel_posix in active_lib_m)
        file_scope = (
            transitive_syntax_scopes.get(rel_posix, _TransitiveSyntaxScope())
            if is_isolated_script
            else active_lib_scopes.get(rel_posix, _TransitiveSyntaxScope())
        )
        lex_res = lex_lean_source(
            raw,
            strip_strings=True,
            extra_custom_tokens=file_tokens,
            extra_allow_m=file_has_m,
            extra_syntax_atoms=file_scope.syntax_atoms,
            extra_stx_cat_atoms=file_scope.stx_cat_atoms,
            extra_has_untrusted_max_term_syntax=file_scope.has_untrusted_max_term_syntax,
        )
        cleaned = lex_res.text
        cleaned_variants: list[str] = [cleaned]
        unparseable_lines_set: set[int] = set(lex_res.unparseable_interp_lines)
        if file_tokens:
            lex_std = lex_lean_source(
                raw,
                strip_strings=True,
                extra_custom_tokens=frozenset(),
                use_local_custom_tokens=False,
                extra_allow_m=file_has_m,
                extra_syntax_atoms=file_scope.syntax_atoms,
                extra_stx_cat_atoms=file_scope.stx_cat_atoms,
                extra_has_untrusted_max_term_syntax=file_scope.has_untrusted_max_term_syntax,
            )
            unparseable_lines_set.update(lex_std.unparseable_interp_lines)
            if lex_std.text != cleaned:
                cleaned_variants.append(lex_std.text)
                findings.append(
                    {
                        "severity": "error",
                        "code": "lean_custom_token_collision",
                        "file": rel_posix,
                        "line": 1,
                        "message": (
                            "Custom syntax token colliding with Lean raw/interpolated string syntax "
                            "altered lexing in this file (ambiguous scope; fail-closed)"
                        ),
                    }
                )

        if lex_res.unclosed_comment:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_unclosed_comment",
                    "file": rel_posix,
                    "line": lex_res.unclosed_comment_line,
                    "message": "Unclosed Lean block comment (`/- ... -/`) at EOF (fail-closed)",
                }
            )
        if lex_res.unclosed_string:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_unclosed_string",
                    "file": rel_posix,
                    "line": lex_res.unclosed_string_line,
                    "message": "Unclosed Lean string literal at EOF (fail-closed)",
                }
            )
        if lex_res.unclosed_guillemet:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_unclosed_guillemet",
                    "file": rel_posix,
                    "line": lex_res.unclosed_guillemet_line,
                    "message": "Unclosed Lean guillemet-escaped identifier (`«...»`) at EOF (fail-closed)",
                }
            )
        for shadow_line, shadow_atom in lex_res.shadowed_interp_atoms:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_interpolated_str_syntax",
                    "file": rel_posix,
                    "line": shadow_line,
                    "message": (
                        f"Custom syntax declaration reusing built-in interpolated-string prefix "
                        f"{shadow_atom!r} is forbidden (fail-closed)"
                    ),
                }
            )
        for unparseable_line in sorted(unparseable_lines_set):
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_unparseable_interp_macro",
                    "file": rel_posix,
                    "line": unparseable_line,
                    "message": (
                        "Unparseable `throwErrorAt` / `*Named*At` argument ahead of a string literal "
                        "(ambiguous interpolation scope; fail-closed)"
                    ),
                }
            )

        is_statement = path.name.endswith("Statement.lean")
        is_challenge = path.name == "Challenge.lean" or path.name.endswith("Challenge.lean")
        is_solution = path.name == "Solution.lean" or path.name.endswith("Solution.lean")

        seen_file_findings: set[tuple[str, int]] = set()
        if is_statement:
            statement_files.append(path)
            seen_statement_findings: set[tuple[str, int, str]] = set()
            for variant in cleaned_variants:
                for st_finding in _check_statement_file(rel_posix, variant):
                    key = (
                        st_finding["code"],
                        int(st_finding["line"]),
                        str(st_finding["message"]),
                    )
                    if key not in seen_statement_findings:
                        seen_statement_findings.add(key)
                        findings.append(st_finding)
        if is_challenge:
            challenge_files.append(path)
            # Challenge.lean must not import Solution
            seen_chal_import_lines: set[int] = set()
            for variant in cleaned_variants:
                for line_no, mod in _extract_header_imports_with_lines(variant):
                    if any(part.endswith("Solution") for part in mod.split(".")):
                        if line_no not in seen_chal_import_lines:
                            seen_chal_import_lines.add(line_no)
                            findings.append(
                                {
                                    "severity": "error",
                                    "code": "challenge_imports_solution",
                                    "file": rel_posix,
                                    "line": line_no,
                                    "message": "Challenge.lean must not import Solution.lean",
                                }
                            )
        if is_solution:
            solution_files.append(path)

        for variant in cleaned_variants:
            for code, pattern in TRUST_BOUNDARY_PATTERNS:
                for match in pattern.finditer(variant):
                    # Allow `sorry` ONLY inside Challenge.lean template stubs (warn instead of error)
                    if code == "sorry" and is_challenge:
                        continue
                    # Allow `IO.` ONLY inside verified-isolated non-library `scripts/*.lean` when explicitly opted in
                    if code == "io_call" and is_isolated_script:
                        continue
                    line_no = variant.count("\n", 0, match.start()) + 1
                    finding_code = f"lean_{code}"
                    key = (finding_code, line_no)
                    if key in seen_file_findings:
                        continue
                    seen_file_findings.add(key)
                    if code == "sorry":
                        sorry_count += 1
                    elif code == "custom_axiom":
                        custom_axiom_count += 1
                    elif code == "native_decide":
                        native_decide_count += 1
                    findings.append(
                        {
                            "severity": "error",
                            "code": finding_code,
                            "file": rel_posix,
                            "line": line_no,
                            "message": f"Forbidden Lean trust-boundary token ({code}) detected",
                        }
                    )

    # Guard Lake manifest files against symlink escapes before any downstream reader touches them
    _check_safe_repo_file(repo_dir / "lakefile.lean", repo_dir, findings, flagged_paths=flagged_symlinks)
    _check_safe_repo_file(repo_dir / "lakefile.toml", repo_dir, findings, flagged_paths=flagged_symlinks)

    # Check formalization.yaml if present and safely inside repo_dir
    formalization_yaml = repo_dir / "formalization.yaml"
    has_formalization_yaml = _check_safe_repo_file(
        formalization_yaml, repo_dir, findings, flagged_paths=flagged_symlinks
    )
    formalization_yaml_version: str | None = None
    if has_formalization_yaml:
        formalization_yaml_version, yaml_findings = validate_formalization_yaml(
            formalization_yaml, repo_dir
        )
        findings.extend(yaml_findings)

    # Check REVIEW_GUIDE.md SHA-256 pinning if present and safely inside repo_dir
    review_guide = repo_dir / "REVIEW_GUIDE.md"
    has_review_guide = _check_safe_repo_file(
        review_guide, repo_dir, findings, flagged_paths=flagged_symlinks
    )
    if has_review_guide:
        findings.extend(_check_review_guide_hashes(review_guide, statement_files, repo_dir))

    toolchain_file = repo_dir / "lean-toolchain"
    toolchain: str | None = None
    if _check_safe_repo_file(toolchain_file, repo_dir, findings, flagged_paths=flagged_symlinks):
        toolchain = toolchain_file.read_text(encoding="utf-8-sig", errors="replace").strip()

    if not lean_files and not any(f["code"] == "symlink_escape" for f in findings):
        findings.append(
            {
                "severity": "error",
                "code": "no_lean_files",
                "file": ".",
                "line": 1,
                "message": "No .lean files found in repository directory",
            }
        )

    error_count = sum(1 for f in findings if f["severity"] == "error")
    return {
        "ok": error_count == 0 and len(lean_files) > 0,
        "repo_dir": str(repo_dir),
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "toolchain": toolchain,
        "metrics": {
            "lean_files": len(lean_files),
            "lean_lines": total_lines,
            "statement_files": [p.relative_to(repo_dir).as_posix() for p in statement_files],
            "challenge_files": [p.relative_to(repo_dir).as_posix() for p in challenge_files],
            "solution_files": [p.relative_to(repo_dir).as_posix() for p in solution_files],
            "has_formalization_yaml": has_formalization_yaml,
            "formalization_yaml_version": formalization_yaml_version,
            "has_review_guide": has_review_guide,
            "allow_meta_scripts": bool(allow_meta_scripts),
            "meta_scripts_isolated": meta_scripts_isolated,
            "declared_lake_libraries": declared_lake_libraries,
            "declared_lake_package": declared_lake_package,
            "isolated_meta_scripts": sorted(isolated_meta_scripts),
            "sorry_count": sorry_count,
            "custom_axiom_count": custom_axiom_count,
            "native_decide_count": native_decide_count,
        },
        "findings": findings,
    }
