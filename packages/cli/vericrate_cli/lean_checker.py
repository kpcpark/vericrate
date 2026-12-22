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
from .yaml_lite import parse_yaml_lite

IGNORED_LEAN_DIRS: frozenset[str] = frozenset({".lake", ".git", "build", "node_modules"})

ALLOWED_STATEMENT_IMPORT_PREFIXES: tuple[str, ...] = (
    "Mathlib",
    "Std",
    "Init",
    "Batteries",
    "Aesop",
    "Qq",
)

VALID_PALOMAR_RELATIONSHIPS: frozenset[str] = frozenset(
    {
        "exact",
        "equivalent",
        "generalizes",
        "generalized",
        "specializes",
        "restricted",
        "partial",
        "counterexample",
        "formalizes",
        "extends",
        "open",
    }
)

_LEAN_DECL_PREFIX = (
    r"(?m)^[ \t]*"
    r"(?:(?:open|set_option|variable|universe)\b[^\n]*\bin[ \t]+)?"
    r"(?:@\[[^\]]*\][ \t]*|(?:private|protected|noncomputable|local|scoped|meta)[ \t]+)*"
)

TRUST_BOUNDARY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sorry", re.compile(r"\b(?:sorry|sorryAx)\b")),
    ("custom_axiom", re.compile(rf"{_LEAN_DECL_PREFIX}axiom\s+")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("trust_compiler", re.compile(r"\b(?:ofReduceBool|ofReduceNat|trustCompiler)\b")),
    ("unsafe", re.compile(rf"{_LEAN_DECL_PREFIX}(?:partial\s+)?unsafe\s+")),
    ("implemented_by", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bimplemented_by\b")),
    ("extern_attr", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bextern\b")),
    ("csimp_attr", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bcsimp\b")),
    ("partial_def", re.compile(rf"{_LEAN_DECL_PREFIX}(?:unsafe\s+)?partial\s+def\b")),
    ("io_call", re.compile(r"\bIO\.")),
    ("run_cmd", re.compile(rf"{_LEAN_DECL_PREFIX}(?:run_cmd|run_elab|run_meta)\b")),
    ("dbg_trace", re.compile(r"\bdbg_trace\b")),
    (
        "interpolated_str_syntax",
        re.compile(r"\b(?:interpolatedStr|interpolatedStrNoAntiquot|interpolatedStrFn)\b"),
    ),
]

TACTIC_PROOF_PATTERN = re.compile(r":=\s*by\b")
STATEMENT_IMPORT_RE = re.compile(
    r"^(?:(?:public|private|meta)\s+)*import(?:\s+all)?\s+(\S+)"
)
_TOKEN_BOUNDARY_PREV_CHARS: frozenset[str] = frozenset({".", "`"})
_ALWAYS_INTERP_PREFIXES: tuple[str, ...] = ("println!", "s!", "f!")
_LEAN_IMPORT_INTERP_PREFIXES: tuple[str, ...] = ("throwError", "m!")
_BUILTIN_INTERP_SHADOW_ATOMS: frozenset[str] = frozenset(
    {"s!", "f!", "m!", "println!", "throwError", "Macro.trace["}
)
_CUSTOM_TOKEN_COLLISION_RE = re.compile(
    r"(?:r#*$|(?:println!|throwError|Macro\.trace\[[^\]]*\]?|[sfm]!)$)"
)
_SYNTAX_DECL_KEYWORDS: frozenset[str] = frozenset(
    {"syntax", "macro", "notation", "prefix", "infix", "infixl", "infixr", "postfix", "elab"}
)
_HEADER_MODIFIER_KEYWORDS: frozenset[str] = frozenset({"public", "private", "meta"})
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


def _is_within_root(path: Path, root: Path) -> bool:
    """Return True iff `path` resolves inside `root` without escaping via symlinks or symlink loops."""
    try:
        resolved_root = root.resolve(strict=False)
        resolved_loose = path.resolve(strict=False)
    except (OSError, RuntimeError):
        return False
    if not resolved_loose.is_relative_to(resolved_root):
        return False
    try:
        resolved_strict = path.resolve(strict=True)
    except FileNotFoundError:
        try:
            cur = path
            while True:
                if cur.is_symlink():
                    try:
                        cur_target = cur.resolve(strict=True)
                    except (OSError, RuntimeError):
                        return False
                    if not cur_target.is_relative_to(resolved_root):
                        return False
                if cur == root or cur == resolved_root or cur.parent == cur:
                    break
                cur = cur.parent
            return True
        except (OSError, RuntimeError):
            return False
    except (OSError, RuntimeError):
        return False
    return resolved_strict.is_relative_to(resolved_root)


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


def _match_builtin_interp_prefix(source: str, idx: int, *, allow_m: bool) -> int:
    """Return length of a built-in Lean 4 `interpolatedStr` prefix (`s!`, `f!`, `println!`,
    `Macro.trace[...]`, or `m!` / `throwError` when Lean message syntax is imported) at `idx`,
    or 0 otherwise."""
    if not _is_token_start(source, idx):
        return 0
    n = len(source)
    if source.startswith("Macro.trace[", idx):
        j = idx + len("Macro.trace[")
        has_ident = False
        while j < n:
            c = source[j]
            nxt_c = source[j + 1] if j + 1 < n else ""
            if c == "]":
                if has_ident and _is_interp_prefix_follower(source, j + 1):
                    return (j + 1) - idx
                break
            if c == "-" and nxt_c == "-":
                nl_pos = source.find("\n", j + 2)
                if nl_pos == -1:
                    break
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
                    break
                has_ident = True
                j = close_g + 1
                continue
            if c in ('"', "["):
                break
            if not c.isspace():
                has_ident = True
            j += 1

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


def _extract_custom_syntax_info(source: str) -> tuple[frozenset[str], list[tuple[int, str]]]:
    """Scan Lean 4 `syntax`/`macro`/`notation`/`prefix`/`infix*`/`postfix`/`elab` headers
    (outside comments, strings, raw strings, and guillemets) for:
      1. multi-char custom token atoms colliding with raw-string (`r#*`) or interpolated-string
         prefixes (so `lex_lean_source` can consume them atomically like Lean's `TokenTable`), and
      2. custom syntax rules that reuse built-in interpolated-string atoms (`s!`, `f!`, `m!`,
         `println!`, `throwError`, `Macro.trace[`), returned as `(line_no, atom)` for fail-closed reporting.
    """
    custom_tokens: set[str] = set()
    shadowed_atoms: list[tuple[int, str]] = []
    n = len(source)
    i = 0
    line = 1
    block_depth = 0
    in_header_decl = False
    decl_indent = 0
    paren_depth = 0
    line_prev_word = ""
    line_prev_non_ws = ""
    line_had_import = False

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
                line_prev_word = ""
                line_prev_non_ws = ""
                line_had_import = False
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
            end_g = source.find("»", i + 1)
            if end_g == -1:
                break
            nl = source.count("\n", i, end_g + 1)
            line += nl
            if nl:
                line_prev_word = ""
            line_prev_non_ws = "»"
            i = end_g + 1
            continue

        if in_header_decl:
            if ch in ("(", "[", "{"):
                paren_depth += 1
                i += 1
                continue
            if ch in (")", "]", "}"):
                if paren_depth == 0:
                    in_header_decl = False
                    i += 1
                    continue
                paren_depth -= 1
                i += 1
                continue
            if paren_depth == 0 and ch == "=" and nxt == ">":
                in_header_decl = False
                line_prev_word = ""
                line_prev_non_ws = ">"
                i += 2
                continue
            if paren_depth == 0 and ch == ":" and nxt == "=":
                in_header_decl = False
                line_prev_word = ""
                line_prev_non_ws = "="
                i += 2
                continue
            if ch == "r" and _is_token_start(source, i):
                j = i + 1
                while j < n and source[j] == "#":
                    j += 1
                if j < n and source[j] == '"':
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
                    if atom in _BUILTIN_INTERP_SHADOW_ATOMS or atom.startswith("Macro.trace["):
                        shadowed_atoms.append((atom_line, atom))
                    elif len(atom) >= 2 and _CUSTOM_TOKEN_COLLISION_RE.search(atom):
                        custom_tokens.add(atom)
                    i = k
                    continue
            if ch == '"':
                atom_line = line
                next_i, raw_body, nl = _skip_plain_string(i)
                atom = _decode_simple_lean_str(raw_body).strip()
                if atom in _BUILTIN_INTERP_SHADOW_ATOMS or atom.startswith("Macro.trace["):
                    shadowed_atoms.append((atom_line, atom))
                elif len(atom) >= 2 and _CUSTOM_TOKEN_COLLISION_RE.search(atom):
                    custom_tokens.add(atom)
                line += nl
                i = next_i
                continue
            if ch == "\n":
                line += 1
                line_prev_word = ""
                line_prev_non_ws = ""
                line_had_import = False
                i += 1
                if paren_depth == 0:
                    k = i
                    while k < n and source[k] in (" ", "\t"):
                        k += 1
                    if k < n and source[k] not in ("\n", "\r") and not source.startswith(("--", "/-"), k):
                        next_indent = k - i
                        if next_indent <= decl_indent:
                            in_header_decl = False
                continue
            i += 1
            continue

        # Not currently inside a syntax-defining header: skip raw strings, plain strings, char literals
        if ch == "r" and _is_token_start(source, i):
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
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
                line_prev_word = ""
                line_prev_non_ws = '"'
                i = k
                continue

        if ch == '"':
            next_i, _, nl = _skip_plain_string(i)
            line += nl
            line_prev_word = ""
            line_prev_non_ws = '"'
            i = next_i
            continue

        if ch == "'" and (i == 0 or not _is_lean_id_rest(source[i - 1])):
            cm = LEAN_CHAR_LITERAL_RE.match(source, i)
            if cm is not None:
                line_prev_word = ""
                line_prev_non_ws = "'"
                i = cm.end()
                continue

        if _is_lean_id_first(ch) and _is_token_start(source, i):
            j = i + 1
            while j < n and _is_lean_id_rest(source[j]):
                j += 1
            word = source[i:j]
            if word == "import":
                line_had_import = True
            if word in _SYNTAX_DECL_KEYWORDS and (
                line_prev_non_ws == ""
                or line_prev_non_ws == "]"
                or line_had_import
                or line_prev_word in ("local", "scoped", "private", "protected", "public", "meta", "in")
            ):
                k = j
                while k < n and source[k] in (" ", "\t"):
                    k += 1
                next_ch = source[k] if k < n else ""
                if next_ch not in ("=", ".", ",", ")", "]", "}", "+", "-", "*", "/", "<", ">", "&", "|"):
                    line_start = source.rfind("\n", 0, i) + 1
                    decl_indent = 0
                    p = line_start
                    while p < i and source[p] in (" ", "\t"):
                        decl_indent += 1
                        p += 1
                    in_header_decl = True
                    paren_depth = 0
                    line_prev_word = word
                    line_prev_non_ws = word[-1]
                    line_had_import = False
                    i = j
                    continue
            line_prev_word = word
            line_prev_non_ws = word[-1]
            i = j
            continue

        if ch == "\n":
            line += 1
            line_prev_word = ""
            line_prev_non_ws = ""
            line_had_import = False
        elif not ch.isspace() and ch != "\ufeff":
            line_prev_word = ""
            line_prev_non_ws = ch
        i += 1

    return frozenset(custom_tokens), shadowed_atoms


def _collect_repo_custom_tokens(
    repo_dir: Path,
    *,
    lean_files: list[Path] | None = None,
    raw_texts: list[str] | None = None,
) -> frozenset[str]:
    """Pre-collect custom multi-char syntax tokens across safe in-root `.lean` files.

    Ensures cross-file custom token definitions (e.g., `prefix:max "+r"` in `Helper.lean`
    used in `Main.lean` or `Challenge.lean`/`Solution.lean`) are lexed atomically.
    """
    repo_custom_tokens: set[str] = set()
    if raw_texts is not None:
        for raw in raw_texts:
            file_tokens, _ = _extract_custom_syntax_info(raw)
            repo_custom_tokens.update(file_tokens)
        return frozenset(repo_custom_tokens)

    resolved_root = repo_dir.resolve()
    files = lean_files
    if files is None:
        files, _, _ = _walk_repo_lean_entries(resolved_root)
    for path in files:
        if not _is_within_root(path, resolved_root):
            continue
        try:
            if not path.is_file():
                continue
            raw = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        file_tokens, _ = _extract_custom_syntax_info(raw)
        repo_custom_tokens.update(file_tokens)
    return frozenset(repo_custom_tokens)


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

    @property
    def has_unclosed(self) -> bool:
        return self.unclosed_comment or self.unclosed_string or self.unclosed_guillemet


def lex_lean_source(
    source: str,
    *,
    strip_strings: bool = True,
    extra_custom_tokens: frozenset[str] = frozenset(),
) -> LeanLexResult:
    """Lex Lean 4 source, stripping `--` line comments and nested `/- ... -/` block comments
    (and optionally string/raw-string/char literals) while:
      - treating `«...»` guillemet-escaped identifiers atomically,
      - supporting `r#*"..."#*` raw string literals (without backslash escaping),
      - recognizing custom multi-char syntax atoms (e.g., `+r`, `x′r`, `+s!`) atomically like
        Lean's `TokenTable`,
      - keeping live `{...}` expressions strictly inside Lean 4's built-in interpolated string
        prefixes (`s!`, `f!`, `println!`, `Macro.trace[...]`, and `m!` / `throwError` only when
        Lean message syntax is imported in the file header),
      - preserving line numbers across `\\` + newline continuations,
      - reporting any unclosed comment, string, or guillemet at EOF for fail-closed handling.
    """
    local_custom_tokens, shadowed_atoms = _extract_custom_syntax_info(source)
    all_custom_tokens = local_custom_tokens | extra_custom_tokens
    ordered_custom_tokens = tuple(sorted(all_custom_tokens, key=lambda t: (-len(t), t)))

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
    # Token-level Lean 4 header FSM: updates `has_lean_m_import` immediately (including same-line
    # `import Lean def ...` and multiline `public meta\nimport all «Lean».«Message»`).
    header_state = "start"  # "start" | "after_mod" | "after_import" | "after_import_all" | "done"
    has_lean_m_import = False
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

        if ordered_custom_tokens:
            custom_len = _match_custom_token(source, i, ordered_custom_tokens)
            if custom_len > 0:
                expect_interp_str = False
                out.append(source[i : i + custom_len])
                i += custom_len
                continue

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

        interp_prefix_len = _match_builtin_interp_prefix(source, i, allow_m=has_lean_m_import)
        if interp_prefix_len > 0:
            expect_interp_str = True
            seg = source[i : i + interp_prefix_len]
            if seg.startswith("Macro.trace[") and ("--" in seg or "/-" in seg):
                # Strip comments inside Macro.trace[...] while preserving exact length and newlines
                masked: list[str] = []
                k = 0
                m_len = len(seg)
                b_depth = 0
                while k < m_len:
                    sc = seg[k]
                    sn = seg[k + 1] if k + 1 < m_len else ""
                    if b_depth > 0:
                        if sc == "/" and sn == "-":
                            b_depth += 1
                            masked.append("  ")
                            k += 2
                        elif sc == "-" and sn == "/":
                            b_depth -= 1
                            masked.append("  ")
                            k += 2
                        elif sc == "\n":
                            masked.append("\n")
                            k += 1
                        else:
                            masked.append(" ")
                            k += 1
                    elif sc == "-" and sn == "-":
                        while k < m_len and seg[k] != "\n":
                            masked.append(" ")
                            k += 1
                    elif sc == "/" and sn == "-":
                        b_depth = 1
                        masked.append("  ")
                        k += 2
                    else:
                        masked.append(sc)
                        k += 1
                out.append("".join(masked))
            else:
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
            string_mode = "interp" if expect_interp_str else "plain"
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
    # Check imports are Mathlib/Std/Init/Batteries/Aesop/Qq only (incl. Lean 4 `module` import forms)
    for line_no, line in enumerate(cleaned.splitlines(), start=1):
        stripped = line.strip()
        imp_match = STATEMENT_IMPORT_RE.match(stripped)
        if imp_match:
            mod = imp_match.group(1)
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
    findings: list[dict[str, Any]] = []
    rel = yaml_path.relative_to(repo_dir).as_posix()
    try:
        data = parse_yaml_lite(yaml_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return [
            {
                "severity": "error",
                "code": "formalization_yaml_parse_error",
                "file": rel,
                "line": 1,
                "message": f"Failed to parse formalization.yaml: {exc}",
            }
        ]
    if not isinstance(data, dict):
        return [
            {
                "severity": "error",
                "code": "formalization_yaml_invalid",
                "file": rel,
                "line": 1,
                "message": "formalization.yaml root must be a YAML mapping",
            }
        ]

    has_identity = any(data.get(k) for k in ("id", "name", "title", "theorem"))
    if not has_identity:
        findings.append(
            {
                "severity": "error",
                "code": "formalization_yaml_missing_field",
                "file": rel,
                "line": 1,
                "message": "formalization.yaml must specify at least one of: id, name, title, theorem",
            }
        )

    rel_val = data.get("relationship")
    if rel_val is None:
        findings.append(
            {
                "severity": "error",
                "code": "formalization_yaml_missing_relationship",
                "file": rel,
                "line": 1,
                "message": "formalization.yaml is missing required 'relationship' field",
            }
        )
    elif str(rel_val).strip().lower() not in VALID_PALOMAR_RELATIONSHIPS:
        findings.append(
            {
                "severity": "error",
                "code": "formalization_yaml_invalid_relationship",
                "file": rel,
                "line": 1,
                "message": (
                    f"Invalid relationship {rel_val!r}; allowed values: "
                    f"{sorted(VALID_PALOMAR_RELATIONSHIPS)}"
                ),
            }
        )
    return findings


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


def check_lean_repo(repo_dir: Path) -> dict[str, Any]:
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
    walked_lean, _, escaping_symlinks = _walk_repo_lean_entries(repo_dir)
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

    # Pre-collect custom multi-char syntax tokens across all repo `.lean` files so cross-file
    # token definitions (e.g., `prefix:max "+r"` in Helper.lean used in Main.lean) are lexed atomically.
    raw_by_path: list[tuple[Path, str, str]] = []
    for path in lean_files:
        rel_posix = path.relative_to(repo_dir).as_posix()
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        raw_by_path.append((path, rel_posix, raw))
    frozen_repo_tokens = _collect_repo_custom_tokens(
        repo_dir, raw_texts=[raw for _, _, raw in raw_by_path]
    )

    for path, rel_posix, raw in raw_by_path:
        total_lines += len(raw.splitlines())
        lex_res = lex_lean_source(raw, strip_strings=True, extra_custom_tokens=frozen_repo_tokens)
        cleaned = lex_res.text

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

        is_statement = path.name.endswith("Statement.lean")
        is_challenge = path.name == "Challenge.lean" or path.name.endswith("Challenge.lean")
        is_solution = path.name == "Solution.lean" or path.name.endswith("Solution.lean")

        if is_statement:
            statement_files.append(path)
            findings.extend(_check_statement_file(rel_posix, cleaned))
        if is_challenge:
            challenge_files.append(path)
            # Challenge.lean must not import Solution
            if re.search(r"(?:^|\n)\s*import\s+\S*Solution\b", cleaned):
                findings.append(
                    {
                        "severity": "error",
                        "code": "challenge_imports_solution",
                        "file": rel_posix,
                        "line": 1,
                        "message": "Challenge.lean must not import Solution.lean",
                    }
                )
        if is_solution:
            solution_files.append(path)

        for code, pattern in TRUST_BOUNDARY_PATTERNS:
            for match in pattern.finditer(cleaned):
                # Allow `sorry` ONLY inside Challenge.lean template stubs (warn instead of error)
                if code == "sorry" and is_challenge:
                    continue
                line_no = cleaned.count("\n", 0, match.start()) + 1
                if code == "sorry":
                    sorry_count += 1
                elif code == "custom_axiom":
                    custom_axiom_count += 1
                elif code == "native_decide":
                    native_decide_count += 1
                findings.append(
                    {
                        "severity": "error",
                        "code": f"lean_{code}",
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
    if has_formalization_yaml:
        findings.extend(_check_formalization_yaml(formalization_yaml, repo_dir))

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
            "has_review_guide": has_review_guide,
            "sorry_count": sorry_count,
            "custom_axiom_count": custom_axiom_count,
            "native_decide_count": native_decide_count,
        },
        "findings": findings,
    }
