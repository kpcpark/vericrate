"""Deterministic structural signature fallback for Lean 4 Challenge/Solution comparison.

Used ONLY when no external Lean `comparator` binary is installed AND `--require-comparator`
is False. Tracks Lean 4 `namespace`/`section`/`mutual`/`end` scopes at delimiter depth 0,
extracts multiline declaration headers, rejects duplicate normalized declarations fail-closed,
and verifies all `comparator.json` `theorem_names` + `definition_names` when supplied.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
import unicodedata
from pathlib import Path
from typing import Any, Callable

from .lean_checker import (
    LEAN_CHAR_LITERAL_RE,
    _LEAN_COMMAND_STARTERS,
    _collect_repo_custom_tokens,
    _is_lean_id_first,
    _is_lean_id_rest,
    _resolve_transitive_lean_m_files,
    _walk_repo_lean_entries,
    lex_lean_source,
)
from .lean_common import (
    LEAN_IDENT_FULL_RE,
    LEAN_IDENT_PATTERN,
    is_variation_selector,
    is_within_root,
)

# Legacy compatibility regex re-exported by lean_comparator / lean_kernel_checker;
# active structural fallback uses scope-aware `_extract_decl_sigs_from_cleaned_lean`.
CHALLENGE_DECL_SIG_RE = re.compile(
    rf"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:protected|noncomputable)\s+)*(?:theorem|lemma|def)\s+"
    rf"({LEAN_IDENT_PATTERN})(?=$|[\s:({{\[⦃<]|\.\{{)([^:\n]*:[^\n:=]+)"
)

_WIN_LINK_REPARSE_TAGS = frozenset(
    t
    for t in (getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0), getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0))
    if t
)
_DECL_MODIFIERS: frozenset[str] = frozenset(
    {"private", "protected", "public", "noncomputable", "local", "scoped", "meta"}
)
_LEMMA_BOUNDARY_TOKS: frozenset[str] = (
    frozenset({"", "\n", "]", "in", "section", "namespace", "mutual", "end"}) | _DECL_MODIFIERS
)
_SCOPE_NON_NAME_KWS: frozenset[str] = _LEAN_COMMAND_STARTERS | frozenset(
    {"where", "in", "by", "do", "match", "with", "fun", "let", "have", "show", "if", "then", "else"}
)
_HEADER_ABORT_KWS: frozenset[str] = frozenset(
    {
        "theorem", "def", "abbrev", "namespace", "section", "end", "mutual",
        "structure", "inductive", "class", "instance", "axiom", "opaque",
        "import", "variable", "universe", "export", "attribute", "macro",
        "syntax", "notation", "elab", "deriving", "set_option", "example",
    }
)
_OPEN_DELIMS = ("(", "[", "{", "⟨", "⦃", "‹")
_CLOSE_DELIMS = (")", "]", "}", "⟩", "⦄", "›")


def _err(code: str, message: str, rel: str = "comparator.json", line: int = 1) -> dict[str, Any]:
    return {"severity": "error", "code": code, "file": rel, "line": line, "message": message}


def _is_valid_lean_ident(name: str) -> bool:
    """Return True iff `name` is a safe dotted Lean 4 identifier."""
    if not name or not LEAN_IDENT_FULL_RE.fullmatch(name):
        return False
    if any(unicodedata.category(ch)[0] in ("C", "Z") or is_variation_selector(ch) for ch in name):
        return False
    return all(seg[0] == "_" or seg[0].isalpha() for seg in name.split("."))


def _normalize_decl_name(raw: str) -> str:
    name = raw.strip()
    while name.startswith("_root_."):
        name = name[len("_root_.") :]
    return name


def _normalize_sig(sig: str) -> str:
    return re.sub(r"\s+", " ", sig.strip())


def _normalize_sig_preserving_literals(preserved_sig: str, cleaned_sig: str) -> str:
    """Collapse whitespace outside string, raw-string, char, and guillemet literals verbatim."""
    n = len(preserved_sig)
    if len(cleaned_sig) != n:
        raise ValueError("Lexed cleaned/preserved slices must share 1:1 character offsets")
    out: list[str] = []
    i = 0
    in_str = False
    interp_stack: list[int] = []
    pending_space = False

    while i < n:
        ch = preserved_sig[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                step = 3 if (preserved_sig[i + 1] == "\r" and i + 2 < n and preserved_sig[i + 2] == "\n") else 2
                out.append(preserved_sig[i : i + step])
                i += step
                continue
            if ch == '"':
                out.append('"')
                in_str = False
                i += 1
                continue
            if ch == "{" and cleaned_sig[i] == "{":
                out.append("{")
                interp_stack.append(0)
                in_str = False
                i += 1
                continue
            out.append(ch)
            i += 1
            continue

        if ch.isspace() or ch == "\ufeff":
            if out:
                pending_space = True
            i += 1
            continue

        if pending_space:
            out.append(" ")
            pending_space = False

        if ch == "«":
            end_g = preserved_sig.find("»", i + 1)
            end_pos = n if end_g == -1 else end_g + 1
            out.append(preserved_sig[i:end_pos])
            i = end_pos
            continue

        if ch == "r" and cleaned_sig[i] == " ":
            j = i + 1
            while j < n and preserved_sig[j] == "#" and cleaned_sig[j] == " ":
                j += 1
            if j < n and preserved_sig[j] == '"' and cleaned_sig[j] == '"':
                hashes = j - (i + 1)
                k = j + 1
                while k < n:
                    close_end = k + 1 + hashes
                    if (
                        preserved_sig[k] == '"'
                        and cleaned_sig[k] == '"'
                        and (hashes == 0 or (close_end <= n and preserved_sig[k + 1 : close_end] == "#" * hashes))
                    ):
                        k = close_end
                        break
                    k += 1
                out.append(preserved_sig[i:k])
                i = k
                continue

        if ch == "'" and cleaned_sig[i] == " ":
            cm = LEAN_CHAR_LITERAL_RE.match(preserved_sig, i)
            if cm is not None:
                out.append(preserved_sig[i : cm.end()])
                i = cm.end()
                continue

        if ch == '"':
            out.append('"')
            in_str = True
            i += 1
            continue

        if interp_stack:
            if ch == "{":
                interp_stack[-1] += 1
            elif ch == "}":
                if interp_stack[-1] == 0:
                    interp_stack.pop()
                    in_str = True
                else:
                    interp_stack[-1] -= 1

        out.append(ch)
        i += 1

    return "".join(out)


def _is_link_or_ntfs_junction(path: Path) -> bool:
    """Detect symlinks and Windows NTFS junctions specifically (avoiding cloud reparse false positives)."""
    with contextlib.suppress(OSError):
        if path.is_symlink():
            return True
    if hasattr(path, "is_junction"):
        with contextlib.suppress(OSError):
            if path.is_junction():
                return True
    if _WIN_LINK_REPARSE_TAGS:
        with contextlib.suppress(OSError):
            if getattr(os.lstat(path), "st_reparse_tag", 0) in _WIN_LINK_REPARSE_TAGS:
                return True
    return False


def _has_linked_segment_within(path: Path, root: Path) -> bool:
    """Return True if `path` or any intermediate segment under `root` is a symlink or NTFS junction."""
    resolved_root = root.resolve(strict=False)
    cur = path if path.is_absolute() else (Path.cwd() / path)
    while True:
        if _is_link_or_ntfs_junction(cur):
            return True
        if cur == root or cur == resolved_root or cur.parent == cur:
            break
        try:
            if cur.resolve(strict=False) == resolved_root:
                break
        except OSError:
            return True
        cur = cur.parent
    return False


_LEAN_RESERVED_LETTERS: frozenset[str] = frozenset({"\u03bb", "\u03a0", "\u03a3"})


def _is_id_first(ch: str) -> bool:
    return ch not in _LEAN_RESERVED_LETTERS and _is_lean_id_first(ch)


def _is_id_rest(ch: str) -> bool:
    return ch not in _LEAN_RESERVED_LETTERS and _is_lean_id_rest(ch)


def _is_bare_bar(cleaned: str, pos: int) -> bool:
    return (
        cleaned[pos] == "|"
        and cleaned[pos : pos + 2] not in ("||", "|>")
        and (pos == 0 or cleaned[pos - 1] not in ("|", "<"))
    )


def _read_word_at(cleaned: str, pos: int) -> tuple[str, int] | None:
    n = len(cleaned)
    if pos >= n or not _is_id_first(cleaned[pos]):
        return None
    if pos > 0 and cleaned[pos - 1] in (".", "`"):
        return None
    j = pos + 1
    while j < n and _is_id_rest(cleaned[j]):
        j += 1
    return cleaned[pos:j], j


def _is_equation_bar(cleaned: str, bar_pos: int) -> bool:
    """Return True iff depth-0 `|` at `bar_pos` begins an equation-compiler branch `| pat => rhs`."""
    if bar_pos > 0 and not cleaned[bar_pos - 1].isspace():
        return False
    n, q, depth = len(cleaned), bar_pos + 1, 0
    prev_nl, seen_tok = False, False
    while q < n:
        c = cleaned[q]
        if c == "«":
            eg = cleaned.find("»", q + 1)
            q, prev_nl, seen_tok = (n if eg == -1 else eg + 1), False, True
            continue
        if c in _OPEN_DELIMS:
            depth, prev_nl, seen_tok, q = depth + 1, False, True, q + 1
            continue
        if c in _CLOSE_DELIMS:
            depth, prev_nl, seen_tok, q = max(0, depth - 1), False, True, q + 1
            continue
        if depth > 0:
            q += 1
            continue
        if c == "\n":
            prev_nl, q = True, q + 1
            continue
        if c.isspace() or c == "\ufeff":
            q += 1
            continue
        two = cleaned[q : q + 2]
        if two == "=>":
            return seen_tok
        if two in (":=", "->", "<=", ">=", "/\\", "\\/") or c in (";", "\u03bb", "→", "↔", "∀", "∃", "≠", "≤", "≥", "∧", "∨", "<", ">", "="):
            return False
        if _is_bare_bar(cleaned, q):
            if not seen_tok or not cleaned[q - 1].isspace():
                return False
            prev_nl, seen_tok, q = False, False, q + 1
            continue
        word_r = _read_word_at(cleaned, q)
        if word_r is not None:
            word, q_end = word_r
            if word in _HEADER_ABORT_KWS or word in ("fun", "match", "where", "let", "have", "letI", "haveI", "let_fun", "by", "with") or (word == "lemma" and prev_nl):
                return False
            prev_nl, seen_tok, q = False, True, q_end
            continue
        prev_nl, seen_tok, q = False, True, q + 1
    return False


def _scan_decl_header_end(cleaned: str, start: int) -> tuple[int | None, bool]:
    """Scan a Lean 4 declaration header from `start` at delimiter depth 0 up to `:=`, `where`, or equation `|`."""
    n, p, depth, has_colon = len(cleaned), start, 0, False
    pending_local_assigns = 0
    local_eq_active = False
    in_match_expr = False
    prev_tok = ""
    while p < n:
        c = cleaned[p]
        if c == "«":
            eg = cleaned.find("»", p + 1)
            p = n if eg == -1 else eg + 1
            prev_tok = "»"
            continue
        if c in _OPEN_DELIMS:
            depth += 1
            prev_tok = c
            p += 1
            continue
        if c in _CLOSE_DELIMS:
            depth = max(0, depth - 1)
            if depth == 0:
                prev_tok = c
            p += 1
            continue
        if depth > 0:
            p += 1
            continue
        if c == "\n":
            prev_tok = "\n"
            p += 1
            continue
        if c.isspace() or c == "\ufeff":
            p += 1
            continue
        if cleaned[p : p + 2] == ":=":
            if pending_local_assigns > 0:
                pending_local_assigns -= 1
                local_eq_active = False
                prev_tok = ":="
                p += 2
                continue
            return p, has_colon
        if c == ";":
            if local_eq_active and pending_local_assigns > 0:
                pending_local_assigns -= 1
                local_eq_active = False
            prev_tok = ";"
            p += 1
            continue
        if c == ":" and (p == 0 or cleaned[p - 1] != ":") and (p + 1 >= n or cleaned[p + 1] != ":"):
            has_colon = True
            prev_tok = ":"
            p += 1
            continue
        if _is_bare_bar(cleaned, p):
            if pending_local_assigns > 0:
                if _is_equation_bar(cleaned, p):
                    local_eq_active = True
            elif not in_match_expr and _is_equation_bar(cleaned, p):
                return p, has_colon
            prev_tok = "|"
            p += 1
            continue
        if c == "\u03bb":
            if has_colon:
                k = p + 1
                while k < n and (cleaned[k].isspace() or cleaned[k] == "\ufeff"):
                    k += 1
                if k < n and cleaned[k] == "|" and cleaned[k : k + 2] not in ("||", "|>"):
                    in_match_expr = True
            prev_tok = "\u03bb"
            p += 1
            continue
        word_r = _read_word_at(cleaned, p)
        if word_r is not None:
            word, p_end = word_r
            if word == "where":
                return p, has_colon
            if word in _HEADER_ABORT_KWS or (word == "lemma" and prev_tok in _LEMMA_BOUNDARY_TOKS):
                return None, False
            if has_colon:
                if word in ("let", "have", "letI", "haveI", "let_fun"):
                    pending_local_assigns += 1
                elif word in ("match", "with", "by"):
                    in_match_expr = True
                elif word == "fun":
                    k = p_end
                    while k < n and (cleaned[k].isspace() or cleaned[k] == "\ufeff"):
                        k += 1
                    if k < n and cleaned[k] == "|" and cleaned[k : k + 2] not in ("||", "|>"):
                        in_match_expr = True
            prev_tok = word
            p = p_end
            continue
        prev_tok = c
        p += 1
    return None, has_colon


def _extract_decl_sigs_from_cleaned_lean(
    cleaned: str, preserved: str | None = None
) -> tuple[dict[str, str], list[str]]:
    """Extract namespace-qualified declaration signatures at delimiter depth 0 (multiline-safe).

    Normalizes declaration kind into two equivalence classes (`"theorem"` for `theorem`/`lemma`,
    `"def"` for `def`/`abbrev`) and preserves string/char literal contents verbatim when
    `preserved` (1:1 offset-matched `strip_strings=False` lexed text) is supplied.
    """
    n, i, depth = len(cleaned), 0, 0
    scopes: list[tuple[str, str | None]] = []
    pending_mods: list[str] = []
    prev_tok = "\n"
    sigs: dict[str, str] = {}
    dups: list[str] = []

    def _read_ident(pos: int) -> tuple[str, int] | None:
        if pos >= n or not _is_id_first(cleaned[pos]):
            return None
        j, parts = pos, []
        while j < n and _is_id_first(cleaned[j]):
            s = j
            j += 1
            while j < n and _is_id_rest(cleaned[j]):
                j += 1
            parts.append(cleaned[s:j])
            if j + 1 < n and cleaned[j] == "." and _is_id_first(cleaned[j + 1]):
                parts.append(".")
                j += 1
                continue
            break
        return "".join(parts), j

    def _skip_ws(pos: int, same_line: bool = False) -> int:
        while pos < n and (
            cleaned[pos] in (" ", "\t", "\r", "\ufeff")
            if same_line
            else (cleaned[pos].isspace() or cleaned[pos] == "\ufeff")
        ):
            pos += 1
        return pos

    while i < n:
        ch = cleaned[i]
        if ch == "«":
            eg = cleaned.find("»", i + 1)
            if eg == -1:
                break
            if depth == 0:
                pending_mods.clear()
                prev_tok = "»"
            i = eg + 1
            continue
        if ch in _OPEN_DELIMS:
            depth, i = depth + 1, i + 1
            continue
        if ch in _CLOSE_DELIMS:
            depth = max(0, depth - 1)
            if depth == 0:
                if ch != "]":
                    pending_mods.clear()
                prev_tok = ch
            i += 1
            continue
        if depth > 0 or (ch != "\n" and (ch.isspace() or ch == "\ufeff")):
            i += 1
            continue
        if ch == "\n":
            prev_tok, i = "\n", i + 1
            continue

        if _is_id_first(ch) and (i == 0 or cleaned[i - 1] not in (".", "`")):
            tok = _read_ident(i)
            if tok is None:
                pending_mods.clear()
                prev_tok, i = ch, i + 1
                continue
            word, j = tok
            if word in ("namespace", "section", "mutual"):
                pending_mods.clear()
                if word == "mutual":
                    scopes.append(("mutual", None))
                    i = j
                else:
                    sc = _read_ident(_skip_ws(j, same_line=(word == "section")))
                    if sc and sc[0] not in _SCOPE_NON_NAME_KWS and _is_valid_lean_ident(sc[0]):
                        scopes.extend((word, p) for p in sc[0].split("."))
                        i = sc[1]
                    else:
                        if word == "section":
                            scopes.append(("section", None))
                        i = j
                prev_tok = word
                continue
            if word == "end":
                pending_mods.clear()
                end_r = _read_ident(_skip_ws(j, same_line=True))
                if end_r and end_r[0] not in _SCOPE_NON_NAME_KWS and _is_valid_lean_ident(end_r[0]):
                    closing = end_r[0].split(".")
                    if len(scopes) >= len(closing) and all(
                        scopes[-len(closing) + idx][0] in ("namespace", "section")
                        and scopes[-len(closing) + idx][1] == closing[idx]
                        for idx in range(len(closing))
                    ):
                        del scopes[-len(closing) :]
                    i = end_r[1]
                else:
                    if scopes:
                        scopes.pop()
                    i = j
                prev_tok = "end"
                continue
            if word in _DECL_MODIFIERS:
                pending_mods.append(word)
                prev_tok, i = word, j
                continue
            if word in ("theorem", "def", "abbrev") or (word == "lemma" and prev_tok in _LEMMA_BOUNDARY_TOKS):
                decl_kind = "theorem" if word in ("theorem", "lemma") else "def"
                is_priv = "private" in pending_mods
                pending_mods.clear()
                name_r = _read_ident(_skip_ws(j))
                if name_r is None:
                    prev_tok, i = word, j
                    continue
                raw_name, name_end = name_r
                valid_b = (
                    name_end == n
                    or cleaned[name_end].isspace()
                    or cleaned[name_end] in (":", "(", "{", "[", "⦃", "<")
                    or cleaned[name_end : name_end + 2] == ".{"
                )
                if valid_b and not is_priv:
                    ns = [nm for k, nm in scopes if k == "namespace" and nm]
                    full_name = (
                        _normalize_decl_name(raw_name)
                        if raw_name.startswith("_root_.")
                        else (f"{'.'.join(ns)}.{raw_name}" if ns else raw_name)
                    )
                    body_pos, has_colon = _scan_decl_header_end(cleaned, name_end)
                    if body_pos is not None and has_colon and _is_valid_lean_ident(full_name):
                        raw_sig = (
                            _normalize_sig_preserving_literals(
                                preserved[name_end:body_pos], cleaned[name_end:body_pos]
                            )
                            if preserved is not None
                            else _normalize_sig(cleaned[name_end:body_pos])
                        )
                        if raw_sig:
                            norm_sig = f"{decl_kind} {raw_sig}"
                            if full_name in sigs:
                                if full_name not in dups:
                                    dups.append(full_name)
                            else:
                                sigs[full_name] = norm_sig
                        prev_tok, i = raw_name, body_pos
                        continue
                prev_tok, i = raw_name, name_end
                continue
            pending_mods.clear()
            prev_tok, i = word, j
            continue

        if ch != "@":
            pending_mods.clear()
        prev_tok, i = ch, i + 1
    return sigs, dups


def _structural_comparator_check(
    challenge_path: Path,
    solution_path: Path,
    repo_dir: Path,
    *,
    excluded_rel_paths: frozenset[str] = frozenset(),
    required_decls: tuple[str, ...] | None = None,
    collect_repo_custom_tokens: Callable[..., frozenset[str]] | None = None,
) -> list[dict[str, Any]]:
    """Fallback deterministic structural signature match between Challenge and Solution files."""
    findings: list[dict[str, Any]] = []
    resolved_repo = repo_dir.resolve()
    for label, target_path in (("Challenge", challenge_path), ("Solution", solution_path)):
        if (
            _has_linked_segment_within(target_path, resolved_repo)
            or not is_within_root(target_path, resolved_repo)
            or not target_path.is_file()
        ):
            try:
                rel_name = target_path.relative_to(resolved_repo).as_posix()
            except ValueError:
                rel_name = target_path.name
            findings.append(
                _err(
                    "symlink_escape",
                    f"{label} file {rel_name!r} resolves outside repository root or is unreadable (fail-closed)",
                    rel_name,
                )
            )
    if findings:
        return findings

    token_collector = collect_repo_custom_tokens or _collect_repo_custom_tokens
    lean_files, _, _ = _walk_repo_lean_entries(resolved_repo)
    safe_raw: list[tuple[str, str]] = []
    for path in lean_files:
        if is_within_root(path, resolved_repo):
            with contextlib.suppress(OSError):
                if path.is_file() and (rel_p := path.relative_to(resolved_repo).as_posix()) not in excluded_rel_paths:
                    safe_raw.append((rel_p, path.read_text(encoding="utf-8-sig", errors="replace")))
    transitive_m = _resolve_transitive_lean_m_files(safe_raw)
    frozen_tokens = token_collector(resolved_repo, raw_by_rel=safe_raw, m_files=transitive_m)

    raw_map = dict(safe_raw)
    chal_rel = challenge_path.resolve(strict=False).relative_to(resolved_repo).as_posix()
    sol_rel = solution_path.resolve(strict=False).relative_to(resolved_repo).as_posix()
    chal_raw = raw_map[chal_rel] if chal_rel in raw_map else challenge_path.read_text(encoding="utf-8-sig", errors="replace")
    sol_raw = raw_map[sol_rel] if sol_rel in raw_map else solution_path.read_text(encoding="utf-8-sig", errors="replace")

    def _lex_pair(src: str, allow_m: bool, *, tokens: frozenset[str], use_local: bool = True) -> tuple[str, str]:
        kw = {"extra_custom_tokens": tokens, "use_local_custom_tokens": use_local, "extra_allow_m": allow_m}
        return lex_lean_source(src, strip_strings=True, **kw).text, lex_lean_source(src, strip_strings=False, **kw).text

    chal_m, sol_m = chal_rel in transitive_m, sol_rel in transitive_m
    chal_clean, chal_pres = _lex_pair(chal_raw, chal_m, tokens=frozen_tokens)
    sol_clean, sol_pres = _lex_pair(sol_raw, sol_m, tokens=frozen_tokens)
    pairs = [(*_extract_decl_sigs_from_cleaned_lean(chal_clean, chal_pres), *_extract_decl_sigs_from_cleaned_lean(sol_clean, sol_pres))]
    if frozen_tokens:
        chal_std, chal_std_pres = _lex_pair(chal_raw, chal_m, tokens=frozenset(), use_local=False)
        sol_std, sol_std_pres = _lex_pair(sol_raw, sol_m, tokens=frozenset(), use_local=False)
        if chal_std != chal_clean or sol_std != sol_clean:
            pairs.append((*_extract_decl_sigs_from_cleaned_lean(chal_std, chal_std_pres), *_extract_decl_sigs_from_cleaned_lean(sol_std, sol_std_pres)))

    seen_dups: set[tuple[str, str]] = set()
    for _, c_dups, _, s_dups in pairs:
        for rel_f, dups in ((chal_rel, c_dups), (sol_rel, s_dups)):
            for dup in dups:
                if (rel_f, dup) not in seen_dups:
                    seen_dups.add((rel_f, dup))
                    findings.append(_err("comparator_duplicate_declaration", f"Duplicate normalized declaration {dup!r} in {rel_f} (fail-closed)", rel_f))
    if findings:
        return findings
    if not any(c_sigs for c_sigs, _, _, _ in pairs):
        return [_err("comparator_no_challenge_declarations", f"Could not extract any Challenge declaration signatures from {chal_rel} for structural comparator fallback (fail-closed)", chal_rel)]

    reported: set[str] = set()
    for c_sigs, _, s_sigs, _ in pairs:
        targets = [_normalize_decl_name(nm) for nm in required_decls] if required_decls is not None else list(c_sigs.keys())
        for name in targets:
            if name in reported:
                continue
            if name not in c_sigs:
                reported.add(name)
                findings.append(_err("comparator_signature_mismatch", f"Declared comparator target {name!r} is missing from {chal_rel}", chal_rel))
            elif name not in s_sigs:
                reported.add(name)
                findings.append(_err("comparator_signature_mismatch", f"Challenge declaration {name!r} is missing from {sol_rel}", sol_rel))
            elif s_sigs[name] != c_sigs[name]:
                reported.add(name)
                findings.append(_err("comparator_signature_mismatch", f"Declaration {name!r} signature in {sol_rel} does not match Challenge specification", sol_rel))
    return findings
