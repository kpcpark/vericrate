"""Minimal zero-dependency YAML subset parser for pack.yaml and formalization.yaml."""

from __future__ import annotations

import json
import re
from typing import Any


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


_YAML_INDICATOR_PREFIXES = frozenset("&*!%@`")


def _strict_json_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate YAML/JSON key: {k!r}")
        out[k] = v
    return out


def _decode_single_quoted(raw: str, *, strict: bool) -> str:
    """Decode a YAML single-quoted scalar, rejecting unclosed or unescaped interior quotes in strict mode."""
    if len(raw) < 2 or not raw.startswith("'") or not raw.endswith("'"):
        if strict:
            raise ValueError(f"Unclosed single-quoted YAML scalar: {raw!r}")
        return raw
    out: list[str] = []
    i = 1
    end = len(raw) - 1
    while i < end:
        ch = raw[i]
        if ch == "'":
            if i + 1 < end and raw[i + 1] == "'":
                out.append("'")
                i += 2
                continue
            if strict:
                raise ValueError(f"Malformed single-quoted YAML scalar with unescaped quote: {raw!r}")
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _decode_quoted_key(raw_key: str, *, strict: bool = False) -> str:
    if raw_key.startswith('"'):
        if len(raw_key) < 2 or not raw_key.endswith('"'):
            if strict:
                raise ValueError(f"Unclosed double-quoted YAML key: {raw_key!r}")
            return raw_key
        try:
            decoded = json.loads(raw_key)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid double-quoted YAML key {raw_key!r}: {exc}") from exc
        if not isinstance(decoded, str):
            raise ValueError(f"Invalid double-quoted YAML key {raw_key!r}")
        return decoded
    if raw_key.startswith("'"):
        if len(raw_key) < 2 or not raw_key.endswith("'"):
            if strict:
                raise ValueError(f"Unclosed single-quoted YAML key: {raw_key!r}")
            return raw_key
        return _decode_single_quoted(raw_key, strict=strict)
    if strict:
        if not raw_key:
            raise ValueError("Empty unquoted YAML key")
        if raw_key == "<<":
            raise ValueError("YAML merge key '<<' is not allowed")
        if "\t" in raw_key or raw_key.startswith("- "):
            raise ValueError(f"Unsupported tab or sequence token in YAML key: {raw_key!r}")
        if raw_key[0] in _YAML_INDICATOR_PREFIXES or raw_key[0] in "[{":
            raise ValueError(f"Unsupported YAML indicator in key: {raw_key!r}")
    return raw_key


def _split_flow_strict(text: str, *, strict: bool) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    stack: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and text[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                stack.append("]" if ch == "[" else "}")
            elif ch in "]}":
                if not stack or stack[-1] != ch:
                    if strict:
                        raise ValueError(f"Unbalanced YAML flow delimiter {ch!r} in {text!r}")
                else:
                    stack.pop()
            elif ch == "," and not stack:
                part = "".join(buf).strip()
                if strict and not part:
                    raise ValueError(f"Empty element in YAML flow collection: {text!r}")
                parts.append(part)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    if strict and (in_single or in_double or escaped or stack):
        raise ValueError(f"Unclosed quote or delimiter in YAML flow collection: {text!r}")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    elif strict and parts and text.rstrip().endswith(","):
        # Standard YAML 1.2 permits a single trailing comma in flow collections (empty elements like `[1, , 2]` fail above).
        pass
    return parts


def _parse_flow_mapping(val: str, *, strict: bool) -> dict[str, Any]:
    inner = val[1:-1].strip()
    if not inner:
        return {}
    entries = _split_flow_strict(inner, strict=strict)
    out: dict[str, Any] = {}
    for entry in entries:
        kv = _split_key_value(entry, strict=strict, allow_tight_quoted_colon=True)
        if kv is None:
            raise ValueError(f"Invalid YAML flow mapping entry: {entry!r}")
        k, v_str = kv
        if strict and k in out:
            raise ValueError(f"Duplicate YAML key: {k!r}")
        out[k] = _parse_scalar(v_str, reject_duplicate_keys=strict)
    return out


def _parse_scalar(raw: str, *, reject_duplicate_keys: bool = False) -> Any:
    val = raw.strip()
    if val == "" or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if val.startswith('"'):
        if len(val) < 2 or not val.endswith('"'):
            if reject_duplicate_keys:
                raise ValueError(f"Unclosed double-quoted YAML scalar: {val!r}")
            return val
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            if reject_duplicate_keys:
                raise ValueError(f"Invalid double-quoted YAML scalar: {val!r}") from exc
            return val[1:-1]
    if val.startswith("'"):
        if len(val) < 2 or not val.endswith("'"):
            if reject_duplicate_keys:
                raise ValueError(f"Unclosed single-quoted YAML scalar: {val!r}")
            return val
        return _decode_single_quoted(val, strict=reject_duplicate_keys)
    if val.startswith("[") or val.startswith("{"):
        expected_close = "]" if val.startswith("[") else "}"
        if not val.endswith(expected_close):
            if reject_duplicate_keys:
                raise ValueError(f"Unclosed YAML flow collection: {val!r}")
            return val
        try:
            if reject_duplicate_keys:
                return json.loads(val, object_pairs_hook=_strict_json_pairs_hook)
            return json.loads(val)
        except json.JSONDecodeError:
            if val.startswith("["):
                inner = val[1:-1].strip()
                if not inner:
                    return []
                items = _split_flow_strict(inner, strict=reject_duplicate_keys)
                if reject_duplicate_keys:
                    for part in items:
                        if (
                            part
                            and not part.startswith(('"', "'", "{", "["))
                            and _split_key_value(part, strict=True) is not None
                        ):
                            raise ValueError(
                                f"Unsupported implicit mapping inside YAML flow sequence: {part!r}"
                            )
                return [
                    _parse_scalar(part, reject_duplicate_keys=reject_duplicate_keys)
                    for part in items
                ]
            if reject_duplicate_keys:
                return _parse_flow_mapping(val, strict=True)
            try:
                return _parse_flow_mapping(val, strict=False)
            except ValueError:
                return val
    if reject_duplicate_keys and val[0] in _YAML_INDICATOR_PREFIXES:
        raise ValueError(f"Unsupported YAML indicator token in scalar: {val!r}")
    if re.fullmatch(r"-?(0|[1-9][0-9]*)", val):
        return int(val)
    if re.fullmatch(r"-?(0|[1-9][0-9]*)\.[0-9]+([eE][+-]?[0-9]+)?", val):
        return float(val)
    return val


def _split_flow(text: str) -> list[str]:
    return _split_flow_strict(text, strict=False)


def _split_key_value(
    content: str, *, strict: bool = False, allow_tight_quoted_colon: bool = False
) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and in_double:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and content[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            raw_prefix = content[:i].strip()
            is_quoted_key = (
                len(raw_prefix) >= 2
                and ((raw_prefix[0] == '"' and raw_prefix[-1] == '"') or (raw_prefix[0] == "'" and raw_prefix[-1] == "'"))
            )
            if (
                i + 1 == n
                or content[i + 1].isspace()
                or (allow_tight_quoted_colon and is_quoted_key)
            ):
                key = _decode_quoted_key(raw_prefix, strict=strict)
                return key, content[i + 1 :].strip()
        i += 1
    return None


_BLOCK_SCALAR_STYLES: frozenset[str] = frozenset({"|", ">", "|-", ">-", "|+", ">+"})


def parse_yaml_lite(text: str, *, reject_duplicate_keys: bool = False) -> Any:
    """Parse a clean YAML subset (mappings, sequences, scalars, block strings)."""
    if text.startswith("\ufeff"):
        text = text[1:]
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    # Each entry: (indent_spaces, cleaned_content, raw_content, has_leading_tab, doc_marker)
    # where doc_marker is "---" or "..." ONLY at column 0 (indent == 0 and no leading tab).
    lines: list[tuple[int, str, str, bool, str | None]] = []
    for raw in raw_lines:
        stripped_full = raw.strip()
        if not stripped_full:
            continue
        ws_len = len(raw) - len(raw.lstrip(" \t"))
        has_leading_tab = "\t" in raw[:ws_len]
        indent = len(raw) - len(raw.lstrip(" "))
        raw_content = raw.lstrip(" ").rstrip()
        if stripped_full.startswith("#"):
            lines.append((indent, "", raw_content, has_leading_tab, None))
            continue
        cleaned = _strip_comment(raw).lstrip(" ")
        doc_marker: str | None = None
        if indent == 0 and not has_leading_tab and cleaned in ("---", "..."):
            doc_marker = cleaned
        lines.append((indent, cleaned, raw_content, has_leading_tab, doc_marker))

    def _skip_comments(idx: int) -> int:
        while idx < len(lines) and not lines[idx][1]:
            idx += 1
        return idx

    def _check_no_tab(idx: int) -> None:
        if lines[idx][3]:
            raise ValueError(f"Tab indentation is not allowed in YAML near: {lines[idx][1]!r}")

    start_idx = _skip_comments(0)
    seen_doc_start = False
    while start_idx < len(lines) and lines[start_idx][4] == "---":
        if reject_duplicate_keys and seen_doc_start:
            raise ValueError("Multiple YAML documents ('---') are not allowed")
        seen_doc_start = True
        start_idx = _skip_comments(start_idx + 1)

    if start_idx >= len(lines):
        return {}
    if lines[start_idx][4] == "...":
        after_end = _skip_comments(start_idx + 1)
        if reject_duplicate_keys and after_end < len(lines):
            raise ValueError(
                f"Unexpected YAML content after document end marker '...': {lines[after_end][1]!r}"
            )
        return {}

    def _is_seq_line(content: str) -> bool:
        if content.startswith("-\t"):
            if reject_duplicate_keys:
                raise ValueError(f"Tab after YAML sequence indicator '-' is not allowed near: {content!r}")
            return True
        return content.startswith("- ") or content == "-"

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        index = _skip_comments(index)
        if index >= len(lines) or lines[index][4] is not None:
            return None, index
        _check_no_tab(index)
        first_indent, first_content, _, _, _ = lines[index]
        if _is_seq_line(first_content):
            result_list: list[Any] = []
            while True:
                index = _skip_comments(index)
                if index >= len(lines) or lines[index][4] is not None:
                    break
                _check_no_tab(index)
                indent, content, _, _, _ = lines[index]
                if indent < min_indent:
                    break
                if indent != first_indent or not _is_seq_line(content):
                    break
                after_dash = content[1:]
                ws_after_dash = len(after_dash) - len(after_dash.lstrip(" "))
                item_key_indent = indent + 1 + max(1, ws_after_dash)
                item_text = after_dash.strip()
                index += 1
                if not item_text:
                    next_i = _skip_comments(index)
                    if next_i < len(lines) and lines[next_i][4] is None and lines[next_i][0] > indent:
                        _check_no_tab(next_i)
                        val, index = parse_block(next_i, lines[next_i][0])
                        result_list.append(val)
                    else:
                        result_list.append(None)
                elif item_text.startswith("{") or item_text.startswith("["):
                    result_list.append(
                        _parse_scalar(item_text, reject_duplicate_keys=reject_duplicate_keys)
                    )
                    next_i = _skip_comments(index)
                    if (
                        reject_duplicate_keys
                        and next_i < len(lines)
                        and lines[next_i][4] is None
                        and lines[next_i][0] > indent
                    ):
                        raise ValueError(
                            f"Misaligned YAML indentation after flow collection item near: {lines[next_i][1]!r}"
                        )
                else:
                    kv = _split_key_value(item_text, strict=reject_duplicate_keys)
                    if kv is not None:
                        k, v_str = kv
                        item_map: dict[str, Any] = {}
                        if v_str in _BLOCK_SCALAR_STYLES:
                            block_val, index = parse_scalar_block(index, item_key_indent + 1, v_str)
                            item_map[k] = block_val
                        elif v_str == "":
                            next_i = _skip_comments(index)
                            if next_i < len(lines) and lines[next_i][4] is None and (
                                lines[next_i][0] > item_key_indent
                                or (lines[next_i][0] == item_key_indent and _is_seq_line(lines[next_i][1]))
                            ):
                                _check_no_tab(next_i)
                                val, index = parse_block(next_i, lines[next_i][0])
                                item_map[k] = val
                            else:
                                item_map[k] = None
                        else:
                            item_map[k] = _parse_scalar(
                                v_str, reject_duplicate_keys=reject_duplicate_keys
                            )
                        next_i = _skip_comments(index)
                        if next_i < len(lines) and lines[next_i][4] is None:
                            if lines[next_i][0] == item_key_indent and not _is_seq_line(lines[next_i][1]):
                                _check_no_tab(next_i)
                                extra, index = parse_block(next_i, item_key_indent)
                                if isinstance(extra, dict):
                                    if reject_duplicate_keys:
                                        for ek in extra:
                                            if ek in item_map:
                                                raise ValueError(f"Duplicate YAML key: {ek!r}")
                                    item_map.update(extra)
                                elif reject_duplicate_keys:
                                    raise ValueError("Invalid nested non-mapping block inside YAML sequence item")
                            elif reject_duplicate_keys and lines[next_i][0] > indent:
                                raise ValueError(
                                    f"Misaligned YAML indentation inside sequence item near: {lines[next_i][1]!r}"
                                )
                        result_list.append(item_map)
                    else:
                        result_list.append(
                            _parse_scalar(item_text, reject_duplicate_keys=reject_duplicate_keys)
                        )
            return result_list, index

        result_map: dict[str, Any] = {}
        while True:
            index = _skip_comments(index)
            if index >= len(lines) or lines[index][4] is not None:
                break
            _check_no_tab(index)
            indent, content, _, _, _ = lines[index]
            if indent < min_indent or indent != first_indent:
                break
            if _is_seq_line(content):
                break
            kv = _split_key_value(content, strict=reject_duplicate_keys)
            if kv is None:
                raise ValueError(f"Invalid YAML mapping line: {content!r}")
            k, v_str = kv
            if reject_duplicate_keys and k in result_map:
                raise ValueError(f"Duplicate YAML key: {k!r}")
            index += 1
            if v_str in _BLOCK_SCALAR_STYLES:
                block_val, index = parse_scalar_block(index, indent + 1, v_str)
                result_map[k] = block_val
            elif v_str == "":
                next_i = _skip_comments(index)
                if next_i < len(lines) and lines[next_i][4] is None and (
                    lines[next_i][0] > indent
                    or (lines[next_i][0] == indent and _is_seq_line(lines[next_i][1]))
                ):
                    _check_no_tab(next_i)
                    val, index = parse_block(next_i, lines[next_i][0])
                    result_map[k] = val
                else:
                    result_map[k] = None
            else:
                result_map[k] = _parse_scalar(
                    v_str, reject_duplicate_keys=reject_duplicate_keys
                )
        return result_map, index

    def parse_scalar_block(index: int, min_indent: int, style: str) -> tuple[str, int]:
        collected: list[str] = []
        base_indent: int | None = None
        while index < len(lines):
            indent, _, raw_content, _, doc_marker = lines[index]
            if doc_marker is not None or indent < min_indent:
                break
            if base_indent is None:
                base_indent = indent
            prefix = " " * max(0, indent - base_indent)
            collected.append(prefix + raw_content)
            index += 1
        joiner = " " if style.startswith(">") else "\n"
        return joiner.join(collected), index

    parsed, next_index = parse_block(start_idx, lines[start_idx][0])
    next_index = _skip_comments(next_index)
    if next_index < len(lines):
        if lines[next_index][4] == "...":
            after_end = _skip_comments(next_index + 1)
            if reject_duplicate_keys and after_end < len(lines):
                raise ValueError(
                    f"Unexpected YAML content after document end marker '...': {lines[after_end][1]!r}"
                )
        elif lines[next_index][4] == "---":
            if reject_duplicate_keys:
                raise ValueError("Multiple YAML documents ('---') are not allowed")
        elif reject_duplicate_keys:
            raise ValueError(
                f"Unexpected trailing YAML indentation/content near: {lines[next_index][1]!r}"
            )
    return parsed
