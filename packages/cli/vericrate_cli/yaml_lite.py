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


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "" or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        if val.startswith('"'):
            try:
                return json.loads(val)
            except json.JSONDecodeError:
                return val[1:-1]
        return val[1:-1].replace("''", "'")
    if (val.startswith("[") and val.endswith("]")) or (
        val.startswith("{") and val.endswith("}")
    ):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                if not inner:
                    return []
                return [_parse_scalar(part) for part in _split_flow(inner)]
    if re.fullmatch(r"-?(0|[1-9][0-9]*)", val):
        return int(val)
    if re.fullmatch(r"-?(0|[1-9][0-9]*)\.[0-9]+([eE][+-]?[0-9]+)?", val):
        return float(val)
    return val


def _split_flow(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    depth = 0
    for ch in text:
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _split_key_value(content: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1].isspace():
                key = content[:idx].strip()
                if (key.startswith('"') and key.endswith('"')) or (
                    key.startswith("'") and key.endswith("'")
                ):
                    key = key[1:-1]
                return key, content[idx + 1 :].strip()
    return None


def parse_yaml_lite(text: str) -> Any:
    """Parse a clean YAML subset (mappings, sequences, scalars, block strings)."""
    if text.startswith("\ufeff"):
        text = text[1:]
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    lines: list[tuple[int, str]] = []
    for raw in raw_lines:
        stripped_full = raw.strip()
        if not stripped_full or stripped_full.startswith("#"):
            continue
        if stripped_full in ("---", "..."):
            continue
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((indent, cleaned.lstrip(" ")))

    if not lines:
        return {}

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(lines):
            return None, index
        first_indent, first_content = lines[index]
        if first_content.startswith("- ") or first_content == "-":
            result_list: list[Any] = []
            while index < len(lines):
                indent, content = lines[index]
                if indent < min_indent:
                    break
                if indent != first_indent or not (
                    content.startswith("- ") or content == "-"
                ):
                    break
                item_text = content[2:].strip() if content.startswith("- ") else ""
                index += 1
                if not item_text:
                    if index < len(lines) and lines[index][0] > indent:
                        val, index = parse_block(index, lines[index][0])
                        result_list.append(val)
                    else:
                        result_list.append(None)
                else:
                    kv = _split_key_value(item_text)
                    if kv is not None:
                        k, v_str = kv
                        item_map: dict[str, Any] = {}
                        if v_str in ("|", ">", "|-", ">-"):
                            block_val, index = parse_scalar_block(index, indent + 2, v_str)
                            item_map[k] = block_val
                        elif v_str == "":
                            if index < len(lines) and lines[index][0] > indent:
                                val, index = parse_block(index, lines[index][0])
                                item_map[k] = val
                            else:
                                item_map[k] = None
                        else:
                            item_map[k] = _parse_scalar(v_str)
                        if index < len(lines) and lines[index][0] > indent:
                            extra, index = parse_block(index, lines[index][0])
                            if isinstance(extra, dict):
                                item_map.update(extra)
                        result_list.append(item_map)
                    else:
                        result_list.append(_parse_scalar(item_text))
            return result_list, index

        result_map: dict[str, Any] = {}
        while index < len(lines):
            indent, content = lines[index]
            if indent < min_indent or indent != first_indent:
                break
            if content.startswith("- ") or content == "-":
                break
            kv = _split_key_value(content)
            if kv is None:
                raise ValueError(f"Invalid YAML mapping line: {content!r}")
            k, v_str = kv
            index += 1
            if v_str in ("|", ">", "|-", ">-"):
                block_val, index = parse_scalar_block(index, indent + 1, v_str)
                result_map[k] = block_val
            elif v_str == "":
                if index < len(lines) and lines[index][0] > indent:
                    val, index = parse_block(index, lines[index][0])
                    result_map[k] = val
                else:
                    result_map[k] = None
            else:
                result_map[k] = _parse_scalar(v_str)
        return result_map, index

    def parse_scalar_block(index: int, min_indent: int, style: str) -> tuple[str, int]:
        collected: list[str] = []
        base_indent: int | None = None
        while index < len(lines):
            indent, content = lines[index]
            if indent < min_indent:
                break
            if base_indent is None:
                base_indent = indent
            prefix = " " * max(0, indent - base_indent)
            collected.append(prefix + content)
            index += 1
        joiner = " " if style.startswith(">") else "\n"
        return joiner.join(collected), index

    parsed, _ = parse_block(0, lines[0][0])
    return parsed
