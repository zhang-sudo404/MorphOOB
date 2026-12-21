"""Small path/body/header helpers shared by the repair agent and orchestrator."""

from __future__ import annotations

import copy
import re
from typing import Any
from urllib.parse import quote

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}
SENSITIVE_HEADER_RE = re.compile(r"(token|secret|api[-_]?key|password|passwd|session)", re.I)


def tokenize_path(path: str) -> list[str | int]:
    tokens: list[str | int] = []
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", path or ""):
        if part.startswith("[") and part.endswith("]"):
            tokens.append(int(part[1:-1]))
        else:
            tokens.append(part)
    return tokens


def set_path(obj: Any, path: str, value: Any) -> Any:
    """Set a dotted / [index] path on a JSON-like object, creating containers.

    Returns the (possibly new) root object. When path is empty the value
    replaces the whole object.
    """
    tokens = tokenize_path(path)
    if not tokens:
        return value
    if not isinstance(obj, (dict, list)):
        obj = [] if isinstance(tokens[0], int) else {}
    cur: Any = obj
    for idx, tok in enumerate(tokens):
        last = idx == len(tokens) - 1
        nxt = tokens[idx + 1] if not last else None
        if isinstance(tok, int):
            if not isinstance(cur, list):
                raise TypeError(f"cannot index non-list at token {tok} in {path!r}")
            while len(cur) <= tok:
                cur.append(None)
            if last:
                cur[tok] = value
            else:
                if not isinstance(cur[tok], (dict, list)):
                    cur[tok] = [] if isinstance(nxt, int) else {}
                cur = cur[tok]
        else:
            if not isinstance(cur, dict):
                raise TypeError(f"cannot key non-object at token {tok!r} in {path!r}")
            if last:
                cur[tok] = value
            else:
                if not isinstance(cur.get(tok), (dict, list)):
                    cur[tok] = [] if isinstance(nxt, int) else {}
                cur = cur[tok]
    return obj


def get_path(obj: Any, path: str) -> Any:
    cur = obj
    for tok in tokenize_path(path):
        if isinstance(tok, int):
            if not isinstance(cur, list) or tok >= len(cur):
                return None
            cur = cur[tok]
        else:
            if not isinstance(cur, dict) or tok not in cur:
                return None
            cur = cur[tok]
    return cur


def delete_path(obj: Any, path: str) -> Any:
    tokens = tokenize_path(path)
    if not tokens or not isinstance(obj, (dict, list)):
        return obj
    cur: Any = obj
    for tok in tokens[:-1]:
        if isinstance(tok, int):
            if not isinstance(cur, list) or tok >= len(cur):
                return obj
            cur = cur[tok]
        else:
            if not isinstance(cur, dict) or tok not in cur:
                return obj
            cur = cur[tok]
    last = tokens[-1]
    if isinstance(last, int) and isinstance(cur, list) and last < len(cur):
        cur.pop(last)
    elif isinstance(last, str) and isinstance(cur, dict):
        cur.pop(last, None)
    return obj


def deep_merge(base: Any, patch: Any) -> Any:
    if isinstance(base, dict) and isinstance(patch, dict):
        out = copy.deepcopy(base)
        for k, v in patch.items():
            if k in out:
                out[k] = deep_merge(out[k], v)
            else:
                out[k] = copy.deepcopy(v)
        return out
    return copy.deepcopy(patch)


def truncate(text: Any, limit: int = 4000) -> str:
    if text is None:
        return ""
    s = text if isinstance(text, str) else str(text)
    if len(s) <= limit:
        return s
    return s[:limit] + f"... [truncated {len(s) - limit} chars]"


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if k.lower() in SENSITIVE_HEADERS or SENSITIVE_HEADER_RE.search(k):
            out[k] = "***"
        else:
            out[k] = v
    return out


def _form_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return str(value)


def encode_form(data: Any) -> str:
    pairs: list[tuple[str, str]] = []

    def walk(value: Any, prefix: str) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                walk(v, f"{prefix}.{k}" if prefix else str(k))
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(v, f"{prefix}[{i}]")
        else:
            if prefix:
                pairs.append((prefix, _form_scalar(value)))

    walk(data, "")
    return "&".join(f"{quote(k, safe='._-')}={quote(v, safe='')}" for k, v in pairs)


MULTIPART_FILE_MARKER = "__morphoob_file__"


def _clean_mime_param(value: str) -> str:
    return re.sub(r'[\r\n"\\]+', "_", str(value or "")).strip() or "field"


def encode_multipart(data: Any, boundary: str | None = None) -> tuple[str, str]:
    """Encode a dict into ``multipart/form-data`` returning ``(content_type, body)``.

    Values shaped like ``{"__morphoob_file__": "sample.txt"}`` emit a harmless
    synthetic text/plain file part so hybrid file+URL upload endpoints can be
    exercised without reading local files from disk.
    """
    import secrets

    bnd = boundary or f"----MorphOOB{secrets.token_hex(12)}"
    parts: list[str] = []

    def emit_field(name: str, value: str) -> None:
        safe_name = _clean_mime_param(name)
        parts.append(
            f"--{bnd}\r\n"
            f'Content-Disposition: form-data; name="{safe_name}"\r\n\r\n'
            f"{value}\r\n"
        )

    def emit_file(name: str, filename: str) -> None:
        safe_name = _clean_mime_param(name)
        safe_file = _clean_mime_param(filename or "sample.txt")
        parts.append(
            f"--{bnd}\r\n"
            f'Content-Disposition: form-data; name="{safe_name}"; filename="{safe_file}"\r\n'
            "Content-Type: text/plain\r\n\r\n"
            "morphoob-sample\n\r\n"
        )

    def walk(value: Any, prefix: str) -> None:
        if isinstance(value, dict):
            if (
                prefix
                and list(value.keys()) == [MULTIPART_FILE_MARKER]
                and isinstance(value[MULTIPART_FILE_MARKER], str)
            ):
                emit_file(prefix, value[MULTIPART_FILE_MARKER])
                return
            for k, v in value.items():
                walk(v, f"{prefix}.{k}" if prefix else str(k))
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(v, f"{prefix}[{i}]")
        elif prefix:
            emit_field(prefix, _form_scalar(value))

    walk(data if isinstance(data, dict) else {}, "")
    parts.append(f"--{bnd}--\r\n")
    return f"multipart/form-data; boundary={bnd}", "".join(parts)


def _normalize_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def extract_runtime_vars(payload: Any) -> dict[str, str]:
    """Pick id-like scalar values out of a JSON response for chained calls."""
    found: dict[str, Any] = {}

    def walk(value: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    key = str(k)
                    low = key.lower()
                    if low in {"id", "uuid"} or low.endswith("_id") or bool(re.search(r"[a-z]Id$", key)):
                        found[key] = v
                walk(v, depth + 1)
        elif isinstance(value, list):
            for item in value[:3]:
                walk(item, depth + 1)

    walk(payload)
    out: dict[str, str] = {}
    for k, v in found.items():
        s = str(v)
        if s and len(s) <= 200:
            out[k] = s
            out[_normalize_name(k)] = s
    return out


def resolve_path_value(
    name: str, runtime: dict[str, str], examples: dict[str, str] | None = None
) -> str:
    if name in runtime:
        return str(runtime[name])
    norm = _normalize_name(name)
    if norm in runtime:
        return str(runtime[norm])
    if norm == "id":
        for k, v in runtime.items():
            if _normalize_name(k).endswith("id"):
                return str(v)
    if examples and name in examples:
        return str(examples[name])
    return "1"


def replace_path_params(
    path: str, runtime: dict[str, str], examples: dict[str, str] | None = None
) -> str:
    def repl(match: re.Match[str]) -> str:
        value = resolve_path_value(match.group(1), runtime, examples)
        return quote(value, safe="")

    return re.sub(r"\{([^{}]+)\}", repl, path)


def maybe_json(text: str) -> Any:
    import json

    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return None
