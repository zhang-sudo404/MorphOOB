"""OpenAPI / Swagger / HAR parsing into a compact endpoint model."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

import yaml

from .models import ApiEndpoint, ParamSpec

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
SKIP_REPLAY_HEADERS = {
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "accept-encoding",
    "keep-alive",
    "upgrade",
    "proxy-connection",
    "te",
    "trailer",
}
URL_NAME_TOKENS = {
    "url",
    "uri",
    "link",
    "href",
    "src",
    "endpoint",
    "callback",
    "webhook",
    "avatar",
    "image",
    "img",
    "icon",
    "logo",
    "thumbnail",
    "thumb",
    "cover",
    "feed",
    "rss",
    "import",
    "fetch",
    "remote",
    "destination",
    "target",
    "proxy",
    "preview",
    "embed",
    "oembed",
    "attachment",
    "media",
    "domain",
    "picture",
    "photo",
    "banner",
    "poster",
}


@dataclass
class SpecBundle:
    endpoints: list[ApiEndpoint]
    api_base: str
    source: str
    kind: str  # "openapi" | "har"
    warnings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# JSON pointer / schema helpers
# ---------------------------------------------------------------------------


def _pointer(root: Any, ref: str) -> Any:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {}
    cur = root
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return {}
        else:
            return {}
    return cur


def _deref(root: Any, obj: Any, limit: int = 8) -> Any:
    seen = 0
    while isinstance(obj, dict) and "$ref" in obj and seen < limit:
        obj = _pointer(root, str(obj["$ref"]))
        seen += 1
    return obj


def _resolve_schema(root: Any, schema: Any, depth: int = 0) -> dict[str, Any]:
    """Resolve $ref / allOf / oneOf into a plain schema dict."""
    if depth > 8 or not isinstance(schema, dict):
        return {}
    resolved = _deref(root, schema)
    if not isinstance(resolved, dict):
        return {}
    out: dict[str, Any] = dict(resolved)
    if "allOf" in out and isinstance(out["allOf"], list):
        merged: dict[str, Any] = {}
        props: dict[str, Any] = {}
        required: list[str] = []
        for sub in out["allOf"]:
            s = _resolve_schema(root, sub, depth + 1)
            for k, v in s.items():
                if k == "properties" and isinstance(v, dict):
                    props.update(v)
                elif k == "required" and isinstance(v, list):
                    required.extend(str(x) for x in v)
                elif k not in ("required", "properties"):
                    merged.setdefault(k, v)
        for k, v in out.items():
            if k == "allOf":
                continue
            if k == "properties" and isinstance(v, dict):
                props.update(v)
            elif k == "required" and isinstance(v, list):
                required.extend(str(x) for x in v)
            else:
                merged[k] = v
        if props:
            merged["properties"] = props
            merged.setdefault("type", "object")
        if required:
            merged["required"] = sorted(set(required))
        out = merged
    for combiner in ("oneOf", "anyOf"):
        variants = out.get(combiner)
        if isinstance(variants, list) and variants and "type" not in out and "properties" not in out:
            first = _resolve_schema(root, variants[0], depth + 1)
            for k, v in first.items():
                out.setdefault(k, v)
    return out


def _schema_type(schema: dict[str, Any]) -> str | None:
    t = schema.get("type")
    if isinstance(t, list):
        for item in t:
            if item != "null":
                return str(item)
        return None
    if isinstance(t, str):
        return t
    if "properties" in schema:
        return "object"
    if "items" in schema:
        return "array"
    return None


def _split_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if t]


def _looks_urlish_name(name: str) -> bool:
    tokens = set(_split_tokens(name))
    return bool(tokens & URL_NAME_TOKENS) or "url" in name.lower() or "webhook" in name.lower()


def placeholder_for(name: str, schema: dict[str, Any]) -> Any:
    """Produce a harmless placeholder value that satisfies common schemas."""
    if not isinstance(schema, dict):
        return "test"
    for key in ("example", "default"):
        if key in schema and schema[key] is not None:
            return schema[key]
    examples = schema.get("examples")
    if isinstance(examples, list) and examples:
        return examples[0]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]

    typ = _schema_type(schema)
    fmt = schema.get("format")
    leaf = re.split(r"[.\[\]]+", name)[-1].lower() if name else ""
    leaf = leaf or name.lower()

    if typ == "object" or (typ is None and "properties" in schema):
        return {}
    if typ == "array":
        return []
    if typ == "boolean":
        return True
    if typ == "integer":
        return 1
    if typ == "number":
        return 1.0
    if typ in (None,) and not schema:
        return "test"

    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if fmt == "date":
        return "2026-01-01"
    if fmt == "date-time":
        return "2026-01-01T00:00:00Z"
    if fmt == "email" or "email" in leaf:
        return "test@example.com"
    if fmt in ("uri", "url"):
        return "https://example.com/"
    if fmt == "ipv4":
        return "203.0.113.10"
    if _looks_urlish_name(leaf):
        return "https://example.com/"
    if re.search(r"https?://|链接|地址|\burl\b", str(schema.get("description") or ""), re.I):
        return "https://example.com/"
    if leaf in {"event_type", "event", "event_name", "type", "action", "kind"}:
        return "test"
    if leaf in {"name", "title", "subject"}:
        return "morphoob-test"
    return "test"


def build_skeleton(root: Any, schema: Any, depth: int = 0, name: str = "") -> Any:
    schema = _resolve_schema(root, schema, depth)
    if not schema or depth > 6:
        return None
    if "example" in schema and schema["example"] is not None:
        return schema["example"]
    if "default" in schema and schema["default"] is not None:
        return schema["default"]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    typ = _schema_type(schema)
    if typ == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        result: dict[str, Any] = {}
        count = 0
        for prop_name, prop_schema in props.items():
            if count >= 60:
                break
            prop = _resolve_schema(root, prop_schema, depth + 1)
            result[prop_name] = build_skeleton(root, prop, depth + 1, name=str(prop_name))
            count += 1
        return result
    if typ == "array":
        return []
    return placeholder_for(name, schema)


def flatten_schema(
    root: Any,
    schema: Any,
    prefix: str,
    location: str,
    out: list[ParamSpec],
    required: bool = False,
    depth: int = 0,
) -> None:
    schema = _resolve_schema(root, schema, depth)
    if not schema or depth > 6:
        return
    typ = _schema_type(schema)
    if typ == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        required_names = set(str(x) for x in (schema.get("required") or []))
        for prop_name, prop_schema in props.items():
            sub = _resolve_schema(root, prop_schema, depth + 1)
            path = f"{prefix}.{prop_name}" if prefix else prop_name
            flatten_schema(
                root,
                sub,
                path,
                location,
                out,
                required=prop_name in required_names,
                depth=depth + 1,
            )
        return
    if typ == "array":
        items = _resolve_schema(root, schema.get("items") or {}, depth + 1)
        item_typ = _schema_type(items)
        if items and (item_typ == "object" or "properties" in items):
            flatten_schema(
                root,
                items,
                f"{prefix}[0]" if prefix else "[0]",
                location,
                out,
                required=False,
                depth=depth + 1,
            )
        elif prefix:
            out.append(_leaf_param(prefix, schema, location, required))
        return
    if prefix:
        out.append(_leaf_param(prefix, schema, location, required))


def _leaf_param(path: str, schema: dict[str, Any], location: str, required: bool) -> ParamSpec:
    leaf = re.split(r"[.\[\]]+", path)[-1]
    leaf = leaf or path
    return ParamSpec(
        name=leaf,
        location=location,  # type: ignore[arg-type]
        path=path,
        required=required,
        type=_schema_type(schema),
        format=schema.get("format"),
        description=str(schema.get("description") or ""),
        default=schema.get("default"),
        example=schema.get("example"),
        enum=list(schema.get("enum") or []),
    )


def flatten_value(value: Any, prefix: str, location: str, out: list[ParamSpec], depth: int = 0) -> None:
    """Flatten concrete JSON/form values into ParamSpec leaves (used for HAR)."""
    if depth > 6:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            flatten_value(v, f"{prefix}.{k}" if prefix else str(k), location, out, depth + 1)
    elif isinstance(value, list):
        if value:
            flatten_value(value[0], f"{prefix}[0]" if prefix else "[0]", location, out, depth + 1)
    elif prefix:
        leaf = re.split(r"[.\[\]]+", prefix)[-1] or prefix
        out.append(
            ParamSpec(
                name=leaf,
                location=location,  # type: ignore[arg-type]
                path=prefix,
                example=value,
            )
        )


# ---------------------------------------------------------------------------
# OpenAPI / Swagger
# ---------------------------------------------------------------------------


def _param_value(p: ParamSpec) -> str | None:
    if p.example is not None:
        return str(p.example)
    if p.default is not None:
        return str(p.default)
    if p.enum:
        return str(p.enum[0])
    if p.required:
        value = placeholder_for(p.name, {"type": p.type, "format": p.format})
        return "" if value is None else str(value)
    return None


def _choose_media(content: dict[str, Any]) -> str | None:
    names = list(content.keys())
    for name in names:
        low = name.split(";")[0].strip().lower()
        if low == "application/json" or low.endswith("+json"):
            return name
    for name in names:
        if "x-www-form-urlencoded" in name.lower():
            return name
    for name in names:
        if "multipart/form-data" not in name.lower():
            return name
    return names[0] if names else None


def _param_from_openapi(root: Any, raw: dict[str, Any], location_override: str | None = None) -> ParamSpec:
    p = _deref(root, raw)
    loc = location_override or str(p.get("in") or "query")
    schema_raw = p.get("schema")
    if not isinstance(schema_raw, dict):
        schema_raw = {
            k: p[k]
            for k in ("type", "format", "items", "enum", "default", "example", "description")
            if k in p
        }
    schema = _resolve_schema(root, schema_raw)
    example = p.get("example", schema.get("example"))
    return ParamSpec(
        name=str(p.get("name") or ""),
        location=loc,  # type: ignore[arg-type]
        path=str(p.get("name") or ""),
        required=bool(p.get("required", False)),
        type=_schema_type(schema),
        format=schema.get("format"),
        description=str(p.get("description") or schema.get("description") or ""),
        default=p.get("default", schema.get("default")),
        example=example,
        enum=list(schema.get("enum") or p.get("enum") or []),
    )


def parse_openapi(doc: dict[str, Any], base_url: str | None = None) -> SpecBundle:
    root = doc
    warnings: list[str] = []
    servers = doc.get("servers") or []
    server_url = ""
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        server_url = str(servers[0].get("url") or "")
        for var_name, var_spec in (servers[0].get("variables") or {}).items():
            if isinstance(var_spec, dict) and "default" in var_spec:
                server_url = server_url.replace("{" + var_name + "}", str(var_spec["default"]))
    if not server_url and doc.get("swagger"):
        host = doc.get("host")
        schemes = doc.get("schemes") or ["https"]
        base_path = str(doc.get("basePath") or "")
        if host:
            server_url = f"{schemes[0]}://{host}{base_path}"
        elif base_path.startswith("/"):
            server_url = base_path
    if base_url:
        base_clean = base_url.rstrip("/")
        if server_url.startswith("/"):
            api_base = base_clean + server_url.rstrip("/")
        else:
            api_base = base_clean
    else:
        api_base = server_url.rstrip("/")

    endpoints: list[ApiEndpoint] = []
    paths = doc.get("paths") or {}
    for path, raw_item in paths.items():
        item = _deref(root, raw_item)
        if not isinstance(item, dict):
            continue
        common_params = list(item.get("parameters") or [])
        for method in HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            op_id = str(op.get("operationId") or "")
            endpoint_id = f"{method.upper()} {path}"
            raw_params: list[Any] = common_params + list(op.get("parameters") or [])
            merged: dict[tuple[str, str], dict[str, Any]] = {}
            for raw in raw_params:
                p = _deref(root, raw)
                if isinstance(p, dict):
                    merged[(str(p.get("name") or ""), str(p.get("in") or ""))] = p

            params: list[ParamSpec] = []
            body_params: list[ParamSpec] = []
            body_skeleton: Any = None
            content_type: str | None = None

            for (_, loc), p in merged.items():
                if loc in ("body", "formData"):
                    continue
                ps = _param_from_openapi(root, p)
                if ps.location in ("query", "path", "header", "cookie"):
                    params.append(ps)

            rb = _deref(root, op.get("requestBody")) if op.get("requestBody") is not None else None
            if isinstance(rb, dict):
                content = rb.get("content") or {}
                chosen = _choose_media(content if isinstance(content, dict) else {})
                if chosen:
                    media = _deref(root, content.get(chosen)) or {}
                    if not isinstance(media, dict):
                        media = {}
                    schema = _resolve_schema(root, media.get("schema") or {})
                    mt = chosen.split(";")[0].strip().lower()
                    content_type = chosen
                    if mt == "application/json" or mt.endswith("+json"):
                        body_skeleton = build_skeleton(root, schema)
                        if body_skeleton is None and "example" in media:
                            body_skeleton = media.get("example")
                        flatten_schema(root, schema, "", "body_json", body_params)
                    elif "x-www-form-urlencoded" in mt:
                        body_skeleton = build_skeleton(root, schema) or {}
                        flatten_schema(root, schema, "", "body_form", body_params)
                    elif "multipart/form-data" in mt:
                        content_type = "multipart/form-data"
                        mp_skeleton: dict[str, Any] = {}
                        props = schema.get("properties") if isinstance(schema, dict) else None
                        req_set = {str(x) for x in (schema.get("required") or [])} if isinstance(schema, dict) else set()
                        if isinstance(props, dict):
                            for prop_name, prop_raw in props.items():
                                prop_schema = _resolve_schema(root, prop_raw)
                                fmt = str(prop_schema.get("format") or "").lower()
                                typ = _schema_type(prop_schema)
                                if typ == "string" and fmt in {"binary", "byte"}:
                                    mp_skeleton[str(prop_name)] = {"__morphoob_file__": f"{prop_name}.txt"}
                                    continue
                                mp_skeleton[str(prop_name)] = placeholder_for(str(prop_name), prop_schema)
                                flatten_schema(
                                    root,
                                    prop_schema,
                                    str(prop_name),
                                    "body_form",
                                    body_params,
                                    required=prop_name in req_set,
                                )
                        body_skeleton = mp_skeleton
                    else:
                        # unsupported binary-only request body
                        content_type = None

            if doc.get("swagger"):
                consumes = op.get("consumes") or doc.get("consumes") or []
                consumes_low = [str(c).lower() for c in consumes]
                has_file_param = any(str(p.get("type") or "").lower() == "file" for p in merged.values())
                is_multipart = has_file_param or (bool(consumes_low) and all("multipart" in c for c in consumes_low))
                for p in merged.values():
                    loc = str(p.get("in") or "")
                    if loc == "body":
                        schema = _resolve_schema(root, p.get("schema") or {})
                        content_type = (
                            next((c for c in consumes if "json" in str(c).lower()), None)
                            or next(iter(consumes), None)
                            or "application/json"
                        )
                        body_skeleton = build_skeleton(root, schema)
                        flatten_schema(root, schema, "", "body_json", body_params)
                    elif loc == "formData":
                        if body_skeleton is None:
                            body_skeleton = {}
                        if str(p.get("type") or "").lower() == "file":
                            fname = str(p.get("name") or "file")
                            if isinstance(body_skeleton, dict) and fname:
                                body_skeleton[fname] = {"__morphoob_file__": f"{fname}.txt"}
                            content_type = "multipart/form-data"
                            continue
                        ps = _param_from_openapi(root, p, location_override="body_form")
                        body_params.append(ps)
                        if isinstance(body_skeleton, dict) and ps.name:
                            body_skeleton[ps.name] = placeholder_for(
                                ps.name, {"type": ps.type, "format": ps.format}
                            )
                        if is_multipart:
                            content_type = "multipart/form-data"
                        else:
                            content_type = content_type or next(
                                (c for c in consumes if "urlencoded" in str(c).lower()), None
                            ) or "application/x-www-form-urlencoded"

            params.extend(body_params)
            query_example: dict[str, str] = {}
            headers_example: dict[str, str] = {}
            for ps in params:
                if ps.location == "query":
                    value = _param_value(ps)
                    if value is not None:
                        query_example[ps.name] = value
                elif ps.location == "header" and not _looks_urlish_name(ps.name):
                    value = _param_value(ps)
                    if value is not None:
                        headers_example[ps.name] = value

            tags = [str(t) for t in (op.get("tags") or [])]
            endpoints.append(
                ApiEndpoint(
                    id=endpoint_id,
                    method=method.upper(),
                    path=path,
                    operation_id=op_id,
                    summary=str(op.get("summary") or ""),
                    description=str(op.get("description") or ""),
                    parameters=params,
                    request_content_type=content_type,
                    body_skeleton=body_skeleton,
                    query_example=query_example,
                    headers_example=headers_example,
                    tags=tags,
                )
            )
    endpoints.sort(key=lambda e: (e.path, HTTP_METHODS.index(e.method.lower()) if e.method.lower() in HTTP_METHODS else 99))
    return SpecBundle(endpoints=endpoints, api_base=api_base, source="<inline>", kind="openapi", warnings=warnings)


# ---------------------------------------------------------------------------
# HAR
# ---------------------------------------------------------------------------


def parse_har(doc: dict[str, Any], base_url: str | None = None) -> SpecBundle:
    log = doc.get("log") or {}
    entries = log.get("entries") or []
    warnings: list[str] = []
    endpoints: list[ApiEndpoint] = []
    seen_ids: set[str] = set()
    first_origin = ""
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        if not isinstance(req, dict):
            continue
        raw_url = str(req.get("url") or "")
        if not raw_url:
            continue
        parts = urlsplit(raw_url)
        if not first_origin and parts.netloc:
            first_origin = f"{parts.scheme}://{parts.netloc}"
        method = str(req.get("method") or "GET").upper()
        path = parts.path or "/"
        endpoint_id = f"{method} {path}"
        if endpoint_id in seen_ids:
            continue
        seen_ids.add(endpoint_id)

        if base_url:
            bp = urlsplit(base_url)
            new_url = urlunsplit((bp.scheme, bp.netloc, path, parts.query, ""))
        else:
            new_url = urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))

        headers: dict[str, str] = {}
        raw_headers = req.get("headers") or []
        if isinstance(raw_headers, list):
            for h in raw_headers:
                if not isinstance(h, dict):
                    continue
                name = str(h.get("name") or "")
                value = str(h.get("value") or "")
                if not name or name.startswith(":") or name.lower() in SKIP_REPLAY_HEADERS:
                    continue
                headers[name] = value

        query_pairs: list[tuple[str, str]] = []
        raw_qs = req.get("queryString") or []
        if isinstance(raw_qs, list) and raw_qs:
            for q in raw_qs:
                if isinstance(q, dict) and q.get("name") is not None:
                    query_pairs.append((str(q.get("name")), str(q.get("value") or "")))
        elif parts.query:
            query_pairs = parse_qsl(parts.query, keep_blank_values=True)
        query_example = {k: v for k, v in query_pairs}

        params: list[ParamSpec] = []
        for k, v in query_example.items():
            params.append(ParamSpec(name=k, location="query", path=k, example=v))
        for name, value in headers.items():
            example = value if _looks_urlish_name(name) and len(value) <= 300 else None
            params.append(ParamSpec(name=name, location="header", path=name, example=example))

        post = req.get("postData") or {}
        content_type: str | None = None
        body_skeleton: Any = None
        raw_body: str | None = None
        if isinstance(post, dict) and post:
            mime = str(post.get("mimeType") or "").split(";")[0].strip().lower()
            text = str(post.get("text") or "")
            is_unsupported_mime = "multipart" in mime or "octet-stream" in mime
            if not is_unsupported_mime and not text and isinstance(post.get("params"), list):
                text = "&".join(
                    f"{quote(str(p.get('name')), safe='._-')}={quote(str(p.get('value', '')), safe='')}"
                    for p in post["params"]
                    if isinstance(p, dict) and p.get("name")
                )
                mime = mime or "application/x-www-form-urlencoded"
            if is_unsupported_mime:
                raw_body = text or None
            elif text:
                parsed_json = None
                if "json" in mime or text.lstrip().startswith(("{", "[")):
                    try:
                        parsed_json = json.loads(text)
                    except json.JSONDecodeError:
                        parsed_json = None
                if parsed_json is not None:
                    body_skeleton = parsed_json
                    content_type = mime or "application/json"
                    flatten_value(parsed_json, "", "body_json", params)
                elif mime == "application/x-www-form-urlencoded" or (
                    mime in {"", "text/plain"} and "=" in text and not text.lstrip().startswith(("<", "{", "["))
                ):
                    form = dict(parse_qsl(text, keep_blank_values=True))
                    body_skeleton = form
                    content_type = mime or "application/x-www-form-urlencoded"
                    flatten_value(form, "", "body_form", params)
                    # If parsing produced no '=' pairs this is raw text, keep it.
                    if not form:
                        body_skeleton = None
                        content_type = None
                        raw_body = text
                else:
                    raw_body = text

        headers_example = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        endpoints.append(
            ApiEndpoint(
                id=endpoint_id,
                method=method,
                path=path,
                full_url=new_url,
                operation_id="",
                summary="",
                description="",
                parameters=params,
                request_content_type=content_type,
                body_skeleton=body_skeleton,
                query_example=query_example,
                headers_example=headers_example,
                raw_body=raw_body,
            )
        )
    api_base = (base_url or first_origin or "").rstrip("/")
    return SpecBundle(endpoints=endpoints, api_base=api_base, source="<inline>", kind="har", warnings=warnings)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def load_spec(
    *,
    path: str | Path | None = None,
    text: str | None = None,
    base_url: str | None = None,
    source_name: str | None = None,
) -> SpecBundle:
    if text is None:
        if path is None:
            raise ValueError("either spec path or text is required")
        file_path = Path(path)
        text = file_path.read_text(encoding="utf-8")
        source_name = source_name or str(file_path)
    source = source_name or "<inline>"
    doc: Any = None
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"spec is neither valid JSON nor YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError("spec root must be an object")
    if "openapi" in doc or "swagger" in doc:
        bundle = parse_openapi(doc, base_url)
    elif isinstance(doc.get("log"), dict) and "entries" in doc["log"]:
        bundle = parse_har(doc, base_url)
    else:
        raise ValueError("unrecognized spec format (expected OpenAPI, Swagger or HAR)")
    bundle.source = source
    return bundle
