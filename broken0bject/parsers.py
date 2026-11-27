"""Spec parsers: OpenAPI 3, Burp Suite XML, HAR.

All three return the same thing: a list of Endpoint objects with
placeholders already filled with deterministic sample IDs, so the
replay engine fires the *same* object ID as A and as B.
Only the auth token is swapped between the two replays.
"""
from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

import yaml

from .models import Endpoint

OBJECT_ID_NAMES = {
    "id", "userid", "user_id", "ownerid", "owner_id", "orderid", "order_id",
    "invoice", "invoiceid", "invoice_id", "accountid", "account_id",
    "customerid", "customer_id", "profileid", "profile_id", "documentid",
    "document_id", "fileid", "file_id", "ticketid", "ticket_id",
    "basketid", "basket_id", "cartid", "cart_id",
}


def sample_value(name: str) -> str:
    """Deterministic sample ID for a parameter name."""
    lower = name.lower()
    if "order" in lower or "basket" in lower or "cart" in lower:
        return "101"
    if "invoice" in lower:
        return "INV-101"
    if "product" in lower:
        return "1"
    return "1"


def is_object_id_param(name: str) -> bool:
    lower = name.lower().strip("{}")
    return lower in OBJECT_ID_NAMES or lower.endswith("id") or lower.endswith("_id")


def _fill_path(path: str) -> tuple[str, bool]:
    """Replace {placeholders} with sample values; report if any was an object ID."""
    has_object_id = False

    def repl(match: re.Match) -> str:
        nonlocal has_object_id
        name = match.group(1)
        if is_object_id_param(name):
            has_object_id = True
        return sample_value(name)

    return re.sub(r"\{([^}]+)\}", repl, path), has_object_id


def _sample_value_for_schema(prop_schema, name: str):
    """Deterministic test value for one OpenAPI schema property.

    Clearly a test value, never a real credential or real data.
    Prefers an explicit example or enum value when the schema gives
    one; otherwise picks by type.
    """
    if isinstance(prop_schema, dict):
        if prop_schema.get("example") is not None:
            return prop_schema["example"]
        enum = prop_schema.get("enum")
        if isinstance(enum, list) and enum:
            return enum[0]
        prop_type = prop_schema.get("type", "string")
        if prop_type == "integer":
            return 1
        if prop_type == "number":
            return 1.0
        if prop_type == "boolean":
            return True
        if prop_type == "array":
            items = prop_schema.get("items") or {}
            return [_sample_value_for_schema(items, name)]
        if prop_type == "object":
            props = prop_schema.get("properties") or {}
            return {
                key: _sample_value_for_schema(sub, key)
                for key, sub in props.items()
            }
    return "broken0bject-test"


def _body_from_schema(schema) -> dict | None:
    """Build a test body from an OpenAPI object schema, or None.

    Only plain object schemas with properties are supported; $ref
    schemas are left alone (the caller then sends no body, and the
    replay is classified REVIEW — the spec needs an example).
    """
    if not isinstance(schema, dict):
        return None
    props = schema.get("properties")
    if not isinstance(props, dict) or not props:
        return None
    return {
        name: _sample_value_for_schema(prop_schema, name)
        for name, prop_schema in props.items()
    }


# ---------------------------------------------------------------- OpenAPI

def parse_openapi(path: Path) -> list[Endpoint]:
    text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or "paths" not in data:
        raise ValueError(f"{path} does not look like an OpenAPI spec (no 'paths').")

    endpoints: list[Endpoint] = []
    for raw_path, path_item in (data.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete", "head", "options"}:
                continue
            if not isinstance(operation, dict):
                continue
            filled_path, path_has_id = _fill_path(raw_path)
            query: dict[str, str] = {}
            query_has_id = False
            for param in operation.get("parameters", []) or []:
                if not isinstance(param, dict):
                    continue
                name = str(param.get("name", ""))
                location = param.get("in", "")
                if location == "query":
                    query[name] = sample_value(name)
                    if is_object_id_param(name):
                        query_has_id = True
                elif location == "path":
                    # Already filled via _fill_path; nothing extra to do.
                    pass
            body = None
            request_body = operation.get("requestBody") or {}
            content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
            json_content = content.get("application/json", {}) if isinstance(content, dict) else {}
            if isinstance(json_content, dict) and json_content.get("example") is not None:
                body = json_content["example"]
            elif isinstance(json_content, dict):
                # No example: build a deterministic test body from the
                # schema, so POST/PUT/PATCH endpoints can still be
                # replayed in Phase 2 instead of firing with no body.
                body = _body_from_schema(json_content.get("schema"))
            is_public = bool(
                operation.get("x-broken0bject-public") or operation.get("x-public")
                or path_item.get("x-broken0bject-public")
            )
            endpoints.append(Endpoint(
                method=method,
                path=filled_path,
                query=query,
                headers={"Accept": "application/json"},
                body=body,
                source=f"openapi:{raw_path} {method.upper()}",
                has_object_id=path_has_id or query_has_id,
                is_public=is_public,
                operation_id=operation.get("operationId"),
            ))
    return endpoints


# ---------------------------------------------------------------- Burp XML

def _parse_burp_request(raw: bytes) -> tuple[str, str, dict[str, str], dict[str, str], str]:
    """Parse a raw HTTP request (from Burp <request> base64) into parts."""
    text = raw.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    if not body and "\n\n" in text:
        head, _, body = text.partition("\n\n")
    lines = head.splitlines()
    method, path = "GET", "/"
    if lines:
        parts = lines[0].split()
        if len(parts) >= 2:
            method, path = parts[0], parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()
    parsed = urlparse(path)
    query = dict(parse_qsl(parsed.query))
    clean_path = parsed.path or "/"
    return method, clean_path, query, headers, body


def parse_burp(path: Path) -> list[Endpoint]:
    tree = ET.parse(path)
    root = tree.getroot()
    endpoints: list[Endpoint] = []
    # Burp exports <items><item>…; some exports wrap issues instead.
    items = root.findall(".//item")
    if not items:
        raise ValueError(f"{path} does not look like a Burp XML export (no <item>).")
    for item in items:
        method_el = item.findtext("method")
        path_el = item.findtext("path")
        url_el = item.findtext("url")
        request_el = item.findtext("request")
        method, clean_path, query, headers, body = "GET", "/", {}, {}, ""
        if request_el:
            raw = base64.b64decode(request_el)
            method, clean_path, query, headers, body = _parse_burp_request(raw)
        else:
            if method_el:
                method = method_el.strip()
            target = url_el or path_el or "/"
            parsed = urlparse(target)
            clean_path = parsed.path or "/"
            query = dict(parse_qsl(parsed.query))
        # Drop hop-by-hop / host headers; auth is supplied by the CLI.
        headers = {
            k: v for k, v in headers.items()
            if k.lower() not in {"host", "authorization", "cookie", "content-length"}
        }
        has_id = bool(re.search(r"/\d+(/|$)", clean_path)) or any(
            is_object_id_param(k) for k in query
        )
        endpoints.append(Endpoint(
            method=method,
            path=clean_path,
            query=query,
            headers=headers,
            body=body or None,
            source=f"burp:{method} {clean_path}",
            has_object_id=has_id,
        ))
    return endpoints


# ---------------------------------------------------------------- HAR

def parse_har(path: Path) -> list[Endpoint]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = (data.get("log") or {}).get("entries") or []
    if not entries:
        raise ValueError(f"{path} does not look like a HAR file (no log.entries).")
    endpoints: list[Endpoint] = []
    for entry in entries:
        request = entry.get("request") or {}
        method = str(request.get("method", "GET"))
        url = str(request.get("url", ""))
        parsed = urlparse(url)
        clean_path = parsed.path or "/"
        query: dict[str, str] = {}
        for item in request.get("queryString", []) or []:
            query[str(item.get("name", ""))] = str(item.get("value", ""))
        headers = {
            str(h.get("name", "")): str(h.get("value", ""))
            for h in request.get("headers", []) or []
            if h.get("name", "").lower() not in {"host", "authorization", "cookie"}
        }
        body = None
        post = request.get("postData") or {}
        if post.get("text"):
            body = post["text"]
        has_id = bool(re.search(r"/\d+(/|$)", clean_path)) or any(
            is_object_id_param(k) for k in query
        )
        endpoints.append(Endpoint(
            method=method,
            path=clean_path,
            query=query,
            headers=headers,
            body=body,
            source=f"har:{method} {clean_path}",
            has_object_id=has_id,
        ))
    return endpoints


# ---------------------------------------------------------------- Dispatcher

def parse_spec(path: str | Path) -> list[Endpoint]:
    """Parse a spec file, auto-detecting its format."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Spec file not found: {p}")
    suffix = p.suffix.lower()
    if suffix in {".yaml", ".yml", ".json"}:
        # A .json HAR file has log.entries; an OpenAPI .json has paths.
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "log" in data:
                return parse_har(p)
        except (json.JSONDecodeError, ValueError):
            pass
        if suffix == ".json":
            # Could still be OpenAPI JSON — yaml.safe_load handles JSON too.
            return parse_openapi(p)
        return parse_openapi(p)
    if suffix == ".xml":
        return parse_burp(p)
    if suffix == ".har":
        return parse_har(p)
    raise ValueError(
        f"Unsupported spec format: {suffix}. Use .yaml/.yml/.json (OpenAPI), "
        ".xml (Burp export), or .har."
    )
