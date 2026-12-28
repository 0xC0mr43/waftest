"""OpenAPI 3.x / Swagger 2.0 spec → :class:`~waftest.legit.LegitRequest` list.

Point ``waftest legit --file your-api.yaml`` (or .json) straight at your
existing API documentation — no hand-written request file needed. For every
operation in the spec, this builds one concrete, schema-valid request (path
params substituted, a type-driven dummy body for any JSON request body,
placeholder auth headers for any declared security scheme) and replays it
exactly like a hand-written ``legit`` entry.

This is intentionally NOT a fuzzer (that's what ``bypass``/``score`` do with
the attack corpus) — it answers a different, narrower question: "does the
WAF block my application's *own documented, legitimate* API surface?" The
schema-fuzzing style popularized by tools like Schemathesis is a different,
complementary technique (see docs/RESEARCH_AND_ROADMAP.md §8) that waftest
deliberately does not duplicate — generating a GUARANTEED-malicious variant
per endpoint is exactly what the attack corpus + mutation engine already do
far more thoroughly than naive schema fuzzing would.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from .legit import LegitRequest

_HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}

_STRING_FORMAT_EXAMPLES = {
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
    "email": "user@example.com",
    "uuid": "00000000-0000-0000-0000-000000000000",
    "uri": "https://example.com/resource",
    "hostname": "example.com",
    "ipv4": "127.0.0.1",
    "password": "P@ssw0rd123",
    "byte": "ZXhhbXBsZQ==",
}

_MAX_DEPTH = 5


def is_openapi_spec(data: Any) -> bool:
    return isinstance(data, dict) and ("openapi" in data or "swagger" in data)


def _resolve_ref(schema: dict, root: dict) -> dict:
    ref = schema.get("$ref")
    if not ref or not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    node: Any = root
    for part in ref.lstrip("#/").split("/"):
        node = node.get(part, {}) if isinstance(node, dict) else {}
    return node if isinstance(node, dict) else {}


def _dummy_for_schema(schema: Optional[dict], root: dict, depth: int = 0) -> Any:
    if not schema or depth > _MAX_DEPTH:
        return "test"
    schema = _resolve_ref(schema, root)
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if "enum" in schema and schema["enum"]:
        return schema["enum"][0]
    for combiner in ("allOf", "oneOf", "anyOf"):
        if schema.get(combiner):
            return _dummy_for_schema(schema[combiner][0], root, depth + 1)

    stype = schema.get("type", "object" if "properties" in schema else "string")
    if stype == "string":
        return _STRING_FORMAT_EXAMPLES.get(schema.get("format"), "string")
    if stype in ("integer", "number"):
        return schema.get("minimum", 1)
    if stype == "boolean":
        return True
    if stype == "array":
        return [_dummy_for_schema(schema.get("items"), root, depth + 1)]
    if stype == "object" or "properties" in schema:
        props = schema.get("properties", {})
        return {k: _dummy_for_schema(v, root, depth + 1) for k, v in props.items()}
    return "test"


def _dummy_for_param(param: dict, root: dict) -> Any:
    schema = param.get("schema")  # OpenAPI 3.x
    if schema is not None:
        return _dummy_for_schema(schema, root)
    return _dummy_for_schema({"type": param.get("type", "string"),
                              "format": param.get("format"),
                              "enum": param.get("enum")}, root)


def _security_headers(spec: dict, security: Optional[List[dict]]) -> Dict[str, str]:
    """Placeholder auth headers for any declared security scheme.

    These are PLACEHOLDERS — ``REPLACE_ME_...`` — not real credentials. Pass
    the real value with ``--header`` (or your credentials/targets file, see
    ``waftest/targets.py``); this only ensures the request has the right
    *shape* so an unauthenticated 401 doesn't masquerade as a WAF block.
    """
    schemes = (spec.get("components", {}).get("securitySchemes")  # v3
               or spec.get("securityDefinitions", {}))             # v2
    reqs = security if security is not None else spec.get("security")
    if not reqs or not schemes:
        return {}
    headers: Dict[str, str] = {}
    for req in reqs:
        for name in req:
            scheme = schemes.get(name, {})
            stype = scheme.get("type")
            if stype == "http" and scheme.get("scheme") == "bearer":
                headers["Authorization"] = "Bearer REPLACE_ME_TOKEN"
            elif stype == "http" and scheme.get("scheme") == "basic":
                headers["Authorization"] = "Basic REPLACE_ME_BASE64"
            elif stype == "apiKey" and scheme.get("in") == "header":
                headers[scheme.get("name", "X-API-Key")] = "REPLACE_ME_API_KEY"
            elif stype == "oauth2":
                headers["Authorization"] = "Bearer REPLACE_ME_OAUTH_TOKEN"
    return headers


def _base_url(spec: dict) -> str:
    servers = spec.get("servers")  # OpenAPI 3.x
    if servers and isinstance(servers, list) and servers[0].get("url"):
        return servers[0]["url"].rstrip("/")
    scheme = (spec.get("schemes") or ["https"])[0]  # Swagger 2.0
    host = spec.get("host", "")
    base_path = spec.get("basePath", "")
    return f"{scheme}://{host}{base_path}".rstrip("/") if host else ""


def load_openapi_requests(spec: dict) -> List[LegitRequest]:
    """Build one concrete LegitRequest per operation in an OpenAPI/Swagger spec."""
    base = _base_url(spec)
    out: List[LegitRequest] = []

    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        path_level_params = [p for p in path_item.get("parameters", []) if isinstance(p, dict)]

        for method, op in path_item.items():
            if method not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            params = path_level_params + [p for p in op.get("parameters", []) if isinstance(p, dict)]

            concrete_path = path
            query: Dict[str, Any] = {}
            headers: Dict[str, str] = {}
            for p in params:
                loc = p.get("in")
                val = _dummy_for_param(p, spec)
                if loc == "path":
                    concrete_path = concrete_path.replace("{%s}" % p["name"], str(val))
                elif loc == "query" and p.get("required"):
                    query[p["name"]] = val
                elif loc == "header" and p.get("required"):
                    headers[p["name"]] = str(val)

            headers.update(_security_headers(spec, op.get("security")))

            url = f"{base}{concrete_path}" if base else concrete_path
            if query:
                from urllib.parse import urlencode
                url += ("&" if "?" in url else "?") + urlencode(query)

            json_body = None
            request_body = op.get("requestBody")  # OpenAPI 3.x
            if request_body:
                content = request_body.get("content", {})
                media = content.get("application/json") or next(iter(content.values()), None)
                if media and media.get("schema"):
                    json_body = _dummy_for_schema(media["schema"], spec)
                headers.setdefault("Content-Type", "application/json")
            else:  # Swagger 2.0: a "body" parameter
                for p in params:
                    if p.get("in") == "body" and p.get("schema"):
                        json_body = _dummy_for_schema(p["schema"], spec)
                        headers.setdefault("Content-Type", "application/json")

            name = op.get("operationId") or op.get("summary") or f"{method.upper()} {path}"
            out.append(LegitRequest(
                name=name, method=method.upper(), url=url, headers=headers,
                json_body=json_body,
                description=op.get("summary", "") or f"from OpenAPI spec: {path}",
            ))

    return out
