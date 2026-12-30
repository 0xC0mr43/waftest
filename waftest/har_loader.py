"""HAR (HTTP Archive) file -> :class:`~waftest.legit.LegitRequest` list.

Point ``waftest legit --file session.har`` at a HAR export captured from your
browser's DevTools Network tab (or any HAR-producing proxy) to replay YOUR
OWN real traffic verbatim — no hand-written request file needed, and no
Postman export required either. Complements the existing Postman v2 and
OpenAPI/Swagger/.xlsx loaders in ``legit.load_legit_requests``; auto-detected
by the ``.har`` extension or by the HAR spec's own ``log``/``entries`` shape,
same pattern those loaders already use.

HAR 1.2 spec: http://www.softwareishard.com/blog/har-12-spec/
"""
from __future__ import annotations

from typing import Any, Dict, List

from .legit import LegitRequest


def is_har(data: Any) -> bool:
    return isinstance(data, dict) and isinstance(data.get("log"), dict) and "entries" in data["log"]


def load_har_requests(data: dict) -> List[LegitRequest]:
    entries = data.get("log", {}).get("entries", []) or []
    out: List[LegitRequest] = []
    for i, entry in enumerate(entries):
        req = entry.get("request", {}) or {}
        method = req.get("method", "GET").upper()
        url = req.get("url", "")
        headers: Dict[str, str] = {}
        for h in req.get("headers", []) or []:
            name = h.get("name", "")
            # HAR captures connection-level pseudo-headers (":method", etc.)
            # and hop-by-hop headers that httpx sets itself — replaying them
            # verbatim would either error or just be noise, so skip both.
            if not name or name.startswith(":") or name.lower() in (
                "content-length", "host", "connection", ":authority", ":path", ":scheme",
            ):
                continue
            headers[name] = h.get("value", "")

        json_body = None
        data_body = None
        content = None
        post_data = req.get("postData") or {}
        mime = (post_data.get("mimeType") or "").lower()
        if post_data.get("params"):
            data_body = {p.get("name", ""): p.get("value", "") for p in post_data["params"]}
        elif "text" in post_data and post_data["text"]:
            text = post_data["text"]
            if "json" in mime:
                import json as _json
                try:
                    json_body = _json.loads(text)
                except (ValueError, TypeError):
                    content = text
            else:
                content = text

        name = f"{method} {url}" if url else f"request-{i + 1}"
        out.append(LegitRequest(
            name=name, method=method, url=url, headers=headers,
            json_body=json_body, data=data_body, content=content,
        ))
    return out
