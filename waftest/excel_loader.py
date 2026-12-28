"""Excel (.xlsx) API documentation → :class:`~waftest.legit.LegitRequest` list.

Many teams keep their API inventory in a spreadsheet, not a Postman
collection or an OpenAPI spec — this reads that directly. Point
``waftest legit --file api_inventory.xlsx`` straight at it.

Expected columns on the first sheet, **header row required**, column order
doesn't matter, column names are matched case-insensitively (spaces/
underscores ignored): ``name``, ``method``, ``url``, ``headers``, ``body``
(or ``json``), ``description``. Only ``url`` is required — everything else
has a sane default (``method`` defaults to GET).

- ``headers``: either ``Key: Value; Key2: Value2`` or a JSON object string.
- ``body``/``json``: a JSON object/array string → sent as a JSON body; any
  other non-empty text → sent as a raw request body.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import openpyxl

from .legit import LegitRequest

# Recognized header names, normalized (lowercased, spaces/underscores stripped).
_NAME_ALIASES = {"name": "name", "requestname": "name", "endpoint": "name", "title": "name"}
_METHOD_ALIASES = {"method": "method", "httpmethod": "method", "verb": "method"}
_URL_ALIASES = {"url": "url", "endpointurl": "url", "path": "url", "uri": "url"}
_HEADERS_ALIASES = {"headers": "headers", "header": "headers"}
_BODY_ALIASES = {"body": "body", "json": "body", "requestbody": "body", "payload": "body"}
_DESC_ALIASES = {"description": "description", "desc": "description", "notes": "description"}

_ALL_ALIASES = {**_NAME_ALIASES, **_METHOD_ALIASES, **_URL_ALIASES,
                **_HEADERS_ALIASES, **_BODY_ALIASES, **_DESC_ALIASES}


def _normalize(header: str) -> str:
    return "".join(ch for ch in header.lower() if ch.isalnum())


def _parse_headers_cell(value: str) -> Dict[str, str]:
    value = value.strip()
    if not value:
        return {}
    if value.startswith("{"):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, dict):
                return {str(k): str(v) for k, v in parsed.items()}
        except (ValueError, TypeError):
            pass
    headers: Dict[str, str] = {}
    for part in value.split(";"):
        if ":" in part:
            k, _, v = part.partition(":")
            headers[k.strip()] = v.strip()
    return headers


def load_excel_requests(path: str) -> List[LegitRequest]:
    """Read the first sheet of an .xlsx file into a list of LegitRequest."""
    wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
    ws = wb.worksheets[0]
    rows = ws.iter_rows(values_only=True)

    try:
        header_row = next(rows)
    except StopIteration:
        return []

    col_map: Dict[int, str] = {}
    for i, cell in enumerate(header_row):
        if cell is None:
            continue
        key = _ALL_ALIASES.get(_normalize(str(cell)))
        if key:
            col_map[i] = key

    if "url" not in col_map.values():
        raise ValueError(
            "Excel file has no recognizable 'url' column. Expected a header "
            "row with at least a 'url' column (name/method/headers/body/"
            "description are optional) — see waftest/excel_loader.py."
        )

    out: List[LegitRequest] = []
    for row_num, row in enumerate(rows, start=2):
        fields: Dict[str, Any] = {}
        for i, value in enumerate(row):
            if i in col_map and value is not None:
                fields[col_map[i]] = value

        url = str(fields.get("url", "")).strip()
        if not url:
            continue

        headers = _parse_headers_cell(str(fields.get("headers", "")))
        json_body: Optional[Any] = None
        content: Optional[str] = None
        body_raw = fields.get("body")
        if body_raw is not None and str(body_raw).strip():
            body_str = str(body_raw).strip()
            if body_str.startswith(("{", "[")):
                try:
                    json_body = json.loads(body_str)
                except (ValueError, TypeError):
                    content = body_str
            else:
                content = body_str

        out.append(LegitRequest(
            name=str(fields.get("name") or f"row-{row_num}"),
            method=str(fields.get("method", "GET")).upper(),
            url=url,
            headers=headers,
            json_body=json_body,
            content=content,
            description=str(fields.get("description", "")),
        ))

    return out
