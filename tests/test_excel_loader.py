"""Tests for .xlsx API-inventory -> LegitRequest conversion (no network)."""
import openpyxl
import pytest

from waftest.excel_loader import load_excel_requests


def _make_xlsx(tmp_path, rows, headers=("Name", "Method", "URL", "Headers", "Body", "Description")):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(list(headers))
    for row in rows:
        ws.append(row)
    path = tmp_path / "api_inventory.xlsx"
    wb.save(path)
    return str(path)


def test_basic_row_conversion(tmp_path):
    path = _make_xlsx(tmp_path, [
        ("Get user", "GET", "https://api.example.com/users/1", "", "", "fetch a user"),
    ])
    reqs = load_excel_requests(path)
    assert len(reqs) == 1
    r = reqs[0]
    assert r.name == "Get user"
    assert r.method == "GET"
    assert r.url == "https://api.example.com/users/1"
    assert r.description == "fetch a user"


def test_headers_cell_semicolon_format(tmp_path):
    path = _make_xlsx(tmp_path, [
        ("auth check", "GET", "https://api.example.com/me",
         "Authorization: Bearer tok123; X-Client: waftest", "", ""),
    ])
    r = load_excel_requests(path)[0]
    assert r.headers == {"Authorization": "Bearer tok123", "X-Client": "waftest"}


def test_headers_cell_json_format(tmp_path):
    path = _make_xlsx(tmp_path, [
        ("json headers", "GET", "https://api.example.com/x",
         '{"Authorization": "Bearer tok", "X-Foo": "bar"}', "", ""),
    ])
    r = load_excel_requests(path)[0]
    assert r.headers == {"Authorization": "Bearer tok", "X-Foo": "bar"}


def test_json_body_parsed_from_body_column(tmp_path):
    path = _make_xlsx(tmp_path, [
        ("create user", "POST", "https://api.example.com/users", "",
         '{"name": "Ada", "age": 30}', ""),
    ])
    r = load_excel_requests(path)[0]
    assert r.json_body == {"name": "Ada", "age": 30}


def test_non_json_body_becomes_raw_content(tmp_path):
    path = _make_xlsx(tmp_path, [
        ("xml body", "POST", "https://api.example.com/x", "", "<a>b</a>", ""),
    ])
    r = load_excel_requests(path)[0]
    assert r.json_body is None
    assert r.content == "<a>b</a>"


def test_defaults_when_name_and_method_missing(tmp_path):
    path = _make_xlsx(tmp_path, [
        (None, None, "https://api.example.com/ping", "", "", ""),
    ])
    r = load_excel_requests(path)[0]
    assert r.name == "row-2"
    assert r.method == "GET"


def test_rows_without_url_are_skipped(tmp_path):
    path = _make_xlsx(tmp_path, [
        ("no url", "GET", "", "", "", ""),
        ("has url", "GET", "https://api.example.com/y", "", "", ""),
    ])
    reqs = load_excel_requests(path)
    assert len(reqs) == 1
    assert reqs[0].name == "has url"


def test_column_name_aliases_are_case_and_punctuation_insensitive(tmp_path):
    path = _make_xlsx(
        tmp_path,
        [("ping", "GET", "https://api.example.com/ping", "", "", "")],
        headers=("Request Name", "HTTP_Method", "Endpoint URL", "Header", "JSON", "Notes"),
    )
    r = load_excel_requests(path)[0]
    assert r.name == "ping"
    assert r.url == "https://api.example.com/ping"


def test_missing_url_column_raises_clear_error(tmp_path):
    path = _make_xlsx(
        tmp_path, [("x", "GET", "y")], headers=("Name", "Method", "SomethingElse"),
    )
    with pytest.raises(ValueError, match="url"):
        load_excel_requests(path)
