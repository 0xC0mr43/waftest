"""Tests for the legitimate-traffic replay module (no network)."""
import json as _json

import pytest

from waftest.classify import BlockSignature, Verdict
from waftest.corpus import is_benign_category, load_benign
from waftest.legit import (
    LegitRequest,
    _build_kwargs,
    _is_postman_collection,
    load_legit_requests,
    _postman_to_requests,
)


def test_is_benign_category():
    assert is_benign_category("benign")
    assert is_benign_category("benign_api")
    assert is_benign_category("benign_unicode")
    assert not is_benign_category("xss")
    assert not is_benign_category("bot")


def test_load_benign_merges_all_benign_files():
    payloads = load_benign()
    # 176 (benign.yaml) + benign_api + benign_unicode + benign_web, all merged
    assert len(payloads) > 176
    assert "O'Brien" in payloads  # from benign.yaml
    assert any("GraphQL" not in p and "query {" in p for p in payloads)  # benign_api


def test_load_legit_requests_yaml(tmp_path):
    f = tmp_path / "reqs.yaml"
    f.write_text(
        "- name: ping\n  method: GET\n  url: /health\n"
        "- name: create\n  method: POST\n  url: /api/x\n  json: {a: 1}\n",
        encoding="utf-8",
    )
    reqs = load_legit_requests(str(f))
    assert len(reqs) == 2
    assert reqs[0].name == "ping" and reqs[0].method == "GET"
    assert reqs[1].json_body == {"a": 1}


def test_load_legit_requests_json(tmp_path):
    f = tmp_path / "reqs.json"
    f.write_text(_json.dumps([{"name": "x", "method": "get", "url": "/a"}]), encoding="utf-8")
    reqs = load_legit_requests(str(f))
    assert reqs[0].method == "GET"


def test_load_legit_requests_autodetects_openapi_spec(tmp_path):
    f = tmp_path / "openapi.json"
    f.write_text(_json.dumps({
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.com"}],
        "paths": {"/ping": {"get": {"operationId": "ping"}}},
    }), encoding="utf-8")
    reqs = load_legit_requests(str(f))
    assert len(reqs) == 1
    assert reqs[0].url == "https://api.example.com/ping"


def test_load_legit_requests_autodetects_xlsx(tmp_path):
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Name", "Method", "URL"])
    ws.append(["ping", "GET", "https://api.example.com/ping"])
    f = tmp_path / "inventory.xlsx"
    wb.save(f)
    reqs = load_legit_requests(str(f))
    assert len(reqs) == 1
    assert reqs[0].url == "https://api.example.com/ping"


def test_is_postman_collection_detection():
    assert _is_postman_collection({"info": {}, "item": []})
    assert not _is_postman_collection({"requests": []})
    assert not _is_postman_collection([1, 2, 3])


def test_postman_to_requests_flattens_folders_and_raw_body():
    data = {
        "info": {"name": "demo"},
        "item": [
            {
                "name": "folder",
                "item": [
                    {
                        "name": "create user",
                        "request": {
                            "method": "POST",
                            "url": {"raw": "https://api.example.com/users"},
                            "header": [{"key": "Content-Type", "value": "application/json"}],
                            "body": {"mode": "raw", "raw": '{"name": "Jane"}'},
                        },
                    }
                ],
            },
            {"name": "bare get", "request": "https://api.example.com/health"},
        ],
    }
    reqs = _postman_to_requests(data)
    assert len(reqs) == 2
    byname = {r.name: r for r in reqs}
    assert byname["create user"].json_body == {"name": "Jane"}
    assert byname["create user"].headers["Content-Type"] == "application/json"
    assert byname["bare get"].method == "GET"
    assert byname["bare get"].url == "https://api.example.com/health"


def test_build_kwargs_joins_relative_url_to_target():
    req = LegitRequest(name="n", method="GET", url="/search?q=1")
    kw = _build_kwargs(req, "https://app.example.com", None)
    assert kw["url"] == "https://app.example.com/search?q=1"


def test_build_kwargs_keeps_absolute_url():
    req = LegitRequest(name="n", method="GET", url="https://other.example.com/x")
    kw = _build_kwargs(req, "https://app.example.com", None)
    assert kw["url"] == "https://other.example.com/x"


def test_build_kwargs_merges_headers_and_json_body():
    req = LegitRequest(name="n", method="POST", url="/x", headers={"X-Req": "1"},
                       json_body={"a": 1})
    kw = _build_kwargs(req, None, {"X-Base": "2"})
    assert kw["headers"] == {"X-Base": "2", "X-Req": "1"}
    assert kw["json"] == {"a": 1}


@pytest.mark.parametrize("verdict,is_fp", [
    (Verdict.BLOCKED.value, True),
    (Verdict.PASSED.value, False),
    (Verdict.UNRESOLVED.value, False),
])
def test_legit_result_is_false_positive(verdict, is_fp):
    from waftest.legit import LegitRequest, LegitResult
    r = LegitResult(request=LegitRequest(name="n"), status=200, verdict=verdict,
                    body_snippet="", error=None)
    assert r.is_false_positive is is_fp


def test_legit_result_confidence_split():
    from waftest.legit import LegitRequest, LegitResult
    confirmed = LegitResult(LegitRequest(name="a"), 403, Verdict.BLOCKED.value, "", None,
                            confidence="high")
    ambiguous = LegitResult(LegitRequest(name="b"), 501, Verdict.BLOCKED.value, "", None,
                            confidence="low")
    passed = LegitResult(LegitRequest(name="c"), 200, Verdict.PASSED.value, "", None)
    assert confirmed.is_confirmed_false_positive and not confirmed.is_ambiguous_false_positive
    assert ambiguous.is_ambiguous_false_positive and not ambiguous.is_confirmed_false_positive
    assert not passed.is_confirmed_false_positive and not passed.is_ambiguous_false_positive


def test_legit_run_confidence_aggregates():
    from waftest.legit import LegitRequest, LegitResult, LegitRun
    run = LegitRun(target="t", source_file="f")
    run.results = [
        LegitResult(LegitRequest(name="confirmed"), 403, Verdict.BLOCKED.value, "", None,
                   confidence="high"),
        LegitResult(LegitRequest(name="ambiguous"), 501, Verdict.BLOCKED.value, "", None,
                   confidence="low"),
        LegitResult(LegitRequest(name="passed"), 200, Verdict.PASSED.value, "", None),
    ]
    assert len(run.confirmed_false_positives) == 1
    assert run.confirmed_false_positives[0].request.name == "confirmed"
    assert len(run.ambiguous_false_positives) == 1
    assert run.ambiguous_false_positives[0].request.name == "ambiguous"
    # both still count toward the headline false_positives list (verdict-based)
    assert len(run.false_positives) == 2


def test_legit_run_rates():
    from waftest.legit import LegitRequest, LegitResult, LegitRun
    run = LegitRun(target="t", source_file="f")
    run.results = [
        LegitResult(LegitRequest(name="a"), 200, Verdict.PASSED.value, "", None),
        LegitResult(LegitRequest(name="b"), 200, Verdict.PASSED.value, "", None),
        LegitResult(LegitRequest(name="c"), 403, Verdict.BLOCKED.value, "", None),
    ]
    run.total_requests = 3
    assert len(run.false_positives) == 1
    assert run.false_positive_rate == pytest.approx(33.3, abs=0.1)
    assert run.legit_pass_rate == pytest.approx(66.7, abs=0.1)
