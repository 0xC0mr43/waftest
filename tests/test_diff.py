"""Tests for waftest.diff — baseline/regression comparison between two reports."""
from waftest.diff import diff_reports


def _finding(category, point, chain="plain", method="GET"):
    return {"category": category, "point": point, "chain": chain, "method": method,
            "payload": "x", "sent": "x", "status": 200, "verdict": "passed"}


def test_diff_detects_new_finding_as_regression():
    old_doc = {"findings": [_finding("xss", "query")]}
    new_doc = {"findings": [_finding("xss", "query"), _finding("sqli", "query")]}
    result = diff_reports(old_doc, new_doc)
    assert result.common_count == 1
    assert len(result.new_findings) == 1
    assert result.new_findings[0]["category"] == "sqli"
    assert not result.resolved_findings
    assert result.has_regressions


def test_diff_detects_resolved_finding():
    old_doc = {"findings": [_finding("xss", "query"), _finding("sqli", "query")]}
    new_doc = {"findings": [_finding("xss", "query")]}
    result = diff_reports(old_doc, new_doc)
    assert len(result.resolved_findings) == 1
    assert result.resolved_findings[0]["category"] == "sqli"
    assert not result.new_findings
    assert not result.has_regressions


def test_diff_no_change_is_not_a_regression():
    doc = {"findings": [_finding("xss", "query"), _finding("sqli", "body_json")]}
    result = diff_reports(doc, doc)
    assert result.common_count == 2
    assert not result.new_findings and not result.resolved_findings
    assert not result.has_regressions


def test_diff_reads_scan_shaped_report():
    old_doc = {"bypass": {"findings": [_finding("xss", "query")]}}
    new_doc = {"bypass": {"findings": [_finding("xss", "query"), _finding("rce", "header")]}}
    result = diff_reports(old_doc, new_doc)
    assert len(result.new_findings) == 1
    assert result.new_findings[0]["category"] == "rce"


def test_diff_reads_method_sweep_shaped_report():
    old_doc = {"by_method": {"GET": {"findings": [_finding("xss", "query", method="GET")]}}}
    new_doc = {"by_method": {
        "GET": {"findings": [_finding("xss", "query", method="GET")]},
        "POST": {"findings": [_finding("xss", "query", method="POST")]},
    }}
    result = diff_reports(old_doc, new_doc)
    # same category/point/chain but a DIFFERENT method is a distinct finding identity
    assert len(result.new_findings) == 1
    assert result.new_findings[0]["method"] == "POST"


def test_diff_detects_new_false_positive():
    old_doc = {"legit": {"confirmed_false_positives": []}}
    new_doc = {"legit": {"confirmed_false_positives": [
        {"method": "POST", "url": "/checkout", "name": "checkout"}
    ]}}
    result = diff_reports(old_doc, new_doc)
    assert len(result.new_false_positives) == 1
    assert result.has_regressions


def test_diff_to_dict_has_expected_keys():
    result = diff_reports({"findings": []}, {"findings": []}, old_path="a.json", new_path="b.json")
    d = result.to_dict()
    assert d["old_report"] == "a.json"
    assert d["new_report"] == "b.json"
    assert "bypass_regressions" in d and "false_positive_regressions" in d
