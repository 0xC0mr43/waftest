"""Tests for the new report writers: SARIF output and the --methods sweep
report (write_sarif / write_sarif_multi / write_method_sweep_json /
write_method_sweep_html)."""
import json

from waftest.bypass import BypassRun, CategoryResult, Finding
from waftest.report import (
    write_method_sweep_html,
    write_method_sweep_json,
    write_sarif,
    write_sarif_multi,
)


def _run(target="http://t/x", method="GET", tag=None):
    f = Finding(category="xss", payload="<script>", point="query", kind="unmutated_pass",
                chain="plain", sent="<script>", status=200, verdict="passed",
                body_len=10, param="q", method=method, tag=tag)
    cat = CategoryResult(category="xss", total_payloads=1, trials=1, blocked_baseline=0,
                         unmutated_passes=1, requests_sent=1, findings=[f])
    run = BypassRun(target=target, signature_summary={}, categories={"xss": cat}, total_requests=1)
    return run


def test_write_sarif_produces_valid_structure(tmp_path):
    run = _run()
    path = str(tmp_path / "out.sarif.json")
    write_sarif(run, path, {})
    doc = json.loads(open(path, encoding="utf-8").read())
    assert doc["version"] == "2.1.0"
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "waftest/xss/query"
    assert results[0]["level"] == "error"  # unmutated_pass -> error
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == run.target


def test_write_sarif_tags_challenge_responses_in_message(tmp_path):
    run = _run(tag="challenge")
    path = str(tmp_path / "out.sarif.json")
    write_sarif(run, path, {})
    doc = json.loads(open(path, encoding="utf-8").read())
    assert "challenge" in doc["runs"][0]["results"][0]["message"]["text"]


def test_write_sarif_multi_merges_methods(tmp_path):
    runs_by_method = {"GET": _run(method="GET"), "POST": _run(method="POST")}
    path = str(tmp_path / "multi.sarif.json")
    write_sarif_multi(runs_by_method, path, {})
    doc = json.loads(open(path, encoding="utf-8").read())
    results = doc["runs"][0]["results"]
    assert len(results) == 2
    assert {r["properties"]["method"] for r in results} == {"GET", "POST"}


def test_write_method_sweep_json_has_comparison_and_by_method(tmp_path):
    runs_by_method = {"GET": _run(method="GET"), "POST": _run(method="POST")}
    path = str(tmp_path / "sweep.json")
    write_method_sweep_json(runs_by_method, path, {})
    doc = json.loads(open(path, encoding="utf-8").read())
    assert doc["methods"] == ["GET", "POST"]
    assert len(doc["comparison"]) == 2
    assert set(doc["by_method"].keys()) == {"GET", "POST"}
    assert len(doc["by_method"]["GET"]["findings"]) == 1


def test_write_method_sweep_html_runs_without_error(tmp_path):
    runs_by_method = {"GET": _run(method="GET"), "POST": _run(method="POST")}
    path = str(tmp_path / "sweep.html")
    write_method_sweep_html(runs_by_method, path, {})
    text = open(path, encoding="utf-8").read()
    assert "GET findings" in text and "POST findings" in text
