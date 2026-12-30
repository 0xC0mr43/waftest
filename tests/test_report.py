"""Tests for the new report writers: SARIF output and the --methods sweep
report (write_sarif / write_sarif_multi / write_method_sweep_json /
write_method_sweep_html)."""
import json

from waftest.bypass import BypassRun, CategoryResult, Finding
from waftest.desync import DesyncProbeResult, DesyncRun
from waftest.report import (
    write_html,
    write_method_sweep_html,
    write_method_sweep_json,
    write_sarif,
    write_sarif_multi,
    write_scan_html,
    write_scan_json,
)
from waftest.score import BenignScore, CategoryScore, ScoreRun


def _run(target="http://t/x", method="GET", tag=None, url=""):
    f = Finding(category="xss", payload="<script>", point="query", kind="unmutated_pass",
                chain="plain", sent="<script>", status=200, verdict="passed",
                body_len=10, param="q", method=method, tag=tag, url=url)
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


def test_finding_url_appears_in_write_html(tmp_path):
    run = _run(url="http://t/x?q=%3Cscript%3E")
    path = str(tmp_path / "out.html")
    write_html(run, path, {})
    text = open(path, encoding="utf-8").read()
    assert "http://t/x?q=%3Cscript%3E" in text


def test_finding_url_falls_back_to_target_when_unset(tmp_path):
    run = _run(target="http://t/x")  # url left at its default ""
    path = str(tmp_path / "out.sarif.json")
    write_sarif(run, path, {})
    doc = json.loads(open(path, encoding="utf-8").read())
    assert doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://t/x"


def test_write_scan_html_includes_executive_summary_and_evidence_urls(tmp_path):
    bypass_run = _run(url="http://t/x?q=%3Cscript%3E")
    score = ScoreRun(target="http://t/x")
    cs = CategoryScore(category="sqli", total=10, blocked=8, passed=2)
    cs.false_negative_examples.append({
        "payload": "' OR 1=1", "mutated": "x", "encoder": "plain", "point": "query",
        "status": 200, "method": "GET", "url": "http://t/x?q=x",
    })
    score.categories["sqli"] = cs
    score.benign = BenignScore(total=5, passed=4, blocked=1)
    score.benign.false_positive_examples.append({
        "payload": "legit", "point": "query", "status": 403, "confidence": 0.9,
        "method": "GET", "url": "http://t/x?q=legit",
    })
    path = str(tmp_path / "scan.html")
    write_scan_html(path, {"target": "http://t/x"}, score=score, bypass=bypass_run)
    text = open(path, encoding="utf-8").read()
    assert "Executive summary" in text
    assert "http://t/x?q=x" in text  # false-negative evidence URL
    assert "http://t/x?q=legit" in text  # false-positive evidence URL
    assert "http://t/x?q=%3Cscript%3E" in text  # bypass finding URL


def test_scan_desync_phase_appears_in_json_and_html_when_present(tmp_path):
    bypass_run = _run(url="http://t/x?q=%3Cscript%3E")
    desync_run = DesyncRun(target="http://t/x", baseline_ms=50.0, read_timeout_s=5.0, results=[
        DesyncProbeResult(name="CL.TE basic", technique="CL.TE", description="d",
                          elapsed_ms=4900.0, timed_out=True),
        DesyncProbeResult(name="TE.CL basic", technique="TE.CL", description="d",
                          elapsed_ms=40.0, timed_out=False),
    ])
    assert len(desync_run.suspicious_findings) == 1

    json_path = str(tmp_path / "scan.json")
    write_scan_json(json_path, {"target": "http://t/x"}, bypass=bypass_run, desync=desync_run)
    doc = json.loads(open(json_path, encoding="utf-8").read())
    assert doc["desync"]["suspicious_count"] == 1

    html_path = str(tmp_path / "scan.html")
    write_scan_html(html_path, {"target": "http://t/x"}, bypass=bypass_run, desync=desync_run)
    text = open(html_path, encoding="utf-8").read()
    assert "desync" in text.lower()
    assert "SUSPICIOUS" in text


def test_scan_html_json_omit_desync_section_when_not_run(tmp_path):
    """Back-compat: desync defaults to None and must change nothing for a
    scan that never ran it."""
    bypass_run = _run()
    json_path = str(tmp_path / "scan.json")
    write_scan_json(json_path, {"target": "http://t/x"}, bypass=bypass_run)
    doc = json.loads(open(json_path, encoding="utf-8").read())
    assert "desync" not in doc
