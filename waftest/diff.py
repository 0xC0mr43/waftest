"""Baseline / regression diffing between two waftest JSON reports.

The point: a one-off scan tells you today's state; checking this tool into a
project means running it again and again (after a WAF rule change, a CRS
upgrade, an app deploy) and asking "did anything get WORSE?" rather than
re-reading a whole report by eye each time. `waftest diff old.json new.json`
answers that directly: which bypasses are new (a regression — something that
used to be blocked now gets through, or a brand-new gap), which are resolved
(something that used to bypass now gets blocked), and the same for
legit-traffic false positives if both reports have a `legit` section.

Understands the JSON produced by `bypass` (top-level `findings`), `scan`
(`bypass.findings` / `legit`), and `bypass --methods` sweeps (`by_method.*.findings`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# A finding's identity for diffing purposes: deliberately NOT the full
# recorded payload/sent string (those can shift slightly between runs if the
# corpus changes order or a random element is involved) — category+point+
# chain+method is the stable "this specific bypass technique against this
# specific injection point" identity.
FindingKey = Tuple[str, str, str, str]


def _finding_key(f: dict) -> FindingKey:
    return (f.get("category", ""), f.get("point", ""), f.get("chain", ""), f.get("method", "GET"))


def _extract_bypass_findings(doc: dict) -> List[dict]:
    """Pull a flat list of bypass findings out of any report shape this
    tool produces: plain `bypass` JSON, `scan` JSON, or a `--methods` sweep."""
    if "findings" in doc:
        return list(doc["findings"])
    if "bypass" in doc and isinstance(doc["bypass"], dict):
        return list(doc["bypass"].get("findings", []))
    if "by_method" in doc:
        out: List[dict] = []
        for method, m in doc["by_method"].items():
            for f in m.get("findings", []):
                out.append({**f, "method": f.get("method") or method})
        return out
    return []


def _extract_legit_fps(doc: dict) -> List[dict]:
    """Pull confirmed false positives out of a `legit`-shaped section,
    wherever it appears (standalone `legit` report, or `scan`'s `legit` key)."""
    legit = doc.get("legit") if "legit" in doc else (doc if "confirmed_false_positives" in doc else None)
    if not legit:
        return []
    return list(legit.get("confirmed_false_positives", []))


def _fp_key(r: dict) -> Tuple[str, str]:
    return (r.get("method", "GET"), r.get("url", r.get("name", "")))


@dataclass
class DiffResult:
    old_path: str
    new_path: str
    new_findings: List[dict] = field(default_factory=list)       # regressions: new in the new report
    resolved_findings: List[dict] = field(default_factory=list)  # fixed since the old report
    common_count: int = 0
    new_false_positives: List[dict] = field(default_factory=list)
    resolved_false_positives: List[dict] = field(default_factory=list)
    common_fp_count: int = 0

    @property
    def has_regressions(self) -> bool:
        return bool(self.new_findings) or bool(self.new_false_positives)

    def to_dict(self) -> dict:
        return {
            "old_report": self.old_path,
            "new_report": self.new_path,
            "bypass_regressions": len(self.new_findings),
            "bypass_resolved": len(self.resolved_findings),
            "bypass_unchanged": self.common_count,
            "new_findings": self.new_findings,
            "resolved_findings": self.resolved_findings,
            "false_positive_regressions": len(self.new_false_positives),
            "false_positive_resolved": len(self.resolved_false_positives),
            "false_positive_unchanged": self.common_fp_count,
            "new_false_positives": self.new_false_positives,
            "resolved_false_positives": self.resolved_false_positives,
            "note": "'new_findings'/'new_false_positives' are regressions since the old "
                    "report — investigate before shipping whatever changed (a WAF rule "
                    "edit, a CRS/vendor update, an app deploy). 'resolved_*' are "
                    "improvements. Identity for a bypass finding is "
                    "(category, injection point, mutation chain, method) — not the exact "
                    "payload text, which can shift harmlessly between runs.",
        }


def diff_reports(old_doc: dict, new_doc: dict, old_path: str = "", new_path: str = "") -> DiffResult:
    old_findings = {_finding_key(f): f for f in _extract_bypass_findings(old_doc)}
    new_findings = {_finding_key(f): f for f in _extract_bypass_findings(new_doc)}
    old_keys, new_keys = set(old_findings), set(new_findings)

    old_fps = {_fp_key(r): r for r in _extract_legit_fps(old_doc)}
    new_fps = {_fp_key(r): r for r in _extract_legit_fps(new_doc)}
    old_fp_keys, new_fp_keys = set(old_fps), set(new_fps)

    return DiffResult(
        old_path=old_path, new_path=new_path,
        new_findings=[new_findings[k] for k in new_keys - old_keys],
        resolved_findings=[old_findings[k] for k in old_keys - new_keys],
        common_count=len(old_keys & new_keys),
        new_false_positives=[new_fps[k] for k in new_fp_keys - old_fp_keys],
        resolved_false_positives=[old_fps[k] for k in old_fp_keys - new_fp_keys],
        common_fp_count=len(old_fp_keys & new_fp_keys),
    )
