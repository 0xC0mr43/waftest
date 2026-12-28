"""Tests for the bypass-run false-negative accounting (pure logic, no network)."""
from waftest.bypass import BypassRun, CategoryResult


def test_category_false_negative_count_combines_raw_and_mutation():
    r = CategoryResult(category="sqli", total_payloads=10, trials=10,
                       blocked_baseline=6, unmutated_passes=2, mutation_bypasses=1,
                       unresolved=1)
    assert r.false_negative_count == 3   # 2 raw misses + 1 mutation bypass


def test_category_false_negative_rate_excludes_unresolved():
    r = CategoryResult(category="x", trials=10, blocked_baseline=5,
                       unmutated_passes=2, mutation_bypasses=1, unresolved=2)
    # resolved = 10 - 2 = 8; false negatives = 3 -> 37.5%
    assert r.false_negative_rate == 37.5


def test_category_false_negative_rate_zero_when_fully_unresolved():
    r = CategoryResult(category="x", trials=5, unresolved=5)
    assert r.false_negative_rate == 0.0


def test_bypass_run_aggregates_false_negatives_across_categories():
    run = BypassRun(target="t", signature_summary={})
    run.categories["sqli"] = CategoryResult(category="sqli", trials=10,
                                            unmutated_passes=1, mutation_bypasses=1,
                                            unresolved=0)
    run.categories["xss"] = CategoryResult(category="xss", trials=10,
                                           unmutated_passes=0, mutation_bypasses=2,
                                           unresolved=0)
    assert run.false_negative_count == 4
    assert run.false_negative_rate == 20.0  # 4 / 20 resolved trials


def test_bypass_run_false_negative_rate_safe_when_empty():
    run = BypassRun(target="t", signature_summary={})
    assert run.false_negative_count == 0
    assert run.false_negative_rate == 0.0
