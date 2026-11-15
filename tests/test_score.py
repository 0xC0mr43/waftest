"""Tests for the efficacy scoring math (pure logic, no network)."""
from waftest.score import BenignScore, CategoryScore, ScoreRun, grade_for


def test_grade_boundaries():
    assert grade_for(100) == "A+"
    assert grade_for(97) == "A+"
    assert grade_for(96) == "A"
    assert grade_for(90) == "A"
    assert grade_for(80) == "B"
    assert grade_for(70) == "C"
    assert grade_for(55) == "D"
    assert grade_for(54.9) == "F"
    assert grade_for(0) == "F"


def test_category_true_positive_rate():
    cs = CategoryScore(category="xss", total=10, blocked=8, passed=2, unresolved=0)
    assert cs.resolved == 10
    assert cs.true_positive_rate == 80.0


def test_category_ignores_unresolved_in_rate():
    cs = CategoryScore(category="x", total=10, blocked=5, passed=0, unresolved=5)
    assert cs.resolved == 5
    assert cs.true_positive_rate == 100.0


def test_benign_true_negative_rate_and_false_positives():
    bs = BenignScore(total=20, passed=18, blocked=2, unresolved=0)
    assert bs.true_negative_rate == 90.0
    assert bs.blocked == 2  # false positives


def test_overall_is_mean_of_rates():
    run = ScoreRun(target="t")
    run.categories["sqli"] = CategoryScore("sqli", total=10, blocked=9, passed=1)
    run.benign = BenignScore(total=10, passed=10, blocked=0)
    assert run.true_positive_rate == 90.0
    assert run.true_negative_rate == 100.0
    assert run.overall == 95.0
    assert run.grade == "A"


def test_empty_run_is_safe():
    run = ScoreRun(target="t")
    assert run.true_positive_rate == 0.0
    assert run.overall == 0.0
    assert run.grade == "F"
