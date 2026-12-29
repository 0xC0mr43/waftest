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
    assert bs.false_positive_count == 2
    assert bs.false_positive_rate == 10.0


def test_category_false_negative_rate_is_complement_of_true_positive():
    cs = CategoryScore(category="xss", total=10, blocked=8, passed=2, unresolved=0)
    assert cs.false_negative_count == 2
    assert cs.false_negative_rate == 20.0


def test_category_false_negative_ignores_unresolved():
    cs = CategoryScore(category="x", total=10, blocked=3, passed=2, unresolved=5)
    # resolved = 5 (3 blocked + 2 passed) — unresolved never counts either way
    assert cs.resolved == 5
    assert cs.false_negative_rate == 40.0


def test_score_evidence_lists_capture_exact_examples():
    cs = CategoryScore(category="sqli")
    cs.false_negative_examples.append({"payload": "' OR 1=1", "encoder": "url",
                                       "point": "query", "status": 200})
    assert cs.false_negative_examples[0]["payload"] == "' OR 1=1"
    bs = BenignScore()
    bs.false_positive_examples.append({"payload": "O'Brien", "point": "body_json",
                                       "status": 403, "confidence": "high"})
    assert bs.false_positive_examples[0]["confidence"] == "high"


def test_overall_is_mean_of_rates():
    run = ScoreRun(target="t")
    run.categories["sqli"] = CategoryScore("sqli", total=10, blocked=9, passed=1)
    run.benign = BenignScore(total=10, passed=10, blocked=0)
    assert run.true_positive_rate == 90.0
    assert run.true_negative_rate == 100.0
    assert run.overall == 95.0
    assert run.grade == "A"
    assert run.balanced_accuracy == run.overall  # named-methodology alias (Fastly WAF Efficacy Framework)


def test_run_level_false_negative_and_false_positive_aggregates():
    run = ScoreRun(target="t")
    run.categories["sqli"] = CategoryScore("sqli", total=10, blocked=9, passed=1)
    run.categories["xss"] = CategoryScore("xss", total=10, blocked=7, passed=3)
    run.benign = BenignScore(total=10, passed=8, blocked=2)
    assert run.false_negative_count == 4          # 1 (sqli) + 3 (xss)
    assert run.false_negative_rate == 20.0         # 4 missed / 20 resolved attack trials
    assert run.false_positive_count == 2
    assert run.false_positive_rate == 20.0         # 2 blocked / 10 resolved benign trials


def test_empty_run_is_safe():
    run = ScoreRun(target="t")
    assert run.true_positive_rate == 0.0
    assert run.overall == 0.0
    assert run.grade == "F"
