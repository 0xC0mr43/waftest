"""Tests for the adaptive chain-ranking ('learning') module (no network)."""
from waftest.chain_stats import load_stats, rank_chains, record_success, save_stats
from waftest.mutate.chains import MutationChain


def test_record_success_increments_count():
    stats = {}
    chain = MutationChain(transforms=("comment_sql_inline",), encoder="url")
    record_success(stats, "sqli", chain)
    record_success(stats, "sqli", chain)
    assert stats["sqli"][chain.describe()] == 2


def test_rank_chains_moves_successful_first():
    a = MutationChain(transforms=(), encoder="plain")
    b = MutationChain(transforms=("comment_sql_inline",), encoder="url")
    c = MutationChain(transforms=("comment_sql_inline",), encoder="base64_flat")
    stats = {"sqli": {c.describe(): 5}}
    ranked = rank_chains([a, b, c], "sqli", stats)
    assert ranked[0] is c
    assert set(ranked) == {a, b, c}  # same set of chains — order only


def test_rank_chains_no_history_is_noop():
    a = MutationChain(transforms=(), encoder="plain")
    b = MutationChain(transforms=("comment_sql_inline",), encoder="url")
    ranked = rank_chains([a, b], "sqli", {})
    assert ranked == [a, b]


def test_save_and_load_stats_roundtrip(tmp_path):
    path = str(tmp_path / "stats.json")
    stats = {"xss": {"url": 3}}
    save_stats(stats, path)
    loaded = load_stats(path)
    assert loaded == stats


def test_load_stats_missing_file_returns_empty(tmp_path):
    path = str(tmp_path / "does_not_exist.json")
    assert load_stats(path) == {}


def test_load_stats_corrupt_file_returns_empty(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("not json{{{", encoding="utf-8")
    assert load_stats(str(path)) == {}
