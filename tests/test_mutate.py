"""Tests for the mutation engine (pure logic, no network)."""
import base64
import urllib.parse

from waftest.mutate.encoders import ENCODERS, apply_encoder
from waftest.mutate.transforms import TRANSFORMS, RELEVANT
from waftest.mutate.chains import MutationChain, build_chains


def test_encoders_roundtrip_known():
    assert apply_encoder("plain", "abc") == "abc"
    assert apply_encoder("url", "a b") == "a%20b"
    assert base64.b64decode(apply_encoder("base64", "hello")).decode() == "hello"
    assert apply_encoder("url_double", "<") == urllib.parse.quote(urllib.parse.quote("<", safe=""), safe="")


def test_all_encoders_are_callable_and_stringy():
    for name, fn in ENCODERS.items():
        out = fn("<script>alert(1)</script>")
        assert isinstance(out, str) and out, name


def test_all_transforms_preserve_type():
    for name, fn in TRANSFORMS.items():
        out = fn("UNION SELECT 1 FROM users WHERE id=1 ../cat /etc/passwd <script>")
        assert isinstance(out, str), name


def test_sql_inline_comment_removes_spaces():
    out = TRANSFORMS["comment_sql_inline"]("UNION SELECT 1")
    assert " " not in out and "/**/" in out


def test_relevant_categories_registered():
    # sqli-specific transforms exist and generic ones apply to all
    assert "comment_sql_inline" in RELEVANT.get("sqli", [])
    assert "case_random" in RELEVANT.get("*", [])


def test_build_chains_depth_and_uniqueness():
    chains = build_chains("sqli", depth=2, encoders=["plain", "url"], max_chains=50)
    keys = {(c.transforms, c.encoder) for c in chains}
    assert len(keys) == len(chains)           # all unique
    assert all(isinstance(c, MutationChain) for c in chains)
    assert any(c.transforms == () for c in chains)   # includes encoder-only
    assert any(len(c.transforms) == 2 for c in chains)  # includes depth-2 pairs


def test_chain_describe_and_apply():
    c = MutationChain(transforms=("comment_sql_inline",), encoder="url")
    desc = c.describe()
    assert desc == "comment_sql_inline -> url"
    out = c.apply("UNION SELECT 1")
    assert "%2F%2A%2A%2F" in out.upper() or "%2f" in out.lower()


def test_max_chains_cap():
    chains = build_chains("xss", depth=3, encoders=["plain", "url"], max_chains=5)
    assert len(chains) == 5


def test_homoglyph_encoder_swaps_confusables():
    out = apply_encoder("homoglyph", "SELECT")
    assert out != "SELECT"
    # visually identical length, but not ASCII-identical
    assert len(out) == len("SELECT")
    assert out.encode("ascii", "replace").decode() != "SELECT" or out == "SELECT"


def test_unicode_fullwidth_encoder():
    out = apply_encoder("unicode_fullwidth", "<a>")
    assert out != "<a>"
    assert all(ord(c) >= 0xFF01 for c in out)


def test_graphql_transforms_registered_and_safe():
    assert "graphql_whitespace_vary" in RELEVANT.get("graphql", [])
    assert "graphql_introspection_bypass_char" in RELEVANT.get("graphql", [])
    out = TRANSFORMS["graphql_introspection_bypass_char"]("{__schema{types{name}}}")
    assert "__schema" in out  # still a valid-looking introspection query


def test_graphql_alias_wrap_preserves_braces():
    out = TRANSFORMS["graphql_alias_wrap"]("{user{id}}")
    assert out.startswith("{") and out.endswith("}") and "q:" in out


def test_oversize_pad_transforms_exceed_documented_cutoffs():
    from waftest.mutate.transforms import OVERSIZE_TRANSFORMS
    assert OVERSIZE_TRANSFORMS == [
        "oversize_pad_8kb", "oversize_pad_16kb", "oversize_pad_32kb",
        "oversize_pad_64kb", "oversize_pad_128kb", "oversize_pad_1mb",
    ]
    payload = "<script>alert(1)</script>"
    cutoffs = {"oversize_pad_8kb": 8 * 1024, "oversize_pad_16kb": 16 * 1024,
               "oversize_pad_1mb": 1024 * 1024}
    for name, cutoff in cutoffs.items():
        out = TRANSFORMS[name](payload)
        assert len(out) > cutoff
        assert out.endswith(payload)                 # payload itself unmodified
        assert out.index(payload) > cutoff            # payload STARTS past the cutoff


def test_build_chains_extra_transforms_are_single_plain_chains_not_combined():
    chains = build_chains("xss", depth=1, encoders=["url"], max_chains=100,
                          extra_transforms=["oversize_pad_8kb", "oversize_pad_16kb"])
    oversize_chains = [c for c in chains if c.transforms and c.transforms[0].startswith("oversize_pad")]
    assert len(oversize_chains) == 2
    for c in oversize_chains:
        assert c.encoder == "plain"          # never combined with another encoder
        assert len(c.transforms) == 1        # never combined with another transform


def test_build_chains_extra_transforms_survive_a_tight_max_chains_cap():
    # The explicit --oversize request must not be silently truncated away by
    # a small --max-chains that the (much larger) combinatorial set would fill.
    chains = build_chains("xss", depth=2, encoders=["plain", "url"], max_chains=3,
                          extra_transforms=["oversize_pad_8kb", "oversize_pad_16kb"])
    assert len(chains) == 3
    names = {c.transforms[0] for c in chains if c.transforms}
    assert "oversize_pad_8kb" in names and "oversize_pad_16kb" in names
