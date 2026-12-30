"""Tests for ImpersonateEngine (TLS/JA3-JA4 impersonation via the optional
curl_cffi dependency). No network: only the graceful-degradation path and
the adapter's shape are tested here — actual TLS fingerprinting needs a real
remote server and isn't something a unit test should depend on."""
import builtins
import sys

import pytest


def test_raises_helpful_runtime_error_when_curl_cffi_missing(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "curl_cffi":
            raise ImportError("No module named 'curl_cffi'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    # Force a fresh import of tls_engine so the module-level `import curl_cffi`
    # (none exists — it's imported inside __init__) isn't cached from a prior test.
    sys.modules.pop("waftest.tls_engine", None)
    from waftest.tls_engine import ImpersonateEngine

    with pytest.raises(RuntimeError, match="curl_cffi"):
        ImpersonateEngine()


def test_make_engine_in_cli_surfaces_missing_dependency_as_usage_error(monkeypatch):
    """cli._make_engine must propagate the RuntimeError (caught and reported
    to the user as a UsageError in bypass_cmd), not crash some other way."""
    import builtins as _builtins

    real_import = _builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "curl_cffi":
            raise ImportError("No module named 'curl_cffi'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(_builtins, "__import__", fake_import)
    sys.modules.pop("waftest.tls_engine", None)
    from waftest.cli import _make_engine

    with pytest.raises(RuntimeError, match="curl_cffi"):
        _make_engine(8, 15.0, 0.0, False, None, 1, impersonate="chrome124")


def test_make_engine_without_impersonate_returns_plain_engine():
    from waftest.cli import _make_engine
    from waftest.http_engine import Engine

    eng = _make_engine(8, 15.0, 0.0, False, None, 1)
    assert isinstance(eng, Engine)


def test_client_disables_redirects_like_the_default_engine(monkeypatch):
    """Regression test (pre-production audit finding): curl_cffi's
    AsyncSession defaults allow_redirects=True (up to 30 hops), unlike
    http_engine.Engine's explicit follow_redirects=False. Left at the
    default, a WAF/CDN that blocks via a redirect (e.g. a 302 to a
    challenge page) would be silently followed, and ResponseRecord would
    reflect the FINAL page instead of the actual first-hop response --
    skewing classify()/block_confidence() specifically under
    --impersonate. ImpersonateEngine.client() must pass
    allow_redirects=False explicitly."""
    import sys
    import types

    calls = {}

    class _FakeAsyncSession:
        def __init__(self, **kwargs):
            calls.update(kwargs)

    fake_curl_cffi = types.ModuleType("curl_cffi")
    fake_requests = types.ModuleType("curl_cffi.requests")
    fake_requests.AsyncSession = _FakeAsyncSession
    fake_curl_cffi.requests = fake_requests
    monkeypatch.setitem(sys.modules, "curl_cffi", fake_curl_cffi)
    monkeypatch.setitem(sys.modules, "curl_cffi.requests", fake_requests)
    sys.modules.pop("waftest.tls_engine", None)

    from waftest.tls_engine import ImpersonateEngine

    eng = ImpersonateEngine(impersonate="chrome124")
    eng.client({"X-Test": "1"})
    assert calls.get("allow_redirects") is False
