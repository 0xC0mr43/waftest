"""Tests for calibrate() -- in particular that BlockSignature.reset_is_block
reflects whether a connection reset was actually observed during
calibration, rather than always being forced True (a dead-code bug where
`reset_seen or True` always evaluated truthy regardless of reset_seen)."""
import asyncio

from waftest.calibrate import calibrate
from waftest.http_engine import ResponseRecord


class _NoResetEngine:
    """Never resets; attacks are distinguished from benign purely by status
    code, so reset_seen should end up False."""

    def client(self, base_headers=None):
        class _Noop:
            async def __aenter__(self):
                return None

            async def __aexit__(self, *a):
                return False
        return _Noop()

    async def send(self, client, **req):
        body = req.get("json", {}).get("q", "") if "json" in req else ""
        blocked = "<script" in str(req)
        return ResponseRecord(status=403 if blocked else 200,
                              body_len=10 if blocked else 200,
                              body_snippet="blocked" if blocked else "ok",
                              elapsed_ms=1.0, reset=False)


class _ResetEngine:
    """Resets the connection on every attack probe."""

    def client(self, base_headers=None):
        class _Noop:
            async def __aenter__(self):
                return None

            async def __aexit__(self, *a):
                return False
        return _Noop()

    async def send(self, client, **req):
        is_attack = any(tok in str(req) for tok in ("script", "UNION", "passwd", "cat ", "ENTITY"))
        if is_attack:
            return ResponseRecord(status=None, body_len=0, body_snippet="",
                                  elapsed_ms=1.0, reset=True)
        return ResponseRecord(status=200, body_len=200, body_snippet="ok",
                              elapsed_ms=1.0, reset=False)


def test_reset_is_block_false_when_no_reset_observed():
    cal = asyncio.run(calibrate(_NoResetEngine(), "http://t/x", "GET", "query", "q"))
    assert cal.signature.reset_is_block is False


def test_reset_is_block_true_when_reset_observed():
    cal = asyncio.run(calibrate(_ResetEngine(), "http://t/x", "GET", "query", "q"))
    assert cal.signature.reset_is_block is True
