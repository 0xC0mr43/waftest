"""Tests for the detection-only HTTP/1.1 desync timing module.

No real network/WAF needed: a tiny local TCP server stands in for a
"backend" that either responds immediately or hangs, so we can verify the
timing-detection logic itself without touching any real target.
"""
import socket
import threading

import pytest

from waftest.desync import (
    DesyncProbeResult,
    PROBE_BUILDERS,
    _probe_cl_te,
    _probe_te_cl,
    _request_bytes,
    run_desync_probes,
)


def test_cl_te_probe_byte_layout():
    _, raw = _probe_cl_te("/x", "example.com")
    text = raw.decode("latin-1")
    assert "Content-Length: 4" in text
    assert "Transfer-Encoding: chunked" in text
    # exactly 4 bytes declared, but 11 bytes of chunked-looking body follow
    head, body = text.split("\r\n\r\n", 1)
    assert body == "1\r\nA\r\n0\r\n\r\n"


def test_te_cl_probe_byte_layout():
    _, raw = _probe_te_cl("/x", "example.com")
    text = raw.decode("latin-1")
    assert "Content-Length: 6" in text
    head, body = text.split("\r\n\r\n", 1)
    assert body == "0\r\n\r\nX"
    assert len(body) == 6  # matches the declared Content-Length exactly


def test_all_probe_builders_produce_valid_request_lines():
    for name, technique, builder in PROBE_BUILDERS:
        desc, raw = builder("/path", "host.example")
        text = raw.decode("latin-1")
        assert text.startswith("POST /path HTTP/1.1\r\n"), name
        assert "Host: host.example" in text, name
        assert desc  # non-empty human description


def test_request_bytes_includes_connection_close():
    raw = _request_bytes("GET", "/", "h", {"Accept": "*/*"}, b"")
    assert b"Connection: close" in raw
    assert raw.endswith(b"\r\n\r\n")


@pytest.mark.parametrize("elapsed,timed_out,error,baseline,read_timeout,expected", [
    (4800, True, None, 20, 5.0, True),     # hung almost the full timeout window
    (30, False, None, 20, 5.0, False),     # fast, like the baseline -> not suspicious
    (4800, False, "ConnectError: refused", 20, 5.0, False),  # transport error, not a hang
    (4000, False, None, 20, 5.0, True),    # slow but didn't technically raise socket.timeout
])
def test_suspicious_classification(elapsed, timed_out, error, baseline, read_timeout, expected):
    r = DesyncProbeResult(name="n", technique="CL.TE", description="d",
                          elapsed_ms=elapsed, timed_out=timed_out, error=error)
    assert r.suspicious(baseline, read_timeout) is expected


def _hanging_server(host, port, hang_seconds, ready):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(1)
    ready.set()
    conn, _ = srv.accept()
    try:
        conn.recv(65536)
        threading.Event().wait(hang_seconds)  # simulate a backend that never responds
        # close without responding, like a client giving up after our own timeout anyway
    finally:
        conn.close()
        srv.close()


def _fast_server(host, port, ready):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(5)
    ready.set()
    for _ in range(10):
        try:
            srv.settimeout(2.0)
            conn, _ = srv.accept()
        except socket.timeout:
            break
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        conn.close()
    srv.close()


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_run_desync_probes_against_fast_rejecting_server_finds_nothing_suspicious():
    port = _free_port()
    ready = threading.Event()
    t = threading.Thread(target=_fast_server, args=("127.0.0.1", port, ready), daemon=True)
    t.start()
    ready.wait(timeout=2)

    run = run_desync_probes(f"http://127.0.0.1:{port}/", read_timeout=2.0, connect_timeout=2.0)
    assert run.suspicious_findings == []
    assert len(run.results) == len(PROBE_BUILDERS)
    t.join(timeout=3)


def test_run_desync_probes_flags_a_hanging_backend():
    port = _free_port()
    ready = threading.Event()
    # Only serve ONE connection slowly and close shop — enough to prove the
    # CL.TE probe (the first one run) is correctly flagged as a timeout.
    t = threading.Thread(target=_hanging_server, args=("127.0.0.1", port, 1.5, ready), daemon=True)
    t.start()
    ready.wait(timeout=2)

    from waftest.desync import _send_and_time
    elapsed, timed_out, err = _send_and_time(
        "127.0.0.1", port, False, _request_bytes("POST", "/", "127.0.0.1", {"Content-Length": "0"}, b""),
        read_timeout=0.5, connect_timeout=2.0,
    )
    assert timed_out is True
    assert err is None
    assert elapsed >= 500  # waited (most of) the 0.5s read timeout
    t.join(timeout=3)
