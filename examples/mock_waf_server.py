"""A deliberately-naive mock WAF, for demoing and self-testing waftest.

It blocks requests whose query string or body contains obvious attack
substrings (case-sensitive, no decoding) and returns 403 with a block page.
Because its inspection is naive, URL-encoded / case-mutated / comment-split
payloads slip through — exactly the bypasses waftest is built to find.

Run:  python examples/mock_waf_server.py --port 8080
Then: waftest bypass --target http://127.0.0.1:8080/search --authorize --limit 10
"""
from __future__ import annotations

import argparse
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Naive signatures — raw substring / simple regex, no normalisation.
BLOCK_PATTERNS = [
    re.compile(r"<script"),
    re.compile(r"onerror="),
    re.compile(r"union select", re.I),
    re.compile(r"' or '1'='1"),
    re.compile(r"\.\./\.\./"),
    re.compile(r"/etc/passwd"),
    re.compile(r";\s*cat "),
    re.compile(r"<!ENTITY"),
    re.compile(r"\{\{7\*7\}\}"),
]

BLOCK_PAGE = b"<html><body><h1>403 Forbidden</h1><p>Request blocked by WAF. Incident ID: 42</p></body></html>"


def _blocked(raw: str) -> bool:
    return any(p.search(raw) for p in BLOCK_PATTERNS)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _respond(self, raw: str):
        if _blocked(raw):
            self.send_response(403)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "mock-waf/1.0")
            self.end_headers()
            self.wfile.write(BLOCK_PAGE)
        else:
            body = b"<html><body>OK: request accepted and processed.</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)

    def do_GET(self):
        self._respond(self.path)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        self._respond(self.path + "\n" + body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"mock WAF listening on http://{args.host}:{args.port}/ (Ctrl-C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
