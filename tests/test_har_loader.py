import json
import os

from waftest.har_loader import is_har, load_har_requests
from waftest.legit import load_legit_requests

SAMPLE_HAR = {
    "log": {
        "version": "1.2",
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://app.example.com/api/search?q=shoes",
                    "headers": [
                        {"name": "Host", "value": "app.example.com"},
                        {"name": "User-Agent", "value": "Mozilla/5.0"},
                        {"name": ":method", "value": "GET"},
                    ],
                },
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://app.example.com/api/orders",
                    "headers": [
                        {"name": "Content-Type", "value": "application/json"},
                    ],
                    "postData": {
                        "mimeType": "application/json",
                        "text": json.dumps({"item": "widget", "qty": 2}),
                    },
                },
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://app.example.com/api/form",
                    "headers": [],
                    "postData": {
                        "mimeType": "application/x-www-form-urlencoded",
                        "params": [{"name": "a", "value": "1"}, {"name": "b", "value": "2"}],
                    },
                },
            },
        ],
    }
}


def test_is_har_detects_shape():
    assert is_har(SAMPLE_HAR)
    assert not is_har({"info": {}, "item": []})
    assert not is_har([1, 2, 3])


def test_load_har_requests_basic_get():
    reqs = load_har_requests(SAMPLE_HAR)
    assert len(reqs) == 3
    r0 = reqs[0]
    assert r0.method == "GET"
    assert r0.url == "https://app.example.com/api/search?q=shoes"
    assert "Host" not in r0.headers  # hop-by-hop/connection headers stripped
    assert "User-Agent" in r0.headers


def test_load_har_requests_json_body_parsed():
    reqs = load_har_requests(SAMPLE_HAR)
    r1 = reqs[1]
    assert r1.method == "POST"
    assert r1.json_body == {"item": "widget", "qty": 2}


def test_load_har_requests_form_params():
    reqs = load_har_requests(SAMPLE_HAR)
    r2 = reqs[2]
    assert r2.data == {"a": "1", "b": "2"}


def test_load_legit_requests_autodetects_har_file(tmp_path):
    path = tmp_path / "session.har"
    path.write_text(json.dumps(SAMPLE_HAR), encoding="utf-8")
    reqs = load_legit_requests(str(path))
    assert len(reqs) == 3
    assert reqs[0].url.endswith("q=shoes")
