"""Tests for API-shaped injection points (no network)."""
import json as _json

import pytest

from waftest.http_engine import API_POINTS, INJECTION_POINTS, build_request


def test_api_points_subset_of_all():
    assert set(API_POINTS).issubset(set(INJECTION_POINTS))


def test_json_nested_structure():
    req = build_request("GET", "http://t/api", "PL", "json_nested", "name")
    assert req["method"] == "POST"
    assert req["json"] == {"data": {"attributes": {"name": "PL"}}}


def test_json_array_structure():
    req = build_request("GET", "http://t/api", "PL", "json_array", "ids")
    assert req["json"] == {"ids": ["PL"]}


def test_json_key_puts_payload_as_key():
    req = build_request("GET", "http://t/api", "evil", "json_key", "x")
    assert req["json"] == {"evil": "x"}


def test_xml_body_has_payload_and_content_type():
    req = build_request("GET", "http://t/api", "<x>&", "xml_body", "data")
    body = req["content"].decode()
    assert "<data><x>&</data>" in body
    assert req["headers"]["Content-Type"] == "application/xml"


def test_soap_body_envelope():
    req = build_request("GET", "http://t/api", "PL", "soap_body", "op")
    body = req["content"].decode()
    assert "soap:Envelope" in body and "<op>PL</op>" in body
    assert "SOAPAction" in req["headers"]


def test_graphql_injects_into_argument_and_escapes():
    req = build_request("GET", "http://t/graphql", 'a"b\\c', "graphql", "search")
    q = req["json"]["query"]
    assert "search(input:" in q
    # the embedded quote and backslash are escaped
    assert '\\"' in q and "\\\\" in q


def test_multipart_uses_files():
    req = build_request("GET", "http://t/upload", "PL", "multipart", "file")
    assert req["method"] == "POST"
    assert req["files"]["file"] == (None, "PL")


@pytest.mark.parametrize("point", API_POINTS)
def test_every_api_point_builds(point):
    req = build_request("GET", "http://t/api", "payload", point, "p")
    assert req["method"] == "POST"
    assert req["url"].startswith("http://t/")
