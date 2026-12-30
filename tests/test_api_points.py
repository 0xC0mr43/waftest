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


def test_multipart_filename_rfc2231_uses_filename_star():
    req = build_request("GET", "http://t/upload", "evil.php", "multipart_filename_rfc2231", "file")
    body = req["content"].decode()
    assert "filename*=UTF-8''evil.php" in body
    # the Content-Disposition line uses ONLY the RFC 2231 extended form —
    # no legacy filename= on the same line, which is the whole point of
    # this probe (see CVE-2026-104269/GHSA-5pww-8rfg-9crf in http_engine.py)
    cd_line = next(line for line in body.split("\r\n") if "Content-Disposition" in line)
    assert "filename=" not in cd_line.split("filename*=")[0]
    assert "multipart/form-data" in req["headers"]["Content-Type"]


def test_multipart_crlf_nonfile_embeds_crlf_in_value():
    req = build_request("GET", "http://t/api", "ABCDEF", "multipart_crlf_nonfile", "note")
    body = req["content"].decode()
    assert "\r\n" in body
    # the payload's two halves are both present, split by the smuggled CRLF
    assert "ABC" in body and "DEF" in body


def test_header_websocket_upgrade_sets_handshake_headers():
    req = build_request("GET", "http://t/api?x=1", "PL", "header_websocket_upgrade", "q")
    assert req["headers"]["Connection"] == "Upgrade"
    assert req["headers"]["Upgrade"] == "websocket"
    assert "q=PL" in req["url"]


def test_query_hpp_triple_splits_into_three_occurrences():
    req = build_request("GET", "http://t/api", "ABCDEFGHI", "query_hpp_triple", "q")
    # three occurrences of q= in the query string
    assert req["url"].count("q=") == 3


def test_body_chunked_sends_transfer_encoding_and_omits_content_length():
    import httpx
    from waftest.http_engine import _ChunkedBody

    req = build_request("GET", "http://t/api", "<script>alert(1)</script>", "body_chunked", "q")
    assert isinstance(req["content"], _ChunkedBody)
    sent = httpx.Request(**req)
    assert sent.headers["transfer-encoding"] == "chunked"
    assert "content-length" not in sent.headers


def test_chunked_body_is_safely_re_iterable_for_engine_retries():
    """Engine.send() reuses the same req dict across retry attempts -- a
    plain generator would be exhausted after the first send and silently
    ship an empty body on retry."""
    from waftest.http_engine import _ChunkedBody

    body = _ChunkedBody(b"hello")
    assert b"".join(iter(body)) == b"hello"
    assert b"".join(iter(body)) == b"hello"  # second iteration, same result


def test_multipart_boundary_trailing_pads_declared_value_only():
    req = build_request("GET", "http://t/upload", "PL", "multipart_boundary_trailing", "f")
    assert req["headers"]["Content-Type"].endswith(' "')  # trailing space INSIDE the closing quote
    body = req["content"].decode()
    assert "--waftestBoundaryTrailing\r\n" in body  # body delimiter has NO trailing space


def test_multipart_lf_only_uses_bare_lf():
    req = build_request("GET", "http://t/upload", "PL", "multipart_lf_only", "f")
    body = req["content"].decode()
    assert "\r\n" not in body
    assert "\n" in body


def test_multipart_content_disposition_dup_has_two_headers_different_names():
    req = build_request("GET", "http://t/upload", "PL", "multipart_content_disposition_dup", "f")
    body = req["content"].decode()
    assert body.count("Content-Disposition:") == 2
    assert 'name="f_decoy"' in body
    assert 'name="f"' in body


def test_json_unicode_escape_key_escapes_every_character():
    req = build_request("GET", "http://t/api", "ab", "json_unicode_escape_key", "q")
    body = req["content"].decode()
    # 'a' and 'b' are plain ASCII -- a literal key would show them as-is;
    # here even plain ASCII letters must be \u-escaped
    assert "ab" not in body
    assert "\\u0061\\u0062" in body
    import json as _json
    parsed = _json.loads(body)
    assert parsed == {"ab": "x"}  # a compliant parser decodes it back correctly


def test_json_unicode_escape_key_handles_astral_characters():
    """A payload containing a character outside the BMP must be encoded as
    a proper UTF-16 surrogate pair, same as the JSON spec requires -- a
    naive single \\uXXXX per character would mis-encode it."""
    req = build_request("GET", "http://t/api", "\U0001F600", "json_unicode_escape_key", "q")  # 😀
    body = req["content"].decode()
    import json as _json
    parsed = _json.loads(body)
    assert "\U0001F600" in parsed
