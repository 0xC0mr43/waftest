"""Tests for the multi-target/credentials loader (no network)."""
import base64

import pytest

from waftest.legit import LegitRequest
from waftest.targets import load_targets, load_targets_from_api_file, load_targets_from_requests


def test_load_targets_yaml_list(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "- name: staging\n  target: https://staging.example.com\n"
        "- name: prod\n  target: https://api.example.com\n",
        encoding="utf-8",
    )
    targets = load_targets(str(f))
    assert len(targets) == 2
    assert targets[0].name == "staging"
    assert targets[0].target == "https://staging.example.com"


def test_bearer_auth_becomes_authorization_header(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "- target: https://api.example.com\n"
        "  auth: {type: bearer, token: abc123}\n",
        encoding="utf-8",
    )
    t = load_targets(str(f))[0]
    assert t.headers["Authorization"] == "Bearer abc123"


def test_basic_auth_base64_encodes_credentials(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "- target: https://api.example.com\n"
        "  auth: {type: basic, username: svc, password: secret}\n",
        encoding="utf-8",
    )
    t = load_targets(str(f))[0]
    expected = "Basic " + base64.b64encode(b"svc:secret").decode()
    assert t.headers["Authorization"] == expected


def test_apikey_auth_custom_header_name(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "- target: https://api.example.com\n"
        "  auth: {type: apikey, header: X-Custom-Key, value: zzz}\n",
        encoding="utf-8",
    )
    t = load_targets(str(f))[0]
    assert t.headers["X-Custom-Key"] == "zzz"


def test_cookie_auth_default_name(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "- target: https://api.example.com\n"
        "  auth: {type: cookie, value: sess-val}\n",
        encoding="utf-8",
    )
    t = load_targets(str(f))[0]
    assert t.headers["Cookie"] == "session=sess-val"


def test_explicit_headers_merge_with_auth_headers(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "- target: https://api.example.com\n"
        "  auth: {type: bearer, token: abc}\n"
        "  headers: {X-Tenant: tenant-a}\n",
        encoding="utf-8",
    )
    t = load_targets(str(f))[0]
    assert t.headers["Authorization"] == "Bearer abc"
    assert t.headers["X-Tenant"] == "tenant-a"


def test_name_defaults_to_target_when_missing(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text("- target: https://api.example.com\n", encoding="utf-8")
    t = load_targets(str(f))[0]
    assert t.name == "https://api.example.com"


def test_targets_wrapper_dict_form(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "targets:\n  - target: https://a.example.com\n  - target: https://b.example.com\n",
        encoding="utf-8",
    )
    targets = load_targets(str(f))
    assert len(targets) == 2


def test_missing_target_key_raises(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text("- name: broken\n", encoding="utf-8")
    with pytest.raises(ValueError, match="target"):
        load_targets(str(f))


def test_unknown_auth_type_raises(tmp_path):
    f = tmp_path / "targets.yaml"
    f.write_text(
        "- target: https://api.example.com\n  auth: {type: oauth2}\n", encoding="utf-8",
    )
    with pytest.raises(ValueError, match="auth.type"):
        load_targets(str(f))


def test_load_targets_from_requests_keeps_each_operations_own_method():
    reqs = [
        LegitRequest(name="search", method="get", url="/api/search?q=x"),
        LegitRequest(name="createUser", method="post", url="/api/users"),
    ]
    specs = load_targets_from_requests(reqs, base_target="https://api.example.com")
    assert [s.method for s in specs] == ["GET", "POST"]
    assert specs[0].target == "https://api.example.com/api/search?q=x"
    assert specs[1].target == "https://api.example.com/api/users"


def test_load_targets_from_requests_keeps_absolute_url_as_is():
    reqs = [LegitRequest(name="abs", method="get", url="https://other.example.com/x")]
    specs = load_targets_from_requests(reqs, base_target="https://api.example.com")
    assert specs[0].target == "https://other.example.com/x"


def test_load_targets_from_requests_merges_base_headers_under_request_headers():
    reqs = [LegitRequest(name="r", method="get", url="/x", headers={"Authorization": "Bearer real"})]
    specs = load_targets_from_requests(reqs, base_target="https://api.example.com",
                                       base_headers={"Authorization": "Bearer base", "X-Extra": "1"})
    assert specs[0].headers["Authorization"] == "Bearer real"  # request-specific header wins
    assert specs[0].headers["X-Extra"] == "1"


def test_load_targets_from_requests_names_are_unique_even_for_same_operation():
    reqs = [LegitRequest(name="dup", method="get", url="/x"),
            LegitRequest(name="dup", method="get", url="/y")]
    specs = load_targets_from_requests(reqs)
    assert specs[0].name != specs[1].name


def test_load_targets_from_api_file_reads_an_openapi_spec(tmp_path):
    import json
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/search": {"get": {"operationId": "search", "responses": {"200": {}}}},
            "/users": {"post": {"operationId": "createUser", "responses": {"200": {}}}},
        },
    }
    f = tmp_path / "api.json"
    f.write_text(json.dumps(spec), encoding="utf-8")
    specs = load_targets_from_api_file(str(f), base_target="https://api.example.com")
    assert {s.method for s in specs} == {"GET", "POST"}
    assert all(s.target.startswith("https://api.example.com/") for s in specs)


def test_load_targets_from_api_file_raises_on_empty_spec(tmp_path):
    import json
    f = tmp_path / "empty.json"
    f.write_text(json.dumps({"openapi": "3.0.0", "paths": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match="No requests"):
        load_targets_from_api_file(str(f), base_target="https://api.example.com")
