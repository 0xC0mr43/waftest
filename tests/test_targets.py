"""Tests for the multi-target/credentials loader (no network)."""
import base64

import pytest

from waftest.targets import load_targets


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
