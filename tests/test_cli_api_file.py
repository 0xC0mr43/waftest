"""Regression tests for scan's --api-file option-validation (no network):
these two checks must fire as usage errors, not fall through to the
HTTP engine with a relative/ambiguous target and hang."""
import json

from click.testing import CliRunner

from waftest.cli import cli


def _write_spec(tmp_path):
    spec = {
        "openapi": "3.0.0",
        "paths": {"/x": {"get": {"operationId": "x", "responses": {"200": {}}}}},
    }
    f = tmp_path / "api.json"
    f.write_text(json.dumps(spec), encoding="utf-8")
    return str(f)


def test_scan_api_file_without_target_is_a_usage_error(tmp_path):
    spec_path = _write_spec(tmp_path)
    result = CliRunner().invoke(cli, ["scan", "--api-file", spec_path, "--authorize"])
    assert result.exit_code != 0
    assert "--target" in result.output


def test_scan_api_file_and_targets_file_together_is_a_usage_error(tmp_path):
    spec_path = _write_spec(tmp_path)
    result = CliRunner().invoke(cli, [
        "scan", "--target", "https://example.com", "--api-file", spec_path,
        "--targets-file", spec_path, "--authorize",
    ])
    assert result.exit_code != 0
    assert "not both" in result.output
