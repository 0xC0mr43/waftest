"""Tests for OpenAPI/Swagger spec -> LegitRequest conversion (no network)."""
from waftest.openapi_loader import is_openapi_spec, load_openapi_requests

OPENAPI3_SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.example.com/v1"}],
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer"},
        }
    },
    "security": [{"bearerAuth": []}],
    "paths": {
        "/users/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True,
                            "schema": {"type": "integer", "example": 42}}],
            "get": {
                "operationId": "getUser",
                "summary": "Fetch a user",
            },
        },
        "/users": {
            "post": {
                "operationId": "createUser",
                "parameters": [{"name": "dry_run", "in": "query", "required": True,
                                "schema": {"type": "boolean"}}],
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string", "example": "Ada"},
                                    "age": {"type": "integer"},
                                },
                            }
                        }
                    }
                },
            }
        },
    },
}

SWAGGER2_SPEC = {
    "swagger": "2.0",
    "host": "api.example.com",
    "basePath": "/v1",
    "schemes": ["https"],
    "securityDefinitions": {"apiKey": {"type": "apiKey", "name": "X-API-Key", "in": "header"}},
    "security": [{"apiKey": []}],
    "paths": {
        "/ping": {"get": {"operationId": "ping"}},
    },
}


def test_is_openapi_spec_detects_v3_and_v2():
    assert is_openapi_spec(OPENAPI3_SPEC)
    assert is_openapi_spec(SWAGGER2_SPEC)
    assert not is_openapi_spec({"info": {}, "item": []})  # Postman, not OpenAPI
    assert not is_openapi_spec({"requests": []})


def test_openapi3_path_param_substituted():
    reqs = load_openapi_requests(OPENAPI3_SPEC)
    get_user = next(r for r in reqs if r.name == "getUser")
    assert get_user.url == "https://api.example.com/v1/users/42"
    assert get_user.method == "GET"
    assert get_user.headers["Authorization"] == "Bearer REPLACE_ME_TOKEN"


def test_openapi3_required_query_param_and_json_body_from_schema():
    reqs = load_openapi_requests(OPENAPI3_SPEC)
    create_user = next(r for r in reqs if r.name == "createUser")
    assert "dry_run=" in create_user.url
    assert create_user.method == "POST"
    assert create_user.json_body == {"name": "Ada", "age": 1}


def test_swagger2_base_url_and_apikey_header():
    reqs = load_openapi_requests(SWAGGER2_SPEC)
    ping = next(r for r in reqs if r.name == "ping")
    assert ping.url == "https://api.example.com/v1/ping"
    assert ping.headers["X-API-Key"] == "REPLACE_ME_API_KEY"


def test_dummy_value_respects_example_over_type_default():
    reqs = load_openapi_requests(OPENAPI3_SPEC)
    create_user = next(r for r in reqs if r.name == "createUser")
    assert create_user.json_body["name"] == "Ada"  # from schema "example"
