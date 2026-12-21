import pytest

from apishield.schema import coerce, errors_for, example, filter_undocumented
from apishield.spec import Spec, SpecError


def test_literal_routes_win_over_templates(spec):
    op, params, _ = spec.match("PATCH", "/users/me")
    assert op.path == "/users/me" and params == {}
    op, params, _ = spec.match("GET", "/users/7")
    assert op.path == "/users/{id}" and params == {"id": "7"}


def test_method_not_documented_and_unknown_route(spec):
    op, _, allowed = spec.match("DELETE", "/orders/1")
    assert op is None and allowed == ["GET"]
    assert spec.match("GET", "/.env") == (None, {}, [])
    assert spec.match("GET", "/orders/1/../../admin")[0] is None  # [^/]+ no cruza segmentos


def test_refs_are_resolved_and_login_and_identity_found(spec):
    op = spec.op("GET", "/orders/{id}")
    assert op.params[0]["schema"]["type"] == "integer" and "customer_id" in op.response_schema(200)["properties"]
    assert spec.login.path == "/login" and spec.identity["path"] == "/me"
    assert not spec.op("GET", "/products").secured and spec.op("GET", "/me").secured


@pytest.mark.parametrize("ref", ["https://evil.example/schema.json", "#/components/schemas/NoExiste"])
def test_external_or_missing_refs_are_rejected(ref):
    doc = {"openapi": "3.1.0", "paths": {"/x": {"get": {"responses": {"200": {"content": {"application/json": {
        "schema": {"$ref": ref}}}}}}}}}
    with pytest.raises(SpecError):
        Spec(doc)


def test_circular_ref_is_rejected():
    doc = {"openapi": "3.1.0", "components": {"schemas": {"A": {"$ref": "#/components/schemas/B"},
                                                          "B": {"$ref": "#/components/schemas/A"}}},
           "paths": {"/x": {"get": {"responses": {"200": {"content": {"application/json": {
               "schema": {"$ref": "#/components/schemas/A"}}}}}}}}}
    with pytest.raises(SpecError):
        Spec(doc)


def test_schema_helpers():
    assert coerce("12", {"type": "integer"}) == 12 and coerce("12a", {"type": "integer"}) == "12a"
    assert errors_for({"a": 1, "role": "admin"}, {"type": "object", "properties": {"a": {"type": "integer"}},
                                                  "additionalProperties": False})
    data, removed = filter_undocumented([{"id": 1, "password_hash": "x", "n": {"ok": 1, "secreto": 2}}],
                                        {"type": "array", "items": {"properties": {"id": {}, "n": {"properties": {"ok": {}}}}}})
    assert data == [{"id": 1, "n": {"ok": 1}}] and removed == ["n.secreto", "password_hash"]
    assert example({"type": "object", "properties": {"e": {"type": "string", "format": "email"}, "n": {"type": "integer",
                                                                                                     "minimum": 3}}}) == \
        {"e": "fuzz@acme-andina.test", "n": 3}
