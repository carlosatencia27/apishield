import httpx
import pytest
import yaml
from starlette.testclient import TestClient

from apishield.fuzzer import FuzzError, run_fuzz, to_markdown

from conftest import ROOT, create_target


def users(pw):
    return {"a": ("ana", pw["ana"]), "b": ("bruno", pw["bruno"])}


def test_finds_exactly_the_planted_vulnerabilities(spec, pw):
    target = create_target(pw)
    rep = run_fuzz(spec, TestClient(target, raise_server_exceptions=False), users(pw))
    truth = yaml.safe_load((ROOT / "demo" / "target" / "vulns.yml").read_text(encoding="utf-8"))["vulnerable"]
    assert {(f["category"], f["method"], f["path"]) for f in rep["findings"]} == \
        {(v["category"], v["method"], v["path"]) for v in truth}
    exp = next(f for f in rep["findings"] if f["category"] == "exposicion")
    assert exp["severity"] == "alta" and exp["evidence"]["fields"] == ["password_hash"]
    # la asignación masiva se deshace: Ana sigue siendo cliente
    c = TestClient(target)
    tok = c.post("/login", json={"username": "ana", "password": pw["ana"]}).json()["token"]
    me = c.get("/me", headers={"authorization": f"Bearer {tok}"}).json()
    assert me["role"] == "customer" and me["name"] == "Ana Gómez"
    assert "API1:2023" in to_markdown(rep)


def test_nothing_left_behind_the_gateway(make_gateway, pw, spec):
    _, _, client = make_gateway()
    rep = run_fuzz(spec, client("172.16.0.50"), users(pw))
    assert rep["findings"] == [] and rep["summary"]["checks"] >= 25


def test_needs_working_test_users(spec, pw):
    with pytest.raises(FuzzError):
        run_fuzz(spec, TestClient(create_target(pw)), {"a": ("ana", "mala"), "b": ("bruno", pw["bruno"])})
    with pytest.raises(FuzzError):
        run_fuzz(spec, httpx.Client(base_url="http://x"), {"a": ("ana", "x")})
