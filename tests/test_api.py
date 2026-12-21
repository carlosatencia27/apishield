import time

import pytest
from starlette.testclient import TestClient

from apishield_api.db import make_session_factory
from apishield_api.gateway_app import DbStore
from apishield_api.main import create_app

ING = "ingesta-" + "x" * 30
TOK = {"camila": "c" * 24, "laura": "l" * 24}


@pytest.fixture
def env(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'a.db'}"
    monkeypatch.setenv("APISHIELD_INGEST_TOKEN", ING)
    monkeypatch.setenv("APISHIELD_ANALYSTS", ",".join(f"{k}={v}" for k, v in TOK.items()))
    return url, TestClient(create_app(url)), make_session_factory(url)


def h(tok):
    return {"authorization": f"Bearer {tok}"}


def test_gateway_events_and_blocks_reach_the_panel(env):
    url, c, Session = env
    store = DbStore(Session, start=False)
    store({"ts": "2026-12-21T10:00:00+00:00", "client": "198.51.100.23", "subject": None, "method": "GET", "path": "/.env",
           "route": None, "status": 404, "decision": "block", "rule": "unknown_route", "reason": "ruta no documentada",
           "latency_ms": 0.4})
    store.add("203.0.113.66", "fuerza bruta: 5 logins fallidos", time.time() + 600)
    assert store.active("203.0.113.66", time.time())  # vale de inmediato, antes de guardarse
    store.flush()
    s = c.get("/api/summary").json()
    assert s["requests"] == 1 and s["by_rule"] == {"unknown_route": 1} and s["active_blocks"] == 1
    assert c.get("/api/events", params={"decision": "block"}).json()[0]["path"] == "/.env"
    store.reload()
    assert store.active("203.0.113.66", time.time())


def test_release_needs_analyst_and_reaches_the_gateway(env):
    url, c, Session = env
    store = DbStore(Session, start=False)
    store.add("203.0.113.66", "fuerza bruta", time.time() + 600)
    store.flush()
    bid = c.get("/api/blocks").json()[0]["id"]
    assert c.post(f"/api/blocks/{bid}/release", json={"reason": "era la oficina"}).status_code == 401
    assert c.post(f"/api/blocks/{bid}/release", json={"reason": "era la oficina"}, headers=h(ING)).status_code == 401
    r = c.post(f"/api/blocks/{bid}/release", json={"reason": "era la oficina de Medellín"}, headers=h(TOK["laura"]))
    assert r.status_code == 200 and r.json()["released_by"] == "laura" and not r.json()["active"]
    assert c.post(f"/api/blocks/{bid}/release", json={"reason": "otra vez"}, headers=h(TOK["laura"])).status_code == 409
    store.reload()
    assert store.active("203.0.113.66", time.time()) is None
    assert c.get("/api/audit").json()[0]["actor"] == "laura"


def test_runs_need_ingest_token_and_valid_shape(env):
    _, c, _ = env
    rep = {"findings": [{"category": "bola"}], "summary": {"findings": 1}}
    assert c.post("/api/runs", json={"kind": "fuzz", "label": "x", "report": rep}).status_code == 401
    assert c.post("/api/runs", json={"kind": "fuzz", "label": "x", "report": rep}, headers=h(TOK["camila"])).status_code == 401
    assert c.post("/api/runs", json={"kind": "fuzz", "label": "x", "report": {}}, headers=h(ING)).status_code == 422
    assert c.post("/api/runs", json={"kind": "otro", "label": "x", "report": rep}, headers=h(ING)).status_code == 422
    r = c.post("/api/runs", json={"kind": "fuzz", "label": "sin gateway", "report": rep}, headers=h(ING))
    assert r.status_code == 201
    assert c.get("/api/summary").json()["latest_runs"]["fuzz:sin gateway"]["summary"] == {"findings": 1}
    assert c.get(f"/api/runs/{r.json()['id']}").json()["report"] == rep


def test_contract_lists_protections(env):
    _, c, _ = env
    ops = {f"{o['method']} {o['path']}": o for o in c.get("/api/contract").json()}
    assert ops["GET /admin/reports"]["role"] == "admin" and ops["GET /orders/{id}"]["owner_field"] == "customer_id"
    assert ops["POST /login"]["login"] and not ops["GET /products"]["secured"]


def test_secrets_never_default(tmp_path, monkeypatch):
    monkeypatch.delenv("APISHIELD_INGEST_TOKEN", raising=False)
    monkeypatch.delenv("APISHIELD_INGEST_TOKEN_FILE", raising=False)
    c = TestClient(create_app(f"sqlite:///{tmp_path / 'b.db'}"))
    assert c.post("/api/runs", json={"kind": "fuzz", "label": "x", "report": {}}, headers=h("")).status_code == 401
