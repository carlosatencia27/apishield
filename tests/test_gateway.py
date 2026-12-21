from apishield.gateway import MemoryBlocks, Policy, create_gateway

from conftest import create_target, login


def test_unknown_route_and_method_are_blocked_and_logged(make_gateway):
    _, events, client = make_gateway()
    c = client("198.51.100.23")
    r = c.get("/.env")
    assert r.status_code == 404 and r.headers["x-apishield-rule"] == "unknown_route"
    assert c.delete("/orders/1001").status_code == 405
    assert [e["rule"] for e in events] == ["unknown_route", "method_not_allowed"]
    assert events[0]["client"] == "198.51.100.23" and events[0]["decision"] == "block"


def test_mass_assignment_and_bad_input_are_rejected_before_reaching_the_api(make_gateway, pw):
    _, events, client = make_gateway()
    c = client()
    h = login(c, "ana", pw["ana"])
    r = c.patch("/users/me", json={"name": "Ana", "role": "admin"}, headers=h)
    assert r.status_code == 400 and "role" in r.json()["detail"]
    assert c.get("/me", headers=h).json()["role"] == "customer"
    assert c.get("/products", params={"limit": "abc"}).status_code == 400   # sin gateway: error 500
    assert c.get("/products", params={"limit": 100000}).status_code == 400  # por encima del máximo del contrato
    assert c.get("/products", params={"limit": 5, "debug": "1"}).status_code == 400
    assert c.get("/products", params=[("limit", 5), ("limit", 6)]).status_code == 400
    assert len(c.get("/products", params={"limit": 5}).json()) == 5


def test_token_and_role_are_enforced(make_gateway, pw):
    _, _, client = make_gateway()
    c = client()
    assert c.get("/admin/reports").status_code == 401                       # sin gateway: 200
    r = c.get("/admin/reports", headers=login(c, "bruno", pw["bruno"]))
    assert r.status_code == 403 and r.headers["x-apishield-rule"] == "role_required"
    assert c.get("/admin/reports", headers=login(c, "admin", pw["admin"])).status_code == 200
    assert c.get("/admin/reports", headers={"authorization": "Bearer inventado-123"}).status_code == 401


def test_bola_is_blocked_but_owner_and_admin_can_read(make_gateway, pw):
    _, events, client = make_gateway()
    c = client()
    ana = login(c, "ana", pw["ana"])
    assert c.get("/orders/1001", headers=ana).status_code == 200
    r = c.get("/orders/1003", headers=ana)                                  # pedido de Bruno; sin gateway: 200
    assert r.status_code == 404 and r.json() == {"detail": "no encontrado"} and events[-1]["rule"] == "bola"
    assert events[-1]["subject"] == "1"
    assert c.get("/orders/1003", headers=login(c, "admin", pw["admin"])).status_code == 200


def test_undocumented_fields_are_removed_from_responses(make_gateway, pw):
    _, events, client = make_gateway()
    c = client()
    r = c.get("/users/1", headers=login(c, "ana", pw["ana"]))
    assert r.status_code == 200 and "password_hash" not in r.text and r.json()["username"] == "ana"
    assert r.headers["x-apishield-decision"] == "modify" and "password_hash" in events[-1]["reason"]


def test_bruteforce_blocks_only_the_attacker(make_gateway, pw):
    _, events, client = make_gateway(Policy(login_failures=5))
    atk, ana = client("203.0.113.66"), client("10.20.0.11")
    assert ana.post("/login", json={"username": "ana", "password": "mal-escrita"}).status_code == 401
    codes = [atk.post("/login", json={"username": "ana", "password": f"x{i}"}).status_code for i in range(7)]
    assert codes == [401] * 5 + [403, 403]
    assert atk.post("/login", json={"username": "ana", "password": pw["ana"]}).status_code == 403  # ni con la clave
    assert any(e["rule"] == "bruteforce" for e in events)
    assert ana.post("/login", json={"username": "ana", "password": pw["ana"]}).status_code == 200   # la clienta no


def test_block_expires(make_gateway):
    t = [1000.0]
    _, _, client = make_gateway(Policy(login_failures=2, block_minutes=1), clock=lambda: t[0])
    c = client("203.0.113.66")
    for i in range(3):
        c.post("/login", json={"username": "ana", "password": f"x{i}"})
    assert c.get("/products").status_code == 403
    t[0] += 61
    assert c.get("/products").status_code == 200


def test_forwarded_for_only_from_trusted_proxy(make_gateway):
    _, events, client = make_gateway(Policy(trusted_proxies=["172.30.84.50"]))
    client("10.9.9.9").get("/products", headers={"x-forwarded-for": "1.2.3.4"})
    client("172.30.84.50").get("/products", headers={"x-forwarded-for": "1.2.3.4, 203.0.113.9"})
    assert [e["client"] for e in events] == ["10.9.9.9", "203.0.113.9"]


def test_rate_limit_and_body_size(make_gateway, pw):
    _, _, client = make_gateway(Policy(rate_limit=5, max_body_bytes=200))
    c = client()
    codes = [c.get("/products").status_code for _ in range(6)]
    assert codes[-1] == 429 and codes[:5] == [200] * 5
    c2 = client("10.20.0.12")
    assert c2.post("/login", content=b'{"username":"' + b"a" * 400 + b'"}',
                   headers={"content-type": "application/json"}).status_code == 413


def test_upstream_errors_are_hidden(spec, pw):
    import httpx
    from fastapi import FastAPI
    from starlette.testclient import TestClient
    broken = FastAPI()

    @broken.get("/products")
    def boom():
        raise RuntimeError("Traceback con ruta interna /srv/app.py y clave de base de datos")
    events = []
    gw = create_gateway(spec, "http://x", sink=events.append,
                        transport=httpx.ASGITransport(app=broken, raise_app_exceptions=False))
    r = TestClient(gw).get("/products")
    assert r.status_code == 502 and r.json() == {"detail": "error del servicio"} and events[-1]["rule"] == "upstream_error"
    events.clear()
    down = create_gateway(spec, "http://127.0.0.1:1", sink=events.append)
    assert TestClient(down).get("/products").status_code == 502


def test_sink_failure_never_breaks_traffic(spec, pw):
    import httpx
    from starlette.testclient import TestClient

    def bad_sink(e):
        raise OSError("disco lleno")
    gw = create_gateway(spec, "http://t", sink=bad_sink, blocks=MemoryBlocks(),
                        transport=httpx.ASGITransport(app=create_target(pw)))
    assert TestClient(gw).get("/products").status_code == 200
