import importlib.util
import secrets
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from apishield.gateway import Policy, create_gateway
from apishield.spec import load_spec

ROOT = Path(__file__).resolve().parents[1]
_s = importlib.util.spec_from_file_location("apishield_demo_target", ROOT / "demo" / "target" / "app.py")
target_mod = importlib.util.module_from_spec(_s)
_s.loader.exec_module(target_mod)
create_target = target_mod.create_target


@pytest.fixture(scope="session")
def spec():
    return load_spec(ROOT / "demo" / "target" / "openapi.yaml")


@pytest.fixture
def pw():
    return {u: secrets.token_urlsafe(12) for u in ("ana", "bruno", "admin")}


@pytest.fixture
def make_gateway(spec, pw):
    """Gateway delante de una tienda nueva; devuelve (gateway, eventos, cliente(ip))."""
    def make(policy=None, blocks=None, clock=None):
        events = []
        kw = {"clock": clock} if clock else {}
        gw = create_gateway(spec, "http://tienda", policy or Policy(), sink=events.append, blocks=blocks,
                            transport=httpx.ASGITransport(app=create_target(pw), raise_app_exceptions=False), **kw)

        def client(ip="10.20.0.11"):
            return TestClient(gw, client=(ip, 50000), raise_server_exceptions=False)
        return gw, events, client
    return make


def login(c, user, password):
    r = c.post("/login", json={"username": user, "password": password})
    assert r.status_code == 200, r.text
    return {"authorization": f"Bearer {r.json()['token']}"}
