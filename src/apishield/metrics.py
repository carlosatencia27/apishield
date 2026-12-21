"""Métricas TP/FP del laboratorio, sin Docker: API de prueba, gateway, fuzzer y tráfico en memoria.

1. Fuzzer contra la API sin protección → se compara con demo/target/vulns.yml (verdad conocida).
2. Fuzzer contra la misma API detrás del gateway → hallazgos que quedan.
3. Tráfico etiquetado sin y con gateway → ataques que tienen éxito, legítimas bloqueadas y fugas de datos.
Falla (passed = false) si el fuzzer se equivoca o el gateway deja pasar un ataque o bloquea a un cliente normal.
"""
from __future__ import annotations

import importlib.util
import secrets
from pathlib import Path

import httpx
import yaml
from starlette.testclient import TestClient

from .fuzzer import run_fuzz
from .gateway import Policy, create_gateway, load_policy
from .spec import load_spec
from .traffic import replay, summarize


def _target_factory(root: Path):
    spec = importlib.util.spec_from_file_location("apishield_demo_target", root / "demo" / "target" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.create_target


def _clients(app) -> dict:
    cache: dict[str, TestClient] = {}

    def send(ip, method, path, token=None, json=None, params=None):
        c = cache.setdefault(ip, TestClient(app, client=(ip, 50000), raise_server_exceptions=False))
        headers = {"authorization": f"Bearer {token}"} if token else {}
        return c.request(method, path, headers=headers, json=json, params=params)
    return send


def compute(root: Path | str = ".", policy: Policy | None = None, truth_path: Path | None = None) -> dict:
    root = Path(root)
    create_target = _target_factory(root)
    spec = load_spec(root / "demo" / "target" / "openapi.yaml")
    policy = policy or load_policy(root / "policy.yml")
    truth = yaml.safe_load((truth_path or root / "demo" / "target" / "vulns.yml").read_text(encoding="utf-8"))
    expected = {(v["category"], v["method"], v["path"]) for v in truth["vulnerable"]}
    pw = {u: secrets.token_urlsafe(12) for u in ("ana", "bruno", "admin")}
    users = {"a": ("ana", pw["ana"]), "b": ("bruno", pw["bruno"]), "admin": ("admin", pw["admin"])}

    def gateway():
        return create_gateway(spec, "http://tienda", policy, transport=httpx.ASGITransport(
            app=create_target(pw), raise_app_exceptions=False))

    direct = run_fuzz(spec, TestClient(create_target(pw), raise_server_exceptions=False), users)
    shielded = run_fuzz(spec, TestClient(gateway(), client=("172.16.0.50", 40000), raise_server_exceptions=False), users)

    found = {(f["category"], f["method"], f["path"]) for f in direct["findings"]}
    checked = {(c["category"], c["method"], c["path"]) for c in direct["checks"]}
    tp, fp, fn = found & expected, found - expected, expected - found
    tn = checked - found - expected
    fuzz = {"tp": len(tp), "fp": len(fp), "fn": len(fn), "tn": len(tn),
            "precision": round(len(tp) / len(found), 3) if found else 0.0,
            "recall": round(len(tp) / len(expected), 3) if expected else 1.0,
            "fp_items": sorted(map(" ".join, fp)), "fn_items": sorted(map(" ".join, fn)),
            "requests": direct["requests"]}
    traffic_direct = summarize(replay(_clients(create_target(pw)), pw))
    traffic_gateway = summarize(replay(_clients(gateway()), pw))
    return {"fuzzer": fuzz,
            "gateway": {"findings_without_gateway": len(direct["findings"]),
                        "findings_with_gateway": len(shielded["findings"]),
                        "residual": sorted(f"{f['category']} {f['method']} {f['path']}" for f in shielded["findings"])},
            "traffic_without_gateway": traffic_direct,
            "traffic_with_gateway": traffic_gateway}


def passed(m: dict) -> bool:
    t = m["traffic_with_gateway"]
    return (m["fuzzer"]["fp"] == 0 and m["fuzzer"]["fn"] == 0
            and m["gateway"]["findings_with_gateway"] == 0
            and t["legit_blocked"] == 0 and t["legit_failed"] == 0
            and t["attacks_succeeded"] == 0 and t["sensitive_leaks"] == 0)
