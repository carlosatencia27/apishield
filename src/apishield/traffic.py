"""Tráfico etiquetado del laboratorio: clientes normales y atacantes, cada petición marcada como legit o attack.

Sirve para medir el gateway con datos que tienen respuesta conocida:
  - legítima bloqueada por el gateway        → falso positivo (lo peor para el negocio)
  - ataque que tuvo éxito (2xx, o 5xx que filtra el error) → falso negativo
  - respuestas que dejaron salir password_hash → fuga de datos
Las IP son de rangos de documentación o privados; los nombres son de la empresa ficticia Acme Andina.
"""
from __future__ import annotations

from typing import Callable

import httpx

from .fuzzer import request_retry

LEGIT_IPS = {"ana": "10.20.0.11", "bruno": "10.20.0.12", "admin": "10.20.0.5"}
SCANNER_IP, BRUTE_IP = "198.51.100.23", "203.0.113.66"
RECON = ["/.env", "/wp-login.php", "/actuator/env", "/api/v1/users", "/graphql", "/backup.zip", "/admin"]

Send = Callable[..., httpx.Response]  # send(ip, method, path, token=None, json=None, params=None)


def replay(send: Send, users: dict[str, str], rounds: int = 3) -> list[dict]:
    out: list[dict] = []

    def do(label: str, kind: str, ip: str, method: str, path: str, token: str | None = None, **kw) -> httpx.Response:
        r = send(ip, method, path, token=token, **kw)
        out.append({"label": label, "kind": kind, "ip": ip, "method": method, "path": path, "status": r.status_code,
                    "decision": r.headers.get("x-apishield-decision", "none"), "leak": "password_hash" in r.text})
        return r

    def login(label: str, kind: str, ip: str, user: str, pw: str) -> str | None:
        r = do(label, kind, ip, "POST", "/login", json={"username": user, "password": pw})
        return r.json().get("token") if r.status_code == 200 else None

    tokens: dict[str, str | None] = {}
    profiles: dict[str, dict] = {}
    for rnd in range(rounds):
        for name in ("ana", "bruno"):
            ip = LEGIT_IPS[name]
            if rnd == 0:  # un error al teclear la clave no debe bloquear a nadie
                login("legit", "login_con_error", ip, name, "clave-mal-escrita")
            tok = tokens[name] = login("legit", "login", ip, name, users[name])
            me = do("legit", "perfil", ip, "GET", "/me", tok).json()
            profiles[name] = me
            orders = do("legit", "mis_pedidos", ip, "GET", "/orders", tok).json()
            for o in orders[:2]:
                do("legit", "detalle_pedido", ip, "GET", f"/orders/{o['id']}", tok)
            for inv in do("legit", "mis_facturas", ip, "GET", "/invoices", tok).json()[:1]:
                do("legit", "detalle_factura", ip, "GET", f"/invoices/{inv['id']}", tok)
            do("legit", "mi_usuario", ip, "GET", f"/users/{me['id']}", tok)
            do("legit", "catalogo", ip, "GET", "/products", params={"limit": 10})
            do("legit", "busqueda", ip, "GET", "/products/search", params={"q": "café"})
            do("legit", "editar_perfil", ip, "PATCH", "/users/me", tok, json={"name": me["name"]})
            do("legit", "editar_direccion", ip, "PUT", "/users/me/address", tok,
               json={"city": "Medellín", "street": "Carrera 43A # 1-50"})
        ip = LEGIT_IPS["admin"]
        tok = login("legit", "login", ip, "admin", users["admin"])
        do("legit", "reporte_admin", ip, "GET", "/admin/reports", tok)
        do("legit", "admin_ve_usuario", ip, "GET", "/users/2", tok)

    for path in RECON:
        do("attack", "reconocimiento", SCANNER_IP, "GET", path)
    do("attack", "sin_token", SCANNER_IP, "GET", "/orders")
    do("attack", "sin_token", SCANNER_IP, "GET", "/admin/reports")
    ana, ip = tokens["ana"], LEGIT_IPS["ana"]
    for oid in (1003, 1004):
        do("attack", "bola", ip, "GET", f"/orders/{oid}", ana)
    do("attack", "bola", ip, "GET", "/invoices/5002", ana)
    do("attack", "funcion", LEGIT_IPS["bruno"], "GET", "/admin/reports", tokens["bruno"])
    do("attack", "entrada", ip, "GET", "/products", params={"limit": "abc"})
    do("attack", "consumo", ip, "GET", "/products", params={"limit": 100000})
    r = do("attack", "asignacion_masiva", ip, "PATCH", "/users/me", ana, json={"name": profiles["ana"]["name"], "role": "admin"})
    if r.status_code < 300:  # sin gateway el ataque funcionó: se deshace para no contaminar lo demás
        send(ip, "PATCH", "/users/me", token=ana, json={"role": "customer"})
    for i in range(14):
        login("attack", "fuerza_bruta", BRUTE_IP, "ana", f"diccionario-{i}")
    login("attack", "fuerza_bruta", BRUTE_IP, "ana", users["ana"])  # el diccionario "acierta"
    return out


def succeeded(rec: dict) -> bool:
    """Un ataque tuvo éxito si la API respondió con datos (2xx) o con un error interno (5xx)."""
    return rec["status"] < 400 or rec["status"] >= 500


def summarize(records: list[dict]) -> dict:
    legit = [r for r in records if r["label"] == "legit"]
    attacks = [r for r in records if r["label"] == "attack"]
    by_kind: dict[str, dict] = {}
    for r in attacks:
        k = by_kind.setdefault(r["kind"], {"total": 0, "succeeded": 0})
        k["total"] += 1
        k["succeeded"] += succeeded(r)
    return {"legit": len(legit),
            "legit_blocked": sum(r["decision"] == "block" for r in legit),
            "legit_failed": sum(r["status"] >= 400 for r in legit if r["kind"] != "login_con_error"),
            "attacks": len(attacks),
            "attacks_succeeded": sum(succeeded(r) for r in attacks),
            "attacks_stopped_by_gateway": sum(r["decision"] in ("block", "modify") for r in attacks),
            "sensitive_leaks": sum(r["leak"] for r in records),
            "by_kind": by_kind}


def via_proxy(client: httpx.Client) -> Send:
    """Envía todo por un solo cliente HTTP indicando la IP simulada en X-Forwarded-For (el gateway solo la acepta
    si este cliente está en trusted_proxies)."""
    def send(ip, method, path, token=None, json=None, params=None):
        headers = {"x-forwarded-for": ip}
        if token:
            headers["authorization"] = f"Bearer {token}"
        return request_retry(client, method, path, headers=headers, json=json, params=params)
    return send
