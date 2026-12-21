"""API de la tienda en línea de Acme Andina — VULNERABLE A PROPÓSITO, solo para el laboratorio local.

Fallas sembradas (vulns.yml las lista para medir el fuzzer):
  - GET /orders/{id}       no revisa de quién es el pedido (BOLA)
  - PATCH /users/me        acepta el campo role (asignación masiva)
  - GET /users/{id}        devuelve password_hash (exposición de datos)
  - POST /login            sin límite de intentos (fuerza bruta)
  - GET /products          convierte limit sin validar: limit=abc da error 500
  - GET /admin/reports     no pide token ni rol
Controles bien hechos (el fuzzer NO debe marcarlos): GET /invoices/{id}, PUT /users/me/address, /products/search, /me.
Las contraseñas de prueba se generan al azar en el volumen de secretos; nunca están en el repositorio.
"""
from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

NAMES = ["Café de origen", "Chocolate 70 %", "Panela orgánica", "Arepa de maíz", "Bocadillo veleño", "Aguacate hass",
         "Queso campesino", "Mango tommy", "Granadilla", "Pan de yuca"]


def lab_passwords() -> dict[str, str]:
    raw = os.environ.get("TARGET_USERS", "")
    f = os.environ.get("TARGET_USERS_FILE")
    if not raw and f and Path(f).exists():
        raw = Path(f).read_text(encoding="utf-8").strip()
    return dict(p.split("=", 1) for p in raw.split(",") if "=" in p)


class Login(BaseModel):
    username: str
    password: str


class Address(BaseModel):
    model_config = ConfigDict(extra="ignore")  # bien hecho: los campos de más se ignoran
    city: str = Field(max_length=60)
    street: str = Field(max_length=120)


def create_target(passwords: dict[str, str] | None = None) -> FastAPI:
    pw = passwords or lab_passwords()
    if not {"ana", "bruno", "admin"} <= pw.keys():
        raise RuntimeError("faltan las contraseñas del laboratorio (TARGET_USERS o TARGET_USERS_FILE)")
    salt = secrets.token_hex(8)

    def digest(p: str) -> str:
        return hashlib.sha256((salt + p).encode()).hexdigest()

    users = {
        1: {"id": 1, "username": "ana", "name": "Ana Gómez", "email": "ana.gomez@clientes.acme-andina.test", "role": "customer"},
        2: {"id": 2, "username": "bruno", "name": "Bruno Rojas", "email": "bruno.rojas@clientes.acme-andina.test", "role": "customer"},
        3: {"id": 3, "username": "admin", "name": "Administración Tienda", "email": "tienda@acme-andina.test", "role": "admin"},
    }
    for u in users.values():
        u["password_hash"] = digest(pw[u["username"]])
        u["address"] = {"city": "Bogotá", "street": "Calle 10 # 4-21"}
    orders = {1001: {"id": 1001, "customer_id": 1, "total": 125000, "status": "entregado"},
              1002: {"id": 1002, "customer_id": 1, "total": 48000, "status": "en camino"},
              1003: {"id": 1003, "customer_id": 2, "total": 310000, "status": "entregado"},
              1004: {"id": 1004, "customer_id": 2, "total": 17500, "status": "pagado"}}
    invoices = {5001: {"id": 5001, "customer_id": 1, "amount": 125000},
                5002: {"id": 5002, "customer_id": 2, "amount": 310000}}
    products = [{"id": i, "name": f"{NAMES[i % len(NAMES)]} #{i}", "price": 1500 * i} for i in range(1, 41)]
    tokens: dict[str, int] = {}

    app = FastAPI(title="Tienda Acme Andina (vulnerable a propósito)", docs_url=None, redoc_url=None)

    def public(u: dict) -> dict:
        return {k: u[k] for k in ("id", "username", "name", "email", "role")}

    def current(authorization: str | None = Header(None)) -> dict:
        tok = (authorization or "").removeprefix("Bearer ").strip()
        if tok not in tokens:
            raise HTTPException(401, "token inválido")
        return users[tokens[tok]]

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/login")
    def login(body: Login):  # VULNERABLE: no limita los intentos
        u = next((u for u in users.values() if u["username"] == body.username), None)
        if not u or not secrets.compare_digest(u["password_hash"], digest(body.password)):
            raise HTTPException(401, "credenciales inválidas")
        t = secrets.token_urlsafe(24)
        tokens[t] = u["id"]
        return {"token": t}

    @app.get("/me")
    def me(u=Depends(current)):
        return public(u)

    @app.patch("/users/me")
    def update_me(body: dict, u=Depends(current)):  # VULNERABLE: asignación masiva (acepta role)
        for k in ("name", "email", "role"):
            if k in body:
                u[k] = body[k]
        return public(u)

    @app.put("/users/me/address")
    def update_address(body: Address, u=Depends(current)):
        u["address"] = body.model_dump()
        return u["address"]

    @app.get("/users/{user_id}")
    def get_user(user_id: int, u=Depends(current)):  # controla el acceso, pero VULNERABLE: devuelve password_hash
        if user_id != u["id"] and u["role"] != "admin":
            raise HTTPException(403, "sin permiso")
        if user_id not in users:
            raise HTTPException(404, "no existe")
        return {k: v for k, v in users[user_id].items() if k != "address"}

    @app.get("/orders")
    def list_orders(u=Depends(current)):
        return [o for o in orders.values() if o["customer_id"] == u["id"]]

    @app.get("/orders/{order_id}")
    def get_order(order_id: int, u=Depends(current)):  # VULNERABLE: BOLA, no revisa el dueño
        if order_id not in orders:
            raise HTTPException(404, "no existe")
        return orders[order_id]

    @app.get("/invoices")
    def list_invoices(u=Depends(current)):
        return [i for i in invoices.values() if i["customer_id"] == u["id"]]

    @app.get("/invoices/{invoice_id}")
    def get_invoice(invoice_id: int, u=Depends(current)):  # bien hecho
        inv = invoices.get(invoice_id)
        if not inv or (inv["customer_id"] != u["id"] and u["role"] != "admin"):
            raise HTTPException(404, "no existe")
        return inv

    @app.get("/products")
    def list_products(limit: str = "10"):  # VULNERABLE: int() sin validar → 500; tampoco pone tope
        return products[: int(limit)]

    @app.get("/products/search")
    def search(q: str = Query("", max_length=50)):
        return [p for p in products if q.lower() in p["name"].lower()][:20]

    @app.get("/admin/reports")
    def reports():  # VULNERABLE: no pide token ni rol de administrador
        return {"sales_total": sum(o["total"] for o in orders.values()), "customers": 2}

    return app
