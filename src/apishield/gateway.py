"""Gateway de seguridad: se pone delante de una API y hace cumplir su contrato OpenAPI.

Por cada petición, en este orden:
  1. cliente bloqueado (fuerza bruta)        → 403
  2. límite de peticiones por cliente         → 429
  3. ruta y método documentados               → 404 / 405
  4. tamaño del cuerpo                        → 413
  5. parámetros y cuerpo contra el esquema    → 400 (incluye campos de más: asignación masiva)
  6. token presente                           → 401
  7. rol y dueño del objeto (pregunta a la API quién es el token) → 403 / 404
Luego reenvía y revisa la respuesta: oculta errores 5xx, quita campos no documentados (exposición de datos)
y cuenta los logins fallidos por cliente para bloquear la fuerza bruta. Cada decisión queda como evento.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .schema import coerce, errors_for, filter_undocumented
from .spec import Spec


@dataclass
class Policy:
    rate_limit: int = 120          # peticiones por cliente…
    rate_window_s: int = 10        # …en esta ventana
    max_body_bytes: int = 64 * 1024
    login_failures: int = 5        # logins fallidos que activan el bloqueo…
    login_window_s: int = 300      # …dentro de esta ventana
    block_minutes: int = 15
    identity_cache_s: int = 30
    trusted_proxies: list[str] = field(default_factory=list)  # solo de estas IP se acepta X-Forwarded-For


def load_policy(path) -> Policy:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    unknown = set(data) - set(Policy.__dataclass_fields__)
    if unknown:
        raise ValueError(f"opciones desconocidas en la política: {sorted(unknown)}")
    return Policy(**data)


class MemoryBlocks:
    """Bloqueos en memoria (pruebas). En el laboratorio se usa la versión con base de datos."""

    def __init__(self):
        self.items: dict[str, tuple[float, str]] = {}

    def active(self, client: str, now: float) -> str | None:
        it = self.items.get(client)
        return it[1] if it and it[0] > now else None

    def add(self, client: str, reason: str, until: float) -> None:
        self.items[client] = (until, reason)


class Window:
    def __init__(self):
        self.hits: dict[str, deque] = defaultdict(deque)

    def add(self, key: str, now: float, window: float) -> int:
        q = self.hits[key]
        q.append(now)
        while q and q[0] <= now - window:
            q.popleft()
        if len(self.hits) > 50000:  # no crecer sin límite con IP falsas
            self.hits = defaultdict(deque, {key: q})
        return len(q)


def create_gateway(spec: Spec, upstream: str, policy: Policy | None = None,
                   sink: Callable[[dict], None] | None = None, blocks=None,
                   transport: httpx.AsyncBaseTransport | None = None, clock: Callable[[], float] = time.time) -> FastAPI:
    policy = policy or Policy()
    blocks = blocks if blocks is not None else MemoryBlocks()
    sink = sink or (lambda e: None)
    rate, fails = Window(), Window()
    idcache: dict[str, tuple[float, dict | None]] = {}
    ident_cfg = {"path": "/me", "id_field": "id", "role_field": "role", "admin_role": "admin", **(spec.identity or {})}
    http = httpx.AsyncClient(base_url=upstream, transport=transport, timeout=15.0)

    @asynccontextmanager
    async def lifespan(_app):
        yield
        await http.aclose()

    app = FastAPI(title="APIShield gateway", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    def client_of(request: Request) -> str:
        ip = request.client.host if request.client else "desconocido"
        if ip in policy.trusted_proxies:
            fwd = request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
            if fwd:
                ip = fwd[:64]
        return ip

    async def identity(token: str) -> dict | None:
        key, now = hashlib.sha256(token.encode()).hexdigest(), clock()
        hit = idcache.get(key)
        if hit and hit[0] > now:
            return hit[1]
        try:
            r = await http.get(ident_cfg["path"], headers={"authorization": f"Bearer {token}"})
            ident = r.json() if r.status_code == 200 else None
        except (httpx.HTTPError, ValueError):
            ident = None
        if len(idcache) > 10000:
            idcache.clear()
        idcache[key] = (now + policy.identity_cache_s, ident if isinstance(ident, dict) else None)
        return idcache[key][1]

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    async def gateway(request: Request, full_path: str):
        t0, now = time.perf_counter(), clock()
        path = "/" + full_path
        ev = {"ts": datetime.fromtimestamp(now, timezone.utc).isoformat(), "client": client_of(request),
              "method": request.method, "path": path[:300], "route": None, "subject": None}

        def finish(status: int, decision: str, rule: str, reason: str = "", payload=None, raw: Response | None = None):
            ev.update(status=status, decision=decision, rule=rule, reason=reason[:400],
                      latency_ms=round((time.perf_counter() - t0) * 1000, 1))
            try:
                sink(dict(ev))
            except Exception:  # noqa: BLE001 - registrar nunca debe tumbar el tráfico
                pass
            resp = raw if raw is not None else JSONResponse(
                payload if payload is not None else {"detail": reason}, status_code=status)
            resp.headers["X-APIShield-Decision"] = decision
            resp.headers["X-APIShield-Rule"] = rule
            return resp

        client = ev["client"]
        if why := blocks.active(client, now):
            return finish(403, "block", "blocked_client", f"cliente bloqueado: {why}")
        if rate.add(client, now, policy.rate_window_s) > policy.rate_limit:
            return finish(429, "block", "rate_limit", f"más de {policy.rate_limit} peticiones en {policy.rate_window_s} s")

        op, path_params, allowed = spec.match(request.method, path)
        if op is None:
            if allowed:
                return finish(405, "block", "method_not_allowed", f"método {request.method} no documentado en esta ruta")
            return finish(404, "block", "unknown_route", "ruta no documentada en el contrato OpenAPI")
        ev["route"] = op.path

        raw_body = await request.body()
        if len(raw_body) > policy.max_body_bytes:
            return finish(413, "block", "body_too_large", f"cuerpo de más de {policy.max_body_bytes} bytes")

        problems: list[str] = []
        for p in op.params:
            loc, name, schema = p.get("in"), p.get("name"), p.get("schema") or {}
            if loc not in ("path", "query"):
                continue  # cabeceras y cookies no se validan (ver limitaciones)
            raw = path_params.get(name) if loc == "path" else request.query_params.get(name)
            if raw is None:
                if p.get("required") or loc == "path":
                    problems.append(f"falta el parámetro {name}")
                continue
            problems += [f"{name}: {m}" for m in errors_for(coerce(raw, schema), schema)]
        known_q = {p["name"] for p in op.params if p.get("in") == "query"}
        if extra := sorted(set(request.query_params) - known_q):
            problems.append(f"parámetros no documentados: {', '.join(extra)[:120]}")
        if any(len(request.query_params.getlist(k)) > 1 for k in known_q):
            problems.append("parámetro repetido")
        body = None
        if op.body is not None:
            if raw_body.strip():
                try:
                    body = json.loads(raw_body)
                except ValueError:
                    problems.append("el cuerpo no es JSON válido")
                else:
                    problems += errors_for(body, op.body)
            elif op.body_required:
                problems.append("falta el cuerpo JSON")
        elif raw_body.strip():
            problems.append("esta operación no acepta cuerpo")
        if problems:
            return finish(400, "block", "invalid_request", "petición fuera del contrato: " + "; ".join(problems[:3]))

        auth = request.headers.get("authorization", "")
        token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        if op.secured and not token:
            return finish(401, "block", "missing_token", "esta operación exige token")
        role, owner = op.ext.get("role"), op.ext.get("owner_field")
        ident, is_admin = None, False
        if token and (role or owner):
            ident = await identity(token)
            if ident is None:
                return finish(401, "block", "invalid_token", "token inválido o vencido")
            ev["subject"] = str(ident.get(ident_cfg["id_field"]))[:64]
            is_admin = ident.get(ident_cfg["role_field"]) == ident_cfg["admin_role"]
            if role and ident.get(ident_cfg["role_field"]) != role:
                return finish(403, "block", "role_required", f"la operación exige el rol {role}")

        headers = {"authorization": f"Bearer {token}"} if token else {}
        content = None
        if body is not None:
            content, headers["content-type"] = json.dumps(body).encode(), "application/json"
        query = [(k, v) for k, v in request.query_params.multi_items() if k in known_q]
        try:
            try:
                up = await http.request(request.method, path, params=query, content=content, headers=headers)
            except (httpx.ReadError, httpx.RemoteProtocolError):
                if request.method not in ("GET", "HEAD"):  # solo se repite lo que es seguro repetir
                    raise
                up = await http.request(request.method, path, params=query, content=content, headers=headers)
        except httpx.HTTPError:
            return finish(502, "block", "upstream_error", "la API no responde")

        if op.ext.get("kind") == "login" and up.status_code == 401:
            n = fails.add(client, now, policy.login_window_s)
            if n >= policy.login_failures:
                why = f"fuerza bruta: {n} logins fallidos en {policy.login_window_s // 60} min"
                blocks.add(client, why, now + policy.block_minutes * 60)
                return finish(401, "block", "bruteforce", f"{why}; cliente bloqueado {policy.block_minutes} min",
                              payload={"detail": "credenciales inválidas"})
        if up.status_code >= 500:
            return finish(502, "block", "upstream_error", "la API falló; el gateway oculta el detalle del error",
                          payload={"detail": "error del servicio"})
        if "application/json" not in up.headers.get("content-type", ""):
            return finish(up.status_code, "allow", "ok",
                          raw=Response(up.content, status_code=up.status_code, media_type=up.headers.get("content-type")))
        try:
            data = up.json()
        except ValueError:
            return finish(502, "block", "upstream_error", "la API devolvió JSON inválido", payload={"detail": "error del servicio"})

        decision, rule, reason = "allow", "ok", ""
        if 200 <= up.status_code < 300:
            if owner and ident is not None and not is_admin:
                me = ident.get(ident_cfg["id_field"])
                if isinstance(data, dict) and data.get(owner) != me:
                    return finish(404, "block", "bola", "el objeto pertenece a otro usuario (BOLA)",
                                  payload={"detail": "no encontrado"})
                if isinstance(data, list):
                    kept = [x for x in data if isinstance(x, dict) and x.get(owner) == me]
                    if len(kept) != len(data):
                        decision, rule = "modify", "bola"
                        reason = f"se quitaron {len(data) - len(kept)} objetos de otros usuarios"
                        data = kept
            data, removed = filter_undocumented(data, op.response_schema(up.status_code))
            if removed:
                decision, rule = "modify", "undocumented_fields"
                reason = "campos no documentados quitados de la respuesta: " + ", ".join(sorted(set(removed)))
        return finish(up.status_code, decision, rule, reason, payload=data)

    return app
