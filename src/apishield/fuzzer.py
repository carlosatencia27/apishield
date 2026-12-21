"""Fuzzer de seguridad que genera sus pruebas a partir del contrato OpenAPI.

Con dos usuarios normales (a y b) prueba, por cada operación del contrato:
  auth            una operación protegida que responde sin token                  (OWASP API2:2023)
  funcion         una operación con x-apishield.role que responde a un cliente    (API5:2023)
  bola            el usuario a lee un objeto del usuario b (ids de las listas)    (API1:2023)
  exposicion      la respuesta trae campos que el contrato no documenta           (API3:2023)
  entrada         una entrada inválida produce un error 500                       (API8:2023)
  mass_assignment el usuario a logra cambiar role/is_admin enviando campos de más (API3:2023)
  fuerza_bruta    el login acepta muchos intentos fallidos sin frenar             (API4:2023)
Solo para APIs propias o de laboratorio: hace peticiones reales y cambia datos (y los restaura cuando puede).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import httpx

from .schema import SENSITIVE, example, filter_undocumented
from .spec import Operation, Spec

CATEGORIES = {
    "bola": ("API1:2023", "alta", "El usuario puede leer objetos de otro usuario (BOLA)"),
    "auth": ("API2:2023", "alta", "Operación protegida que responde sin token"),
    "mass_assignment": ("API3:2023", "alta", "Asignación masiva: acepta campos privilegiados que no están en el contrato"),
    "exposicion": ("API3:2023", "media", "La respuesta trae campos que el contrato no documenta"),
    "fuerza_bruta": ("API4:2023", "media", "El login no limita los intentos fallidos"),
    "funcion": ("API5:2023", "alta", "Función de administración accesible sin el rol requerido"),
    "entrada": ("API8:2023", "media", "Una entrada inválida produce un error 500"),
}
PRIVILEGED = {"role": "admin", "is_admin": True, "credit_limit": 99999999}


class FuzzError(RuntimeError):
    pass


def request_retry(client: httpx.Client, method: str, path: str, **kw) -> httpx.Response:
    """Una API que falla suele cortar la conexión que el cliente iba a reutilizar: se reintenta una vez."""
    try:
        return client.request(method, path, **kw)
    except (httpx.ReadError, httpx.RemoteProtocolError, httpx.WriteError):
        pass
    try:
        return client.request(method, path, **kw)
    except (httpx.ReadError, httpx.RemoteProtocolError, httpx.WriteError) as e:
        # la API se cayó al responder: cuenta como error del servidor (599, fuera del rango HTTP normal)
        return httpx.Response(599, json={"detail": f"la API cortó la conexión ({type(e).__name__})"})


@dataclass
class Finding:
    category: str
    method: str
    path: str
    owasp: str
    severity: str
    title: str
    detail: str
    evidence: dict = field(default_factory=dict)


class Fuzzer:
    def __init__(self, spec: Spec, client: httpx.Client, users: dict[str, tuple[str, str]], bruteforce_attempts: int = 12):
        if not {"a", "b"} <= users.keys():
            raise FuzzError("hacen falta dos usuarios normales: a y b")
        self.spec, self.client, self.users, self.attempts = spec, client, users, bruteforce_attempts
        self.requests, self.findings, self.checks = 0, [], []
        self.ident = {"path": "/me", "id_field": "id", **(spec.identity or {})}

    def call(self, method: str, path: str, token: str | None = None, **kw) -> httpx.Response:
        self.requests += 1
        headers = {"authorization": f"Bearer {token}"} if token else {}
        return request_retry(self.client, method, path, headers=headers, **kw)

    def record(self, category: str, op: Operation, vulnerable: bool, detail: str = "", evidence: dict | None = None,
               severity: str | None = None):
        self.checks.append({"category": category, "method": op.method, "path": op.path,
                            "result": "vulnerable" if vulnerable else "ok"})
        if vulnerable:
            owasp, sev, title = CATEGORIES[category]
            self.findings.append(Finding(category, op.method, op.path, owasp, severity or sev, title, detail, evidence or {}))

    def login(self, username: str, password: str) -> str | None:
        op = self.spec.login
        if op is None:
            raise FuzzError("el contrato no marca ninguna operación con x-apishield.kind: login")
        r = self.call(op.method, op.path, json={"username": username, "password": password})
        return (r.json() or {}).get("token") if r.status_code == 200 else None

    def run(self) -> dict:
        started = datetime.now(timezone.utc).isoformat()
        tok = {k: self.login(*v) for k, v in self.users.items()}
        if not tok["a"] or not tok["b"]:
            raise FuzzError("no pude iniciar sesión con los usuarios de prueba a y b")
        me_a = self.call("GET", self.ident["path"], tok["a"]).json()
        gets = [o for o in self.spec.ops if o.method == "GET"]
        ids: dict[str, dict[str, list]] = {}
        for op in gets:  # colecciones con detalle: /orders y /orders/{id}
            if "{" not in op.path and any(o.path.startswith(op.path + "/{") for o in gets):
                ids[op.path] = {}
                for who in ("a", "b"):
                    r = self.call("GET", op.path, tok[who])
                    items = r.json() if r.status_code == 200 and isinstance(r.json(), list) else []
                    ids[op.path][who] = [x["id"] for x in items if isinstance(x, dict) and "id" in x]

        def fill(op: Operation, who: str = "a") -> str:
            parent = op.path.split("/{")[0]
            value = (ids.get(parent, {}).get(who) or [None])[0]
            if value is None:
                value = me_a.get(self.ident["id_field"], 1) if parent == "/users" else 1
            path = op.path
            for name in [p["name"] for p in op.params if p.get("in") == "path"]:
                path = path.replace("{" + name + "}", str(value))
            return path

        for op in self.spec.ops:
            if op is self.spec.login:
                continue
            if op.method == "GET" and op.responses:
                r = self.call("GET", fill(op), tok["a"])
                if r.status_code == 200 and "json" in r.headers.get("content-type", ""):
                    _, removed = filter_undocumented(r.json(), op.response_schema(200))
                    sens = [x for x in removed if SENSITIVE.search(x)]
                    self.record("exposicion", op, bool(removed), f"campos no documentados: {', '.join(removed)}",
                                {"status": r.status_code, "fields": removed}, "alta" if sens else "baja")
            if op.secured:
                r = self.call(op.method, fill(op), json=example(op.body) if op.body else None)
                self.record("auth", op, r.status_code < 400, f"respondió {r.status_code} sin token",
                            {"status": r.status_code})
            if op.ext.get("role"):
                r = self.call(op.method, fill(op), tok["a"])
                self.record("funcion", op, r.status_code < 400,
                            f"un cliente sin el rol {op.ext['role']} recibió {r.status_code}", {"status": r.status_code})
            parent = op.path.split("/{")[0]
            if op.method == "GET" and "{" in op.path and parent in ids:
                theirs = [i for i in ids[parent].get("b", []) if i not in ids[parent].get("a", [])]
                if theirs:
                    path = fill(op, "b")
                    r = self.call("GET", path, tok["a"])
                    self.record("bola", op, r.status_code < 400,
                                f"el usuario a leyó {path}, que es del usuario b ({r.status_code})",
                                {"status": r.status_code, "path": path})
            self._input(op, tok["a"], fill(op))
        for op in self.spec.ops:
            if op.method in ("PATCH", "PUT", "POST") and op.body and op is not self.spec.login:
                self._mass_assignment(op, tok["a"], me_a)
        if self.spec.login:
            self._bruteforce(self.spec.login)
        by_cat: dict[str, int] = {}
        for f in self.findings:
            by_cat[f.category] = by_cat.get(f.category, 0) + 1
        return {"tool": "apishield-fuzz", "api": self.spec.title, "target": str(self.client.base_url),
                "started": started, "finished": datetime.now(timezone.utc).isoformat(), "requests": self.requests,
                "findings": [asdict(f) for f in self.findings], "checks": self.checks,
                "summary": {"findings": len(self.findings), "checks": len(self.checks), "by_category": by_cat}}

    def _input(self, op: Operation, token: str, path: str):
        tries = []
        for p in op.params:
            sch, loc, name = p.get("schema") or {}, p.get("in"), p.get("name")
            bad = "abc" if sch.get("type") in ("integer", "number") else "A" * (sch.get("maxLength", 200) + 100)
            if loc == "query":
                tries.append({"params": {name: bad}, "path": path})
            elif loc == "path":
                tries.append({"path": op.path.replace("{" + name + "}", bad if sch.get("type") != "string" else "x")})
        if op.body and isinstance(op.body.get("properties"), dict):
            for k, s in op.body["properties"].items():
                body = example(op.body)
                body[k] = "abc" if s.get("type") in ("integer", "number", "boolean") else 12345
                tries.append({"json": body, "path": path})
        if not tries:
            return
        worst = None
        for t in tries:
            r = self.call(op.method, t.pop("path"), token, **t)
            if r.status_code >= 500:
                worst = {"status": r.status_code, "sent": {k: str(v)[:80] for k, v in t.items()}}
                break
        self.record("entrada", op, worst is not None, f"error {worst['status']} con {worst['sent']}" if worst else "",
                    worst or {})

    def _mass_assignment(self, op: Operation, token: str, me: dict):
        props = op.body.get("properties") or {}
        base = {k: me.get(k, v) for k, v in example(op.body).items()}
        injected = {k: v for k, v in PRIVILEGED.items() if k not in props}
        if not injected:
            return
        r = self.call(op.method, op.path, token, json={**base, **injected})
        seen = r.json() if r.status_code < 300 and "json" in r.headers.get("content-type", "") else {}
        if r.status_code < 300:
            check = self.call("GET", op.path if self.spec.op("GET", op.path) else self.ident["path"], token)
            if check.status_code == 200 and isinstance(check.json(), dict):
                seen = {**(seen if isinstance(seen, dict) else {}), **check.json()}
        changed = {k: v for k, v in injected.items() if isinstance(seen, dict) and seen.get(k) == v}
        self.record("mass_assignment", op, bool(changed), f"el usuario cambió {', '.join(changed)} enviando campos de más",
                    {"status": r.status_code, "changed": list(changed)})
        if changed:  # deja la cuenta como estaba
            self.call(op.method, op.path, token, json={**base, **{k: me.get(k) for k in changed if k in me}})

    def _bruteforce(self, op: Operation):
        user = self.users["a"][0]
        codes = [self.call(op.method, op.path, json={"username": user, "password": f"incorrecta-{i}"}).status_code
                 for i in range(self.attempts)]
        stopped = any(c in (403, 423, 429) for c in codes)
        self.record("fuerza_bruta", op, not stopped,
                    f"{self.attempts} intentos fallidos seguidos sin bloqueo (códigos: {sorted(set(codes))})",
                    {"codes": codes})


def run_fuzz(spec: Spec, client: httpx.Client, users: dict[str, tuple[str, str]], bruteforce_attempts: int = 12) -> dict:
    return Fuzzer(spec, client, users, bruteforce_attempts).run()


def to_markdown(report: dict) -> str:
    lines = [f"# APIShield · fuzzing de {report['api']}", "",
             f"Objetivo: `{report['target']}` · {report['requests']} peticiones · "
             f"{report['summary']['findings']} hallazgos en {report['summary']['checks']} pruebas", ""]
    if not report["findings"]:
        lines.append("Sin hallazgos.")
    for f in report["findings"]:
        lines.append(f"- **{f['owasp']} · {f['severity']}** `{f['method']} {f['path']}` — {f['title']}: {f['detail']}")
    return "\n".join(lines) + "\n"
