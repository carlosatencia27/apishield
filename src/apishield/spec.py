"""Lee un contrato OpenAPI 3.x y lo convierte en operaciones que el gateway y el fuzzer entienden.

Solo se admiten referencias locales ($ref "#/..."): un contrato no debe poder hacer que el gateway descargue nada.
La extensión `x-apishield` de cada operación declara lo que el contrato no expresa por sí solo:
  kind: login            → operación de inicio de sesión (se cuentan los intentos fallidos)
  role: admin            → exige ese rol
  owner_field: customer_id → el objeto devuelto debe pertenecer a quien pregunta (contra BOLA)
Y a nivel raíz, `x-apishield.identity` dice cómo preguntar a la API quién es el dueño de un token.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

METHODS = ("get", "post", "put", "patch", "delete")


class SpecError(ValueError):
    pass


def _resolve(node, root, chain=()):
    if isinstance(node, dict):
        if "$ref" in node:
            ref = node["$ref"]
            if not isinstance(ref, str) or not ref.startswith("#/"):
                raise SpecError(f"solo se admiten referencias locales ($ref '#/...'): {ref}")
            if ref in chain or len(chain) > 20:
                raise SpecError(f"referencia circular: {ref}")
            target = root
            for part in ref[2:].split("/"):
                part = part.replace("~1", "/").replace("~0", "~")
                if not isinstance(target, dict) or part not in target:
                    raise SpecError(f"referencia que no existe: {ref}")
                target = target[part]
            return _resolve(target, root, (*chain, ref))
        return {k: _resolve(v, root, chain) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve(v, root, chain) for v in node]
    return node


@dataclass
class Operation:
    method: str
    path: str
    params: list[dict]
    body: dict | None
    body_required: bool
    responses: dict[str, dict]
    secured: bool
    ext: dict = field(default_factory=dict)
    regex: re.Pattern = field(init=False, repr=False)
    literal: int = field(init=False, repr=False)

    def __post_init__(self):
        names = re.findall(r"\{([^}/]+)\}", self.path)
        if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n) for n in names):
            raise SpecError(f"nombre de parámetro no admitido en {self.path}")
        pattern = re.sub(r"\\\{([A-Za-z_][A-Za-z0-9_]*)\\\}", r"(?P<\1>[^/]+)", re.escape(self.path))
        self.regex = re.compile(f"^{pattern}$")
        self.literal = len(re.sub(r"\{[^}]+\}", "", self.path))

    def response_schema(self, status: int) -> dict | None:
        s = str(status)
        return self.responses.get(s) or self.responses.get(f"{s[0]}XX") or self.responses.get("default")

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"


class Spec:
    def __init__(self, doc: dict):
        if not isinstance(doc, dict) or not str(doc.get("openapi", "")).startswith("3."):
            raise SpecError("no es un contrato OpenAPI 3.x")
        doc = _resolve(doc, doc)
        self.title = (doc.get("info") or {}).get("title", "API")
        self.identity = (doc.get("x-apishield") or {}).get("identity")
        global_security = doc.get("security") or []
        self.ops: list[Operation] = []
        for path, item in (doc.get("paths") or {}).items():
            common = item.get("parameters") or []
            for m in METHODS:
                if m not in item:
                    continue
                op = item[m] or {}
                params = {(p["in"], p["name"]): p for p in [*common, *(op.get("parameters") or [])]}
                body = None
                rb = op.get("requestBody") or {}
                if rb:
                    body = ((rb.get("content") or {}).get("application/json") or {}).get("schema") or {}
                responses = {}
                for code, r in (op.get("responses") or {}).items():
                    sch = (((r or {}).get("content") or {}).get("application/json") or {}).get("schema")
                    if sch is not None:
                        responses[str(code)] = sch
                self.ops.append(Operation(
                    method=m.upper(), path=path, params=list(params.values()), body=body,
                    body_required=bool(rb.get("required")), responses=responses,
                    secured=bool(op["security"] if "security" in op else global_security),
                    ext=op.get("x-apishield") or {}))
        # primero las rutas más literales: /users/me antes que /users/{id}
        self.ops.sort(key=lambda o: -o.literal)

    def match(self, method: str, path: str) -> tuple[Operation | None, dict, list[str]]:
        """Devuelve (operación, parámetros de ruta, métodos permitidos en esa ruta)."""
        allowed = []
        for op in self.ops:
            m = op.regex.match(path)
            if not m:
                continue
            if op.method == method.upper():
                return op, m.groupdict(), []
            allowed.append(op.method)
        return None, {}, allowed

    def op(self, method: str, path: str) -> Operation | None:
        return next((o for o in self.ops if o.method == method and o.path == path), None)

    @property
    def login(self) -> Operation | None:
        return next((o for o in self.ops if o.ext.get("kind") == "login"), None)


def load_spec(path) -> Spec:
    return Spec(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
