"""Validación con JSON Schema (OpenAPI 3.1 usa el borrador 2020-12) y utilidades sobre esquemas."""
from __future__ import annotations

import copy
import json
import re
from functools import lru_cache

from jsonschema import Draft202012Validator

SENSITIVE = re.compile(r"pass|hash|secret|token|api_?key|ssn|card|cvv|salt", re.I)


@lru_cache(maxsize=512)
def _validator(key: str) -> Draft202012Validator:
    return Draft202012Validator(json.loads(key), format_checker=Draft202012Validator.FORMAT_CHECKER)


def errors_for(value, schema: dict) -> list[str]:
    """Errores de validación legibles (máximo 5, recortados: el mensaje puede incluir datos del cliente)."""
    v = _validator(json.dumps(schema, sort_keys=True))
    out = []
    for e in sorted(v.iter_errors(value), key=lambda e: [str(p) for p in e.absolute_path])[:5]:
        loc = "/".join(str(p) for p in e.absolute_path)
        out.append((f"{loc}: " if loc else "") + e.message[:160])
    return out


def coerce(raw: str, schema: dict):
    """Los parámetros de ruta y de consulta llegan como texto: se convierten según el esquema antes de validar."""
    t = schema.get("type")
    if t == "integer" and re.fullmatch(r"-?\d{1,18}", raw):
        return int(raw)
    if t == "number" and re.fullmatch(r"-?\d{1,18}(\.\d{1,18})?", raw):
        return float(raw)
    if t == "boolean" and raw in ("true", "false"):
        return raw == "true"
    return raw


def filter_undocumented(data, schema: dict | None, prefix: str = ""):
    """Quita de una respuesta los campos que el contrato no documenta. Devuelve (datos, campos quitados)."""
    if not isinstance(schema, dict):
        return data, []
    if isinstance(data, dict) and "properties" in schema:
        props, extra = schema["properties"], schema.get("additionalProperties", False)
        out, removed = {}, []
        for k, v in data.items():
            if k in props:
                out[k], r = filter_undocumented(v, props[k], f"{prefix}{k}.")
                removed += r
            elif extra is True or isinstance(extra, dict):
                out[k] = v
            else:
                removed.append(f"{prefix}{k}")
        return out, removed
    if isinstance(data, list) and isinstance(schema.get("items"), dict):
        out, removed = [], []
        for v in data:
            fv, r = filter_undocumented(v, schema["items"], prefix)
            out.append(fv)
            removed += r
        return out, sorted(set(removed))
    return data, []


def example(schema: dict):
    """Un valor válido de ejemplo para un esquema (lo usa el fuzzer para armar peticiones correctas)."""
    if "example" in schema:
        return copy.deepcopy(schema["example"])
    if schema.get("enum"):
        return schema["enum"][0]
    t = schema.get("type")
    if t == "string":
        if schema.get("format") == "email":
            return "fuzz@acme-andina.test"
        s = "prueba"
        s = s.ljust(schema.get("minLength", 0), "x")
        return s[: schema.get("maxLength", len(s))]
    if t == "integer":
        return schema.get("minimum", 1)
    if t == "number":
        return float(schema.get("minimum", 1))
    if t == "boolean":
        return True
    if t == "array":
        return [example(schema.get("items") or {"type": "string"})]
    if t == "object" or "properties" in schema:
        return {k: example(v) for k, v in (schema.get("properties") or {}).items()}
    return "prueba"
