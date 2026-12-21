"""Línea de comandos de APIShield.

  apishield fuzz --spec openapi.yaml --target http://localhost:8000 --users-file usuarios   (sale con 2 si hay hallazgos)
  apishield traffic --gateway http://gateway:8000 --users-file usuarios                     (tráfico etiquetado)
  apishield lab --api http://api:8000 --gateway http://gateway:8000 --target http://target:8000
  apishield metrics                                                                         (sale con 1 si no pasa)
El archivo de usuarios tiene la forma "ana=clave,bruno=clave,admin=clave" y no se guarda en el repositorio.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

import httpx

from .fuzzer import FuzzError, run_fuzz, to_markdown
from .spec import load_spec
from .traffic import replay, summarize, via_proxy

HOME = Path(os.environ.get("APISHIELD_HOME", "."))


def _secret(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    p = os.environ.get(f"{name}_FILE")
    return Path(p).read_text(encoding="utf-8").strip() if p and Path(p).exists() else ""


def _users(path: str | None) -> dict[str, str]:
    raw = Path(path).read_text(encoding="utf-8").strip() if path else _secret("APISHIELD_LAB_USERS")
    users = dict(p.split("=", 1) for p in raw.split(",") if "=" in p)
    if not {"ana", "bruno"} <= users.keys():
        raise SystemExit("faltan usuarios de prueba (--users-file o APISHIELD_LAB_USERS_FILE con ana=…,bruno=…)")
    return users


def _fuzz_users(u: dict[str, str]) -> dict[str, tuple[str, str]]:
    return {"a": ("ana", u["ana"]), "b": ("bruno", u["bruno"])}


def _post(api: str, kind: str, label: str, report: dict) -> None:
    token = _secret("APISHIELD_INGEST_TOKEN")
    r = httpx.post(f"{api.rstrip('/')}/api/runs", json={"kind": kind, "label": label, "report": report},
                   headers={"authorization": f"Bearer {token}"}, timeout=30)
    r.raise_for_status()
    print(f"  enviado al panel: {kind} «{label}» (#{r.json()['id']})")


def cmd_fuzz(a) -> int:
    spec = load_spec(a.spec)
    with httpx.Client(base_url=a.target, timeout=20) as c:
        try:
            rep = run_fuzz(spec, c, _fuzz_users(_users(a.users_file)))
        except FuzzError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
    if a.out:
        out = Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
        (out / "report.md").write_text(to_markdown(rep), encoding="utf-8")
    print(to_markdown(rep))
    if a.post:
        _post(a.post, "fuzz", a.label or a.target, rep)
    return 2 if rep["findings"] else 0


def cmd_traffic(a) -> int:
    with httpx.Client(base_url=a.gateway, timeout=20) as c:
        s = summarize(replay(via_proxy(c), _users(a.users_file), rounds=a.rounds))
    print(json.dumps(s, ensure_ascii=False, indent=2))
    if a.post:
        _post(a.post, "traffic", a.label or a.gateway, s)
    return 0


def cmd_lab(a) -> int:
    users = _users(a.users_file)
    spec = load_spec(a.spec)
    print("== 1. Tráfico normal y ataques a través del gateway ==")
    with httpx.Client(base_url=a.gateway, timeout=20) as c:
        s = summarize(replay(via_proxy(c), users))
    print(f"  legítimas {s['legit']} (bloqueadas {s['legit_blocked']}) · ataques {s['attacks']} "
          f"(con éxito {s['attacks_succeeded']}) · fugas {s['sensitive_leaks']}")
    _post(a.api, "traffic", "con gateway", s)
    print("== 2. Tráfico idéntico directo a la API, sin gateway (para comparar) ==")
    with httpx.Client(base_url=a.target, timeout=20) as c:
        d = summarize(replay(via_proxy(c), users))
    print(f"  ataques con éxito {d['attacks_succeeded']} de {d['attacks']} · fugas {d['sensitive_leaks']}")
    _post(a.api, "traffic", "sin gateway", d)
    reports = {}
    # el fuzzer prueba la fuerza bruta y queda bloqueado: cada corrida usa otra IP de documentación (192.0.2.x)
    # para que volver a correr el laboratorio no choque con el bloqueo de la anterior
    fuzz_ip = f"192.0.2.{secrets.randbelow(254) + 1}"
    for label, base in (("sin gateway", a.target), ("con gateway", a.gateway)):
        print(f"== 3. Fuzzer {label} ==" + (f" (como {fuzz_ip})" if base == a.gateway else ""))
        with httpx.Client(base_url=base, timeout=20, headers={"x-forwarded-for": fuzz_ip}) as c:
            reports[label] = run_fuzz(spec, c, _fuzz_users(users))
        print(f"  {reports[label]['summary']['findings']} hallazgos en {reports[label]['requests']} peticiones")
        _post(a.api, "fuzz", label, reports[label])
    ok = (s["legit_blocked"] == 0 and s["attacks_succeeded"] == 0 and s["sensitive_leaks"] == 0
          and not reports["con gateway"]["findings"] and len(reports["sin gateway"]["findings"]) > 0)
    print("laboratorio: " + ("todo dio lo esperado" if ok else "ALGO NO DIO LO ESPERADO"))
    return 0 if ok else 1


def cmd_metrics(a) -> int:
    from .metrics import compute, passed
    m = compute(a.root)
    print(json.dumps(m, ensure_ascii=False, indent=2))
    return 0 if passed(m) else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="apishield", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fuzz", help="prueba una API a partir de su contrato")
    f.add_argument("--spec", required=True)
    f.add_argument("--target", required=True)
    f.add_argument("--users-file")
    f.add_argument("--out")
    f.add_argument("--post", help="URL del panel para guardar el reporte")
    f.add_argument("--label")
    t = sub.add_parser("traffic", help="tráfico etiquetado de laboratorio")
    t.add_argument("--gateway", required=True)
    t.add_argument("--users-file")
    t.add_argument("--rounds", type=int, default=3)
    t.add_argument("--post")
    t.add_argument("--label")
    lab = sub.add_parser("lab", help="laboratorio completo (lo usa docker compose)")
    lab.add_argument("--api", required=True)
    lab.add_argument("--gateway", required=True)
    lab.add_argument("--target", required=True)
    lab.add_argument("--spec", default=str(HOME / "demo" / "target" / "openapi.yaml"))
    lab.add_argument("--users-file")
    m = sub.add_parser("metrics", help="métricas TP/FP en memoria")
    m.add_argument("--root", default=str(HOME))
    a = p.parse_args(argv)
    return {"fuzz": cmd_fuzz, "traffic": cmd_traffic, "lab": cmd_lab, "metrics": cmd_metrics}[a.cmd](a)


if __name__ == "__main__":
    raise SystemExit(main())
