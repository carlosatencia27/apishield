"""API del panel de APIShield (no es el gateway: este solo lee lo que el gateway registró).

Secretos (variable o archivo NAME_FILE; nunca en el repositorio):
- APISHIELD_INGEST_TOKEN: para subir reportes del fuzzer y resúmenes de tráfico.
- APISHIELD_ANALYSTS: "nombre=token,…". Liberar un cliente bloqueado exige token de analista; la identidad sale del token.
"""
from __future__ import annotations

import hmac
import os
from collections import Counter
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from apishield.spec import load_spec

from .db import Audit, Block, Event, Run, aware, make_session_factory, now

HOME = Path(os.environ.get("APISHIELD_HOME", Path(__file__).resolve().parents[2]))
MAX_FINDINGS = 5000


class RunIn(BaseModel):
    kind: Literal["fuzz", "traffic"]
    label: str = Field(min_length=1, max_length=120)
    report: dict


class ReleaseIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


def secret(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    p = os.environ.get(f"{name}_FILE")
    return Path(p).read_text(encoding="utf-8").strip() if p and Path(p).exists() else ""


def _analysts(raw: str) -> dict[str, str]:
    out = {}
    for pair in filter(None, (x.strip() for x in raw.split(","))):
        name, _, tok = pair.partition("=")
        if name.strip() and len(tok) >= 16:
            out[tok] = name.strip()
    return out


def _bearer(authorization: str | None) -> str:
    return authorization[7:].strip() if authorization and authorization[:7].lower() == "bearer " else ""


def create_app(database_url: str | None = None) -> FastAPI:
    Session = make_session_factory(database_url)
    spec = load_spec(os.environ.get("APISHIELD_SPEC", HOME / "demo" / "target" / "openapi.yaml"))
    app = FastAPI(title="APIShield · panel", docs_url=None, redoc_url=None)

    def db():
        with Session() as s:
            yield s

    def ingest(authorization: str | None = Header(None)) -> None:
        expected = secret("APISHIELD_INGEST_TOKEN")
        if not expected or not hmac.compare_digest(_bearer(authorization).encode(), expected.encode()):
            raise HTTPException(401, "token de ingesta inválido")

    def analyst(authorization: str | None = Header(None)) -> str:
        tok = _bearer(authorization)
        for t, name in _analysts(secret("APISHIELD_ANALYSTS")).items():
            if tok and hmac.compare_digest(tok.encode(), t.encode()):
                return name
        raise HTTPException(401, "token de analista inválido")

    def _block(b: Block) -> dict:
        until = aware(b.until)
        return {"id": b.id, "client": b.client, "reason": b.reason, "created_at": aware(b.created_at).isoformat(),
                "until": until.isoformat(), "active": b.released_at is None and until > now(),
                "released_by": b.released_by, "release_reason": b.release_reason,
                "released_at": aware(b.released_at).isoformat() if b.released_at else None}

    def _run(r: Run, full: bool = False) -> dict:
        rep = r.report
        summary = rep.get("summary") if r.kind == "fuzz" else {k: v for k, v in rep.items() if k != "by_kind"}
        out = {"id": r.id, "kind": r.kind, "label": r.label, "created_at": aware(r.created_at).isoformat(), "summary": summary}
        if full or r.kind == "traffic":
            out["report"] = rep
        return out

    @app.get("/api/health")
    def health(s=Depends(db)):
        return {"status": "ok", "events": s.scalar(select(func.count(Event.id))), "operations": len(spec.ops)}

    @app.get("/api/summary")
    def summary(s=Depends(db)):
        by_decision = dict(s.execute(select(Event.decision, func.count()).group_by(Event.decision)).all())
        by_rule = dict(s.execute(select(Event.rule, func.count()).where(Event.decision != "allow")
                                 .group_by(Event.rule)).all())
        top = s.execute(select(Event.client, func.count()).where(Event.decision == "block").group_by(Event.client)
                        .order_by(func.count().desc()).limit(5)).all()
        blocks = [_block(b) for b in s.scalars(select(Block))]
        latest = {}
        for r in s.scalars(select(Run).order_by(Run.id.desc()).limit(50)):
            latest.setdefault(f"{r.kind}:{r.label}", _run(r))
        lat = s.scalar(select(func.avg(Event.latency_ms)))
        return {"requests": sum(by_decision.values()), "by_decision": by_decision, "by_rule": by_rule,
                "top_blocked_clients": [{"client": c, "blocked": n} for c, n in top],
                "active_blocks": sum(b["active"] for b in blocks), "avg_latency_ms": round(lat or 0, 1),
                "latest_runs": latest}

    @app.get("/api/events")
    def events(decision: Literal["allow", "block", "modify"] | None = None, client: str | None = None,
               limit: int = Query(200, ge=1, le=1000), s=Depends(db)):
        q = select(Event).order_by(Event.id.desc()).limit(limit)
        if decision:
            q = q.where(Event.decision == decision)
        if client:
            q = q.where(Event.client == client)
        return [{"id": e.id, "ts": aware(e.ts).isoformat(), "client": e.client, "subject": e.subject, "method": e.method,
                 "path": e.path, "route": e.route, "status": e.status, "decision": e.decision, "rule": e.rule,
                 "reason": e.reason, "latency_ms": e.latency_ms} for e in s.scalars(q)]

    @app.get("/api/blocks")
    def blocks(s=Depends(db)):
        return [_block(b) for b in s.scalars(select(Block).order_by(Block.id.desc()).limit(200))]

    @app.post("/api/blocks/{block_id}/release")
    def release(block_id: int, body: ReleaseIn, who: str = Depends(analyst), s=Depends(db)):
        b = s.get(Block, block_id)
        if not b:
            raise HTTPException(404, "bloqueo no encontrado")
        if b.released_at is not None:
            raise HTTPException(409, "ese bloqueo ya fue liberado")
        b.released_at, b.released_by, b.release_reason = now(), who, body.reason
        s.add(Audit(ts=now(), actor=who, action="release_block",
                    detail={"block": b.id, "client": b.client, "reason": body.reason}))
        s.commit()
        return _block(b)

    @app.post("/api/runs", status_code=201, dependencies=[Depends(ingest)])
    def add_run(body: RunIn, s=Depends(db)):
        if body.kind == "fuzz":
            rep = body.report
            if not isinstance(rep.get("findings"), list) or not isinstance(rep.get("summary"), dict):
                raise HTTPException(422, "el reporte del fuzzer no tiene findings y summary")
            if len(rep["findings"]) > MAX_FINDINGS:
                raise HTTPException(413, f"más de {MAX_FINDINGS} hallazgos")
        elif not {"legit", "attacks", "attacks_succeeded"} <= body.report.keys():
            raise HTTPException(422, "el resumen de tráfico no tiene legit, attacks y attacks_succeeded")
        r = Run(created_at=now(), kind=body.kind, label=body.label, report=body.report)
        s.add(r)
        s.add(Audit(ts=now(), actor="ingesta", action="run_added", detail={"kind": body.kind, "label": body.label}))
        s.commit()
        return _run(r)

    @app.get("/api/runs")
    def runs(s=Depends(db)):
        return [_run(r) for r in s.scalars(select(Run).order_by(Run.id.desc()).limit(100))]

    @app.get("/api/runs/{run_id}")
    def run(run_id: int, s=Depends(db)):
        r = s.get(Run, run_id)
        if not r:
            raise HTTPException(404, "no existe")
        return _run(r, full=True)

    @app.get("/api/contract")
    def contract(s=Depends(db)):
        seen = Counter((r, d) for r, d in s.execute(select(Event.route, Event.decision)).all())
        return [{"method": o.method, "path": o.path, "secured": o.secured, "role": o.ext.get("role"),
                 "owner_field": o.ext.get("owner_field"), "login": o.ext.get("kind") == "login",
                 "validates_body": o.body is not None, "documented_response": bool(o.responses),
                 "allowed": seen[(o.path, "allow")], "modified": seen[(o.path, "modify")],
                 "blocked": seen[(o.path, "block")]}
                for o in sorted(spec.ops, key=lambda o: (o.path, o.method))]

    @app.get("/api/audit")
    def audit(s=Depends(db)):
        return [{"id": a.id, "ts": aware(a.ts).isoformat(), "actor": a.actor, "action": a.action, "detail": a.detail}
                for a in s.scalars(select(Audit).order_by(Audit.id.desc()).limit(200))]

    return app
