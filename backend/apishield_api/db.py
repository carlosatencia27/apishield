from __future__ import annotations

import os
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, Integer, String, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


class Base(DeclarativeBase):
    pass


class Event(Base):
    """Una decisión del gateway sobre una petición."""
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    client: Mapped[str] = mapped_column(String(64), index=True)
    subject: Mapped[str | None] = mapped_column(String(64))
    method: Mapped[str] = mapped_column(String(10))
    path: Mapped[str] = mapped_column(String(300))
    route: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[int] = mapped_column(Integer)
    decision: Mapped[str] = mapped_column(String(10), index=True)
    rule: Mapped[str] = mapped_column(String(40), index=True)
    reason: Mapped[str] = mapped_column(String(400), default="")
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)


class Block(Base):
    __tablename__ = "blocks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client: Mapped[str] = mapped_column(String(64), index=True)
    reason: Mapped[str] = mapped_column(String(300))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    released_by: Mapped[str | None] = mapped_column(String(80))
    release_reason: Mapped[str | None] = mapped_column(String(500))


class Run(Base):
    """Un reporte del fuzzer o un resumen de tráfico subido por el laboratorio o por CI."""
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(20))
    label: Mapped[str] = mapped_column(String(120))
    report: Mapped[dict] = mapped_column(JSON)


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(40))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


def make_session_factory(url: str | None = None):
    url = url or os.environ.get("DATABASE_URL") or "sqlite:///apishield.db"
    engine = create_engine(url, pool_pre_ping=True)
    with engine.begin() as c:
        if engine.dialect.name == "postgresql":
            # Dos servicios arrancan a la vez con la misma base de datos: el candado evita que choquen al crear las tablas
            c.execute(text("SELECT pg_advisory_xact_lock(7316)"))
        Base.metadata.create_all(c)
    return sessionmaker(engine, expire_on_commit=False)
