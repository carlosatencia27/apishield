"""El gateway del laboratorio, conectado a la base de datos.

Nada de la base de datos ocurre durante una petición: los eventos van a una cola que un hilo escribe en lotes, y los
bloqueos activos se mantienen en memoria y se recargan cada 2 s (así, si un analista libera un cliente en el panel,
el gateway lo nota en ese tiempo).

Variables: APISHIELD_UPSTREAM, APISHIELD_SPEC, APISHIELD_POLICY, APISHIELD_TRUSTED_PROXIES (lista con comas), DATABASE_URL.
"""
from __future__ import annotations

import os
import queue
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from apishield.gateway import create_gateway, load_policy
from apishield.spec import load_spec

from .db import Block, Event, make_session_factory, now

HOME = Path(os.environ.get("APISHIELD_HOME", Path(__file__).resolve().parents[2]))


class DbStore:
    def __init__(self, Session, refresh_s: float = 2.0, start: bool = True):
        self.Session, self.refresh_s = Session, refresh_s
        self.q: queue.Queue = queue.Queue(maxsize=100000)
        self.blocks: dict[str, tuple[float, str]] = {}
        self.unsaved: dict[str, tuple[float, str]] = {}  # bloqueos creados aquí que aún no están en la base
        self.dropped = 0
        self._lock = threading.Lock()
        self.reload()
        if start:
            threading.Thread(target=self._loop, daemon=True, name="apishield-store").start()

    # interfaz que usa el gateway
    def __call__(self, ev: dict) -> None:
        try:
            self.q.put_nowait(("event", ev))
        except queue.Full:
            self.dropped += 1

    def active(self, client: str, ts: float) -> str | None:
        it = self.blocks.get(client)
        return it[1] if it and it[0] > ts else None

    def add(self, client: str, reason: str, until: float) -> None:
        with self._lock:
            self.blocks[client] = self.unsaved[client] = (until, reason)
        self.q.put(("block", {"client": client, "reason": reason, "until": until}))

    # trabajo en segundo plano
    def flush(self) -> int:
        items = []
        while len(items) < 1000:
            try:
                items.append(self.q.get_nowait())
            except queue.Empty:
                break
        if not items:
            return 0
        with self.Session() as s:
            for kind, d in items:
                if kind == "event":
                    s.add(Event(**{**d, "ts": datetime.fromisoformat(d["ts"])}))
                else:
                    s.add(Block(client=d["client"], reason=d["reason"], created_at=now(),
                                until=datetime.fromtimestamp(d["until"], timezone.utc)))
            s.commit()
        with self._lock:
            for kind, d in items:
                if kind == "block":
                    self.unsaved.pop(d["client"], None)
        return len(items)

    def reload(self) -> None:
        with self.Session() as s:
            rows = s.scalars(select(Block).where(Block.released_at.is_(None), Block.until > now())).all()
        fresh = {}
        for b in rows:
            until = b.until.replace(tzinfo=timezone.utc) if b.until.tzinfo is None else b.until
            fresh[b.client] = (until.timestamp(), b.reason)
        with self._lock:
            self.blocks = {**fresh, **self.unsaved}

    def _loop(self) -> None:
        last = 0.0
        while True:
            try:
                while self.flush():
                    pass
                if time.time() - last >= self.refresh_s:
                    self.reload()
                    last = time.time()
            except Exception as e:  # noqa: BLE001 - la base puede reiniciarse; se reintenta
                print(f"apishield-store: {type(e).__name__}: {e}", flush=True)
            time.sleep(0.5)


def create_app():
    policy = load_policy(os.environ.get("APISHIELD_POLICY", HOME / "policy.yml"))
    extra = [x.strip() for x in os.environ.get("APISHIELD_TRUSTED_PROXIES", "").split(",") if x.strip()]
    policy.trusted_proxies = [*policy.trusted_proxies, *extra]
    store = DbStore(make_session_factory())
    spec = load_spec(os.environ.get("APISHIELD_SPEC", HOME / "demo" / "target" / "openapi.yaml"))
    return create_gateway(spec, os.environ.get("APISHIELD_UPSTREAM", "http://target:8000"), policy, sink=store, blocks=store)
