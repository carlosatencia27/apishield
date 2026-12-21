"""8 servicios que arrancan a la vez con la base de datos vacía no deben chocar al crear las tablas.

Uso: docker compose exec -T api python - < scripts/startup_race.py
Usa una base de datos temporal (prueba_arranque) en el mismo Postgres y la borra al terminar.
"""
import os
import sys
import threading

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from apishield_api.db import make_session_factory

URL = make_url(os.environ["DATABASE_URL"])
admin = create_engine(URL, isolation_level="AUTOCOMMIT")
errors = []


def start(url, barrier):
    barrier.wait()
    try:
        make_session_factory(url).kw["bind"].dispose()
    except Exception as e:
        errors.append(str(e).splitlines()[0][:160])


url = URL.set(database="prueba_arranque").render_as_string(hide_password=False)
for _ in range(10):
    with admin.connect() as c:
        c.execute(text("DROP DATABASE IF EXISTS prueba_arranque"))
        c.execute(text("CREATE DATABASE prueba_arranque"))
    barrier = threading.Barrier(8)
    threads = [threading.Thread(target=start, args=(url, barrier)) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    with admin.connect() as c:
        c.execute(text("DROP DATABASE prueba_arranque WITH (FORCE)"))
print(f"80 arranques simultáneos: {len(errors)} fallaron", *sorted(set(errors))[:3], sep="\n  ")
sys.exit(1 if errors else 0)
