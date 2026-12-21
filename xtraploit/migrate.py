"""Explicit, non-destructive SQLite-to-PostgreSQL migration for operators."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .postgres_store import PostgresStore
from .store import pack


def migrate(source: str, dsn: str, *, apply: bool = False):
    path = Path(source).resolve(strict=True)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (1, 2):
            raise ValueError("Unsupported SQLite source schema")
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("SQLite source integrity check failed")
        projects = []
        for pid, body in db.execute("SELECT id,body FROM projects ORDER BY id"):
            data = json.loads(body)
            encoded, pending = pack(data)
            projects.append((pid, encoded, pending))
        events = list(
            db.execute("SELECT id,project,at,actor,event FROM audit ORDER BY id")
        )
    project_ids = {p[0] for p in projects}
    if any(e[1] not in project_ids for e in events):
        raise ValueError("Source audit contains orphan project IDs")
    result = {"projects": len(projects), "audit_events": len(events), "applied": apply}
    if not apply:
        return result
    store = PostgresStore(dsn)
    with store.connection() as db:
        db.execute("LOCK TABLE xt_projects, xt_audit IN ACCESS EXCLUSIVE MODE")
        for table in ("xt_projects", "xt_audit"):
            # Table names are fixed internal constants.
            if db.execute(f"SELECT EXISTS(SELECT 1 FROM {table})").fetchone()[0]:
                raise ValueError("Destination must be empty")
        with db.cursor() as cur:
            cur.executemany(
                """INSERT INTO xt_projects(id,body,pending) OVERRIDING SYSTEM VALUE
                VALUES(%s,%s,%s)""",
                projects,
            )
            cur.executemany(
                """INSERT INTO xt_audit(id,project,at,actor,event) OVERRIDING SYSTEM VALUE
                VALUES(%s,%s,%s,%s,%s)""",
                events,
            )
        for table, rows in (("xt_projects", projects), ("xt_audit", events)):
            if rows:
                db.execute(
                    "SELECT setval(pg_get_serial_sequence(%s,'id'),%s,true)",
                    (table, max(r[0] for r in rows)),
                )
    return result
