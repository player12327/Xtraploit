"""Optional PostgreSQL backend for trusted, dedicated Xtraploit databases."""

import json
from contextlib import contextmanager

from fastapi import HTTPException

from .store import now, pack


class PostgresStore:
    def __init__(self, dsn: str):
        import psycopg

        self.connect = psycopg.connect
        self.dsn = dsn
        with self.connection() as db:
            # Serialize initialization across API and worker processes.
            db.execute("SELECT pg_advisory_xact_lock(846129731)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS xt_schema (version integer PRIMARY KEY)"
            )
            version = db.execute("SELECT version FROM xt_schema").fetchone()
            if version is None:
                db.execute(
                    """CREATE TABLE xt_projects (
                    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    body text NOT NULL, pending boolean NOT NULL DEFAULT false)"""
                )
                db.execute(
                    """CREATE TABLE xt_audit (
                    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    project bigint REFERENCES xt_projects(id) NOT NULL,
                    at text NOT NULL, actor text NOT NULL, event text NOT NULL)"""
                )
                db.execute("CREATE INDEX xt_history ON xt_audit(project,id)")
                db.execute(
                    "CREATE INDEX xt_ready ON xt_projects(id) WHERE pending=true"
                )
                db.execute("INSERT INTO xt_schema(version) VALUES(1)")
            elif version[0] != 1:
                raise RuntimeError("Unsupported PostgreSQL schema")

    @contextmanager
    def connection(self):
        with self.connect(self.dsn, connect_timeout=5) as db:
            yield db

    def ready(self):
        with self.connection() as db:
            return [
                row[0]
                for row in db.execute(
                    "SELECT id FROM xt_projects WHERE pending=true ORDER BY id"
                )
            ]

    def projects(self):
        with self.connection() as db:
            return [
                {"id": i, "name": json.loads(body)["name"]}
                for i, body in db.execute(
                    "SELECT id,body FROM xt_projects ORDER BY id"
                )
            ]

    def audit(self, db, pid, actor, event):
        db.execute(
            "INSERT INTO xt_audit(project,at,actor,event) VALUES(%s,%s,%s,%s)",
            (pid, now(), actor, event),
        )

    def create(self, data, actor):
        body, pending = pack(data)
        with self.connection() as db:
            pid = db.execute(
                "INSERT INTO xt_projects(body,pending) VALUES(%s,%s) RETURNING id",
                (body, pending),
            ).fetchone()[0]
            self.audit(db, pid, actor, "Project created")
            return pid

    @contextmanager
    def project(self, pid, actor="", event=""):
        with self.connection() as db:
            sql = "SELECT body FROM xt_projects WHERE id=%s"
            if event:
                sql += " FOR UPDATE"
            row = db.execute(sql, (pid,)).fetchone()
            if row is None:
                raise HTTPException(404, "Unknown project")
            data = json.loads(row[0])
            yield data
            if event:
                body, pending = pack(data)
                if body != row[0]:
                    db.execute(
                        "UPDATE xt_projects SET body=%s,pending=%s WHERE id=%s",
                        (body, pending, pid),
                    )
                    self.audit(db, pid, actor, event)

    def history(self, pid):
        with self.connection() as db:
            return [
                {"id": i, "at": t, "actor": a, "event": e}
                for i, t, a, e in db.execute(
                    """SELECT id,at,actor,event FROM xt_audit
                    WHERE project=%s ORDER BY id DESC LIMIT 100""",
                    (pid,),
                )
            ]
