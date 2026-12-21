"""Small, single-worker project store. Never hold a transaction across an await."""

import json
import logging
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path

from fastapi import HTTPException

log = logging.getLogger("uvicorn.error")


def now():
    return datetime.now(UTC).isoformat(timespec="seconds")


def empty_project(name, scope):
    return {
        "name": name,
        "scope": scope,
        "assets": [],
        "findings": [],
        "plugins": [],
        "jobs": [],
        "reports": [],
        "simulations": [],
        "rules": [],
        "campaigns": [],
        "assessments": [],
        "sboms": [],
        "lab": False,
    }


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with self.connection() as db:
            version = db.execute("pragma user_version").fetchone()[0]
            if version > 2:
                raise RuntimeError("Upgrade Xtraploit to open this database")
            if version == 0:
                db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE projects(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE audit(id INTEGER PRIMARY KEY, project INTEGER, at TEXT, actor TEXT, event TEXT);
                CREATE INDEX project_history ON audit(project,id);
                PRAGMA user_version=1;
                COMMIT;
                """)

            if version < 2:
                db.executescript("""
                BEGIN IMMEDIATE;
                ALTER TABLE projects ADD COLUMN pending INTEGER NOT NULL DEFAULT 0;
                UPDATE projects SET pending=1 WHERE EXISTS
                  (SELECT 1 FROM json_each(projects.body,'$.jobs') AS j
                   WHERE json_extract(j.value,'$.status') IN ('queued','running'));
                CREATE INDEX ready ON projects(pending) WHERE pending=1;
                PRAGMA user_version=2;
                COMMIT;
                """)

    def ready(self):
        with self.connection() as db:
            return [i for (i,) in db.execute("select id from projects where pending=1")]

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            yield db

    def projects(self):
        with self.connection() as db:
            return [
                {"id": i, "name": n}
                for i, n in db.execute(
                    "select id,json_extract(body,'$.name') from projects order by id"
                )
            ]

    def audit(self, db, pid, actor, event):
        at = now()
        db.execute(
            "insert into audit(project,at,actor,event) values(?,?,?,?)",
            (pid, at, actor, event),
        )
        log.info(json.dumps({"at": at, "project": pid, "actor": actor, "event": event}))

    def create(self, data, actor):
        with self.connection() as db:
            pid = db.execute(
                "insert into projects(body) values(?)", (json.dumps(data),)
            ).lastrowid
            self.audit(db, pid, actor, "Project created")
            return pid

    @contextmanager
    def project(self, pid, actor="", event=""):
        with self.connection() as db:
            if event:
                db.execute("begin immediate")
            row = db.execute("select body from projects where id=?", (pid,)).fetchone()
            if not row:
                raise HTTPException(404, "Unknown project")
            data = json.loads(row[0])
            yield data
            if event:
                body = json.dumps(data, allow_nan=False)
                pending = sum(
                    j["status"] in ("queued", "running") for j in data.get("jobs", [])
                )
                # Reserve finalization space before admitting work.
                if len(body) + pending * 3000 > 4_000_000:
                    raise HTTPException(
                        413,
                        "Project capacity reached. Archive and start another project.",
                    )
                db.execute(
                    "update projects set body=?,pending=? where id=?",
                    (body, int(bool(pending)), pid),
                )
                self.audit(db, pid, actor, event)

    def history(self, pid):
        with self.connection() as db:
            return [
                {"id": i, "at": t, "actor": a, "event": e}
                for i, t, a, e in db.execute(
                    "select id,at,actor,event from audit where project=? order by id desc limit 100",
                    (pid,),
                )
            ]
