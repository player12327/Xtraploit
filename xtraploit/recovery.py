"""Operator-only, non-overwriting SQLite backup and recovery."""

import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from time import monotonic


def _check(db: sqlite3.Connection) -> dict[str, int]:
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version not in (1, 2):
        raise ValueError("Unsupported SQLite source schema")
    if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")
    columns = {
        table: {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
        for table in ("projects", "audit")
    }
    required = {"id", "body", "pending"} if version == 2 else {"id", "body"}
    audit_required = {"id", "project", "at", "actor", "event"}
    if not required <= columns["projects"] or not audit_required <= columns["audit"]:
        raise ValueError("Unrecognized Xtraploit schema")
    if db.execute(
        "SELECT EXISTS(SELECT 1 FROM audit LEFT JOIN projects ON audit.project = projects.id WHERE projects.id IS NULL)"
    ).fetchone()[0]:
        raise ValueError("Orphan audit event")
    return {
        "schema_version": version,
        "projects": db.execute("SELECT count(*) FROM projects").fetchone()[0],
        "audit_events": db.execute("SELECT count(*) FROM audit").fetchone()[0],
    }


def copy_sqlite(source: str, destination: str) -> dict[str, int]:
    """Publish a checked, consistent copy at a new path; never overwrite."""
    src = Path(source).resolve(strict=True)
    dst = Path(destination).absolute()
    if not src.is_file():
        raise ValueError("Source must be a file")
    if any(
        os.path.lexists(str(dst) + suffix)
        for suffix in ("", "-wal", "-shm", "-journal")
    ):
        raise FileExistsError("Destination or SQLite sidecar already exists")
    fd, temp_name = tempfile.mkstemp(prefix=".xtraploit-copy-", dir=dst.parent)
    os.close(fd)
    temp = Path(temp_name)
    deadline = monotonic() + 60

    def progress(status: int, remaining: int, total: int) -> None:
        if monotonic() > deadline:
            raise TimeoutError("SQLite backup exceeded its time limit")

    try:
        with (
            closing(sqlite3.connect(src.as_uri() + "?mode=ro", uri=True)) as db,
            closing(sqlite3.connect(temp)) as output,
        ):
            db.execute("PRAGMA trusted_schema=OFF")
            output.execute("PRAGMA trusted_schema=OFF")
            _check(db)
            db.backup(output, pages=128, progress=progress, sleep=0.05)
            output.execute("PRAGMA journal_mode=DELETE")
            result = _check(output)
        with temp.open("r+b") as stream:
            os.fsync(stream.fileno())
        # A hard link publishes the private completed file without replacing an
        # existing destination, even if another operator created it meanwhile.
        os.link(temp, dst)
        return result
    finally:
        temp.unlink(missing_ok=True)
        for suffix in ("-journal", "-wal", "-shm"):
            Path(str(temp) + suffix).unlink(missing_ok=True)
