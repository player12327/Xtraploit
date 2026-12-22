"""Recovery tests using temporary databases only."""

import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from xtraploit.recovery import copy_sqlite
from xtraploit.store import Store, empty_project


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "source.db"
        self.backup = self.root / "backup.db"
        self.store = Store(self.source)
        self.pid = self.store.create(empty_project("Original", ["app.test"]), "admin")

    def test_backup_and_restore_preserve_records(self):
        before = self.source.read_bytes()
        result = copy_sqlite(str(self.source), str(self.backup))
        self.assertEqual(
            result, {"schema_version": 2, "projects": 1, "audit_events": 1}
        )
        self.assertEqual(self.source.read_bytes(), before)
        if os.name == "posix":
            self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)
        with self.store.project(self.pid, "admin", "Rename") as data:
            data["name"] = "Changed"
        restored = self.root / "restored.db"
        copy_sqlite(str(self.backup), str(restored))
        store = Store(restored)
        self.assertEqual(store.projects(), [{"id": self.pid, "name": "Original"}])
        self.assertEqual(store.history(self.pid)[0]["event"], "Project created")
        self.assertEqual(self.store.projects()[0]["name"], "Changed")

    def test_existing_destination_is_never_replaced(self):
        self.backup.write_bytes(b"do not replace")
        with self.assertRaises(FileExistsError):
            copy_sqlite(str(self.source), str(self.backup))
        self.assertEqual(self.backup.read_bytes(), b"do not replace")

    def test_stale_sidecar_refused(self):
        sidecar = Path(str(self.backup) + "-wal")
        sidecar.write_bytes(b"do not replace")
        with self.assertRaises(FileExistsError):
            copy_sqlite(str(self.source), str(self.backup))
        self.assertFalse(self.backup.exists())
        self.assertEqual(sidecar.read_bytes(), b"do not replace")

    def test_invalid_source_leaves_no_output(self):
        bad = self.root / "invalid.db"
        bad.write_bytes(b"not a database")
        with self.assertRaises(sqlite3.DatabaseError):
            copy_sqlite(str(bad), str(self.backup))
        self.assertFalse(self.backup.exists())
        self.assertEqual(list(self.root.glob(".xtraploit-copy-*")), [])

    def test_unknown_schema_rejected(self):
        bad = self.root / "unknown.db"
        with closing(sqlite3.connect(bad)) as db:
            db.execute("PRAGMA user_version=99")
        with self.assertRaises(ValueError):
            copy_sqlite(str(bad), str(self.backup))
        self.assertFalse(self.backup.exists())

    def test_legacy_schema_preserved_until_opened(self):
        source = self.root / "legacy.db"
        with closing(sqlite3.connect(source)) as db, db:
            db.executescript(
                """
                CREATE TABLE projects(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
                CREATE TABLE audit(id INTEGER PRIMARY KEY, project INTEGER, at TEXT, actor TEXT, event TEXT);
                CREATE INDEX project_history ON audit(project,id);
                PRAGMA user_version=1;
                """
            )
        self.assertEqual(
            copy_sqlite(str(source), str(self.backup))["schema_version"], 1
        )
        with closing(sqlite3.connect(self.backup)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 1)
        self.assertEqual(Store(self.backup).projects(), [])

    def test_committed_wal_records_are_included(self):
        with closing(sqlite3.connect(self.source)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            db.execute("BEGIN")
            db.execute("SELECT count(*) FROM projects").fetchone()
            self.store.create(empty_project("WAL project", ["app.test"]), "admin")
            self.assertTrue(Path(str(self.source) + "-wal").exists())
            result = copy_sqlite(str(self.source), str(self.backup))
            self.assertEqual(result["projects"], 2)
        self.assertEqual(Store(self.backup).projects()[1]["name"], "WAL project")


if __name__ == "__main__":
    unittest.main()
