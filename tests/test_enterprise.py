"""Integration and adversarial-input tests for the advanced evidence suite."""

import base64
import json
import os
import random
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import ValidationError

from xtraploit.api import create_app
from xtraploit.engine import Manifest, Run, advance, enqueue
from xtraploit.migrate import migrate
from xtraploit.sbom_formats import StandardInventory, convert
from xtraploit.signatures import canonical
from xtraploit.store import Store, empty_project
from xtraploit.traffic import TrafficImport, summarize

TRAFFIC = {
    "target": "app.test",
    "source": "Synthetic fixture",
    "format": "ushark-3-projection",
    "frames": [
        {"frame.number": 1, "frame.len": 64, "frame.protocols": "ethernet:ipv4:dns"},
        {"frame.number": 3, "frame.len": 90, "frame.protocols": "ethernet:ipv6:tls"},
    ],
}
CYCLONE = {
    "target": "app.test",
    "source": "Synthetic fixture",
    "format": "cyclonedx",
    "document": {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "purl": "pkg:pypi/example@1.0.0",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {"name": "missing-purl"},
            {"purl": "pkg:pypi/example@1.0.0"},
        ],
    },
}
SPDX = {
    "target": "app.test",
    "source": "Synthetic fixture",
    "format": "spdx",
    "document": {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "licenseConcluded": "MIT",
                "externalRefs": [
                    {
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/example@1.0.0",
                    }
                ],
            }
        ],
    },
}
PLUGIN = {
    "id": "policy.example",
    "name": "Example check",
    "author": "Training",
    "description": "Checks supplied evidence",
    "version": "1.0.0",
    "category": "headers",
    "header": "referrer-policy",
    "documentation": "Review the supplied header evidence.",
}


class ParserTests(unittest.TestCase):
    def test_traffic_summary(self):
        r = summarize(TrafficImport(**TRAFFIC))
        self.assertEqual(r["summary"]["record_count"], 2)
        self.assertEqual(r["summary"]["unrepresented_frame_numbers"], 1)
        self.assertEqual(r["summary"]["protocol_counts"]["ethernet"], 2)
        self.assertEqual(r["summary"]["wire_bytes_reported"], 154)

    def test_traffic_invalid_inputs(self):
        invalid = [
            TRAFFIC["frames"] * 2,
            [{"frame.number": True, "frame.len": 64, "frame.protocols": "eth"}],
            [{"frame.number": 1, "frame.len": -1, "frame.protocols": "eth"}],
            [
                {
                    "frame.number": 1,
                    "frame.len": 64,
                    "frame.protocols": "eth",
                    "payload": "discard",
                }
            ],
        ]
        for frames in invalid:
            with self.subTest(frames=frames), self.assertRaises(ValidationError):
                TrafficImport(**(TRAFFIC | {"frames": frames}))

    def test_seeded_projection_fuzz(self):
        rng = random.Random(217)
        for _ in range(200):
            frame = {"frame.number": 1, "frame.len": 64, "frame.protocols": "ethernet"}
            key = rng.choice(list(frame))
            frame[key] = rng.choice([None, [], {}, -1, True, "!", 10**100])
            try:
                row = summarize(TrafficImport(**(TRAFFIC | {"frames": [frame]})))
                self.assertEqual(row["summary"]["record_count"], 1)
            except ValidationError:
                pass

    def test_standard_formats(self):
        inv, stats = convert(StandardInventory(**CYCLONE))
        self.assertEqual(len(inv.components), 1)
        self.assertIsNone(inv.components[0].license)
        self.assertEqual(stats["skipped_unsupported"], 1)
        self.assertEqual(stats["duplicate_identifiers"], 1)
        inv, _ = convert(StandardInventory(**SPDX))
        self.assertEqual(inv.components[0].license, "MIT")

    def test_parser_rejects_malformed_document(self):
        for value in (
            {},
            {"bomFormat": "CycloneDX", "components": [{}]},
            {"bomFormat": "CycloneDX", "components": [None]},
        ):
            with self.assertRaises((TypeError, ValueError)):
                convert(StandardInventory(**(CYCLONE | {"document": value})))


class WorkerTests(unittest.TestCase):
    def test_atomic_concurrent_workers_and_migration_dry_run(self):
        with tempfile.TemporaryDirectory() as path:
            source = str(Path(path) / "store.sqlite")
            store = Store(source)
            pid = store.create(empty_project("Trial", ["app.test"]), "admin")
            with store.project(pid, "admin", "Queue synthetic jobs") as p:
                p["assets"].append({"target": "app.test", "headers": {}})
                for _ in range(12):
                    enqueue(p, Run(target="app.test", module="web.csp"))
            with ThreadPoolExecutor(max_workers=6) as threads:
                list(threads.map(lambda _: advance(Store(source), pid), range(36)))
            with store.project(pid) as p:
                self.assertEqual(len(p["findings"]), 12)
                self.assertEqual(len({f["job"] for f in p["findings"]}), 12)
                self.assertTrue(all(j["status"] == "completed" for j in p["jobs"]))
            self.assertEqual(store.ready(), [])
            self.assertEqual(migrate(source, "")["projects"], 1)
            self.assertFalse(migrate(source, "")["applied"])

    def test_old_sqlite_upgrade(self):
        import sqlite3

        with tempfile.TemporaryDirectory() as path:
            source = str(Path(path) / "legacy.db")
            with sqlite3.connect(source) as db:
                db.executescript("""
                    CREATE TABLE projects(id INTEGER PRIMARY KEY, body TEXT NOT NULL);
                    CREATE TABLE audit(id INTEGER PRIMARY KEY, project INTEGER, at TEXT, actor TEXT, event TEXT);
                    CREATE INDEX project_history ON audit(project,id);
                    PRAGMA user_version=1;
                    """)
                db.execute(
                    "INSERT INTO projects(body) VALUES(?)",
                    (json.dumps(empty_project("Old", ["app.test"])),),
                )
            store = Store(source)
            self.assertEqual(store.projects(), [{"id": 1, "name": "Old"}])


class EnhancedAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        keys = {
            "owner": {"role": "admin", "token": "a" * 40},
            "analyst": {
                "role": "analyst",
                "token": "b" * 40,
                "projects": [1],
                "project_roles": {"1": "viewer"},
            },
        }
        self.env = patch.dict(
            os.environ,
            {
                "XTRAPLOIT_DB": self.temp.name + "/test.sqlite",
                "XTRAPLOIT_KEYS": json.dumps(keys),
                "XTRAPLOIT_POSTGRES_DSN": "",
                "XTRAPLOIT_EMBEDDED_WORKER": "0",
                "XTRAPLOIT_REQUIRE_SIGNED_PLUGINS": "0",
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = TestClient(create_app())
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.admin = {"Authorization": "Bearer " + "a" * 40}
        self.reader = {"Authorization": "Bearer " + "b" * 40}
        self.client.post(
            "/api/projects",
            json={"name": "Trial", "scope": ["app.test"]},
            headers=self.admin,
        )
        self.base = "/api/projects/1"

    def test_scope_and_role_override(self):
        for endpoint, data in (("/traffic", TRAFFIC), ("/sboms/standard", CYCLONE)):
            self.assertEqual(
                self.client.post(
                    self.base + endpoint, json=data, headers=self.reader
                ).status_code,
                403,
            )
            self.assertEqual(
                self.client.post(
                    self.base + endpoint,
                    json=data | {"target": "other.test"},
                    headers=self.admin,
                ).status_code,
                403,
            )
        self.assertEqual(
            self.client.get(self.base + "/traffic", headers=self.reader).status_code,
            200,
        )

    def test_traffic_and_standard_import(self):
        res = self.client.post(self.base + "/traffic", json=TRAFFIC, headers=self.admin)
        self.assertEqual(res.status_code, 200, res.text)
        self.assertNotIn("frames", res.json())
        res = self.client.get(self.base + "/traffic/1", headers=self.reader)
        self.assertEqual(len(res.json()["frames"]), 2)
        res = self.client.post(
            self.base + "/sboms/standard", json=SPDX, headers=self.admin
        )
        self.assertEqual(res.status_code, 200, res.text)
        self.assertEqual(res.json()["summary"]["components"], 1)

    def test_anonymized_triage(self):
        data = {
            "target": "app.test",
            "source": "Sensitive source",
            "domains": ["web"],
            "observations": {"web.csp": False},
        }
        self.client.post(self.base + "/posture", json=data, headers=self.admin)
        res = self.client.get(self.base + "/triage/ai-handoff", headers=self.reader)
        self.assertEqual(res.status_code, 200)
        self.assertNotIn("app.test", res.text)
        self.assertNotIn("Sensitive source", res.text)
        self.assertEqual(res.json()["tasks"][0]["asset"], "asset-1")

    def test_signed_only_and_tampering(self):
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
            )
        except ImportError:
            self.skipTest("Optional cryptography package not installed")
        private = Ed25519PrivateKey.generate()
        public = base64.b64encode(private.public_key().public_bytes_raw()).decode()
        signature = base64.b64encode(
            private.sign(canonical(Manifest(**PLUGIN)))
        ).decode()
        envelope = {"signer": "test", "manifest": PLUGIN, "signature": signature}
        with patch.dict(
            os.environ,
            {
                "XTRAPLOIT_TRUSTED_SIGNERS": json.dumps({"test": public}),
                "XTRAPLOIT_REQUIRE_SIGNED_PLUGINS": "1",
            },
        ):
            self.assertEqual(
                self.client.post(
                    self.base + "/plugins", json=PLUGIN, headers=self.admin
                ).status_code,
                403,
            )
            tampered = envelope | {"manifest": PLUGIN | {"version": "1.0.1"}}
            self.assertEqual(
                self.client.post(
                    self.base + "/plugins/signed", json=tampered, headers=self.admin
                ).status_code,
                403,
            )
            res = self.client.post(
                self.base + "/plugins/signed", json=envelope, headers=self.admin
            )
            self.assertEqual(res.status_code, 200, res.text)
            self.assertEqual(res.json()["verified_signer"], "test")

    def test_declared_body_length_mismatch(self):
        r = self.client.post(
            self.base + "/traffic",
            content=b"{}",
            headers=self.admin | {"Content-Length": "1"},
        )
        self.assertEqual(r.status_code, 413)


@unittest.skipUnless(
    os.getenv("XTRAPLOIT_TEST_POSTGRES_DSN"),
    "No disposable PostgreSQL test database configured",
)
class PostgresTests(unittest.TestCase):
    def test_disposable_database_migration_and_worker(self):
        from xtraploit.postgres_store import PostgresStore

        dsn = os.environ["XTRAPLOIT_TEST_POSTGRES_DSN"]
        dest = PostgresStore(dsn)
        # Never delete or overwrite user data, even in a test.
        self.assertEqual(dest.projects(), [])
        with tempfile.TemporaryDirectory() as path:
            source = str(Path(path) / "source.db")
            store = Store(source)
            pid = store.create(empty_project("Migration test", ["app.test"]), "admin")
            with store.project(pid, "admin", "Queue test") as p:
                p["assets"].append({"target": "app.test", "headers": {}})
                enqueue(p, Run(target="app.test", module="web.csp"))
            result = migrate(source, dsn, apply=True)
            self.assertEqual(result["projects"], 1)
            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(lambda _: advance(dest, pid), range(8)))
            with dest.project(pid) as p:
                self.assertEqual(len(p["findings"]), 1)
            self.assertEqual(
                dest.create(empty_project("Second", ["app.test"]), "admin"), 2
            )
            with self.assertRaises(ValueError):
                migrate(source, dsn, apply=True)


if __name__ == "__main__":
    unittest.main()
