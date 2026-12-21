"""Unit and integration tests for the evidence-only posture and inventory suite."""

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import ValidationError

from xtraploit.api import create_app
from xtraploit.posture import CONTROLS, AssessmentInput, compare, evaluate, sarif
from xtraploit.reporting import render
from xtraploit.sbom import Inventory, snapshot
from xtraploit.sbom import compare as sbom_compare

POSTURE = {
    "target": "app.test",
    "source": "Synthetic fixture",
    "domains": ["web", "tls"],
    "observations": {"web.csp": False, "web.hsts": True, "tls.chain": None},
}
INVENTORY = {
    "target": "app.test",
    "source": "Synthetic fixture",
    "components": [{"purl": "pkg:pypi/example@1.2.3", "license": "MIT"}],
    "advisories": [
        {
            "purl": "pkg:pypi/example@1.2.3",
            "cve": "CVE-2099-0001",
            "cvss": 8.0,
            "source": "Synthetic advisory",
        }
    ],
}


class PostureTests(unittest.TestCase):
    def test_catalog_unique(self):
        self.assertEqual(len(CONTROLS), len({c.id for c in CONTROLS}))
        self.assertEqual(len(CONTROLS), 37)

    def test_three_states_and_coverage(self):
        r = evaluate(AssessmentInput(**POSTURE))
        self.assertEqual(r["summary"], {"pass": 1, "review": 1, "unknown": 8})
        self.assertEqual(r["coverage"], 0.2)

    def test_digest_stable(self):
        shuffled = POSTURE | {
            "domains": ["tls", "web"],
            "observations": dict(reversed(list(POSTURE["observations"].items()))),
        }
        self.assertEqual(
            evaluate(AssessmentInput(**POSTURE))["evidence_sha256"],
            evaluate(AssessmentInput(**shuffled))["evidence_sha256"],
        )

    def test_invalid_controls_rejected(self):
        for obs in [{"arbitrary": True}, {"cloud.storage": True}, {"web.csp": "true"}]:
            with self.subTest(obs=obs), self.assertRaises(ValidationError):
                AssessmentInput(**(POSTURE | {"observations": obs}))

    def test_duplicate_domains_rejected(self):
        with self.assertRaises(ValidationError):
            AssessmentInput(**(POSTURE | {"domains": ["web", "web"]}))

    def test_diff(self):
        a = evaluate(AssessmentInput(**POSTURE))
        b = evaluate(
            AssessmentInput(
                **(
                    POSTURE
                    | {
                        "observations": {
                            "web.csp": True,
                            "web.hsts": False,
                            "tls.chain": True,
                        }
                    }
                )
            )
        )
        outcomes = {r["control"]: r["classification"] for r in compare(a, b)["changes"]}
        self.assertEqual(
            outcomes,
            {
                "web.csp": "improved",
                "web.hsts": "regressed",
                "tls.chain": "new_evidence",
            },
        )

    def test_incompatible_diff(self):
        a = evaluate(AssessmentInput(**POSTURE))
        b = evaluate(AssessmentInput(**(POSTURE | {"target": "other.test"})))
        with self.assertRaises(ValueError):
            compare(a, b)

    def test_sarif_unknown_never_error(self):
        result = sarif(evaluate(AssessmentInput(**POSTURE)))["runs"][0]["results"]
        self.assertEqual(len(result), 9)
        self.assertTrue(
            all(
                r["level"] == "note"
                for r in result
                if r["properties"]["status"] == "unknown"
            )
        )

    def test_sbom_exact_version_only(self):
        row = snapshot(Inventory(**INVENTORY))
        self.assertEqual(row["summary"]["candidate_matches"], 1)
        current = snapshot(
            Inventory(
                **(INVENTORY | {"components": [{"purl": "pkg:pypi/example@1.2.4"}]})
            )
        )
        self.assertEqual(current["summary"]["candidate_matches"], 0)
        self.assertEqual(
            sbom_compare(row, current)["added"], ["pkg:pypi/example@1.2.4"]
        )

    def test_sbom_duplicate_rejected(self):
        with self.assertRaises(ValidationError):
            Inventory(**(INVENTORY | {"components": INVENTORY["components"] * 2}))

    def test_sbom_qualifier_rejected(self):
        with self.assertRaises(ValidationError):
            Inventory(
                **(
                    INVENTORY
                    | {"components": [{"purl": "pkg:pypi/example@1.2.3?key=secret"}]}
                )
            )


class APITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.admin = {"Authorization": "Bearer " + "a" * 32}
        self.viewer = {"Authorization": "Bearer " + "b" * 32}
        self.outsider = {"Authorization": "Bearer " + "c" * 32}
        keys = {
            "admin": {"role": "admin", "token": "a" * 32},
            "viewer": {"role": "viewer", "token": "b" * 32, "projects": [1]},
            "outsider": {"role": "analyst", "token": "c" * 32, "projects": []},
        }
        self.env = patch.dict(
            os.environ,
            {
                "XTRAPLOIT_DB": self.temp.name + "/test.sqlite",
                "XTRAPLOIT_KEYS": json.dumps(keys),
            },
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = TestClient(create_app())
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        r = self.client.post(
            "/api/projects",
            json={"name": "Test", "scope": ["app.test"]},
            headers=self.admin,
        )
        self.assertEqual(r.status_code, 200)
        self.base = "/api/projects/1"

    def test_posture_end_to_end(self):
        self.assertEqual(
            self.client.get(
                self.base + "/posture/catalog", headers=self.admin
            ).status_code,
            200,
        )
        r = self.client.post(self.base + "/posture", json=POSTURE, headers=self.admin)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["id"], 1)
        r = self.client.post(self.base + "/posture", json=POSTURE, headers=self.admin)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(
            self.client.get(
                self.base + "/posture/diff?baseline=1&current=2", headers=self.viewer
            ).json()["unchanged"],
            10,
        )
        self.assertEqual(
            self.client.get(self.base + "/posture/1/sarif", headers=self.viewer).json()[
                "version"
            ],
            "2.1.0",
        )
        self.assertEqual(
            len(self.client.get(self.base + "/posture", headers=self.viewer).json()), 2
        )

    def test_scope_rejected(self):
        for endpoint, data in [("posture", POSTURE), ("sboms", INVENTORY)]:
            r = self.client.post(
                self.base + "/" + endpoint,
                json=data | {"target": "other.test"},
                headers=self.admin,
            )
            self.assertEqual(r.status_code, 403)

    def test_role_enforcement(self):
        for endpoint, data in [("posture", POSTURE), ("sboms", INVENTORY)]:
            path = self.base + "/" + endpoint
            self.assertEqual(
                self.client.post(path, json=data, headers=self.viewer).status_code, 403
            )
            self.assertEqual(
                self.client.get(path, headers=self.outsider).status_code, 403
            )
            self.assertEqual(self.client.get(path).status_code, 401)

    def test_inventory_report_and_export(self):
        self.assertEqual(
            self.client.post(
                self.base + "/sboms", json=INVENTORY, headers=self.admin
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(self.base + "/sboms/1", headers=self.viewer).json()[
                "summary"
            ]["components"],
            1,
        )
        self.assertEqual(
            self.client.post(
                self.base + "/posture", json=POSTURE, headers=self.admin
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                self.base + "/reports", json={}, headers=self.admin
            ).status_code,
            200,
        )
        data = self.client.get(
            self.base + "/reports/1.json", headers=self.viewer
        ).json()
        self.assertEqual(len(data["posture_assessments"]), 1)
        self.assertEqual(len(data["component_inventories"]), 1)
        self.assertIn(b"candidate matches", render(data, "html")[0])
        self.assertTrue(render(data, "pdf")[0].startswith(b"%PDF"))

    def test_missing_snapshot(self):
        for endpoint in ["posture", "sboms"]:
            self.assertEqual(
                self.client.get(
                    self.base + "/" + endpoint + "/99", headers=self.admin
                ).status_code,
                404,
            )


if __name__ == "__main__":
    unittest.main()
