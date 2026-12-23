"""Frozen exports, offline verification and PDF interoperability."""

import json
import unittest
from io import BytesIO
from zipfile import ZipFile

from pypdf import PdfReader

from xtraploit.report_bundle import LIMIT, digest, verify
from xtraploit.reporting import render, snapshot
from xtraploit.store import empty_project
from xtraploit.text_pdf import text_pdf


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.data = snapshot(empty_project("Trial (A) / لاہور", ["app.test"]))
        self.raw = render(self.data, "zip")[0]

    def test_reproducible_archive_and_member_hashes(self):
        self.assertEqual(self.raw, render(self.data, "zip")[0])
        self.assertFalse(verify(self.raw)["matched"])
        self.assertTrue(verify(self.raw, digest(self.raw))["matched"])
        with ZipFile(BytesIO(self.raw)) as z:
            manifest = json.loads(z.read("manifest.json"))
            for fmt in ("pdf", "html", "json"):
                name = "report." + fmt
                body = z.read(name)
                self.assertEqual(body, render(self.data, fmt)[0])
                self.assertEqual(manifest["files"][name]["sha256"], digest(body))
                self.assertEqual(manifest["files"][name]["bytes"], len(body))

    def test_modified_report_rejected_even_with_updated_zip_crc(self):
        output = BytesIO()
        with ZipFile(BytesIO(self.raw)) as original, ZipFile(output, "w") as z:
            for info in original.infolist():
                body = original.read(info)
                if info.filename == "report.json":
                    body += b" "
                z.writestr(info, body)
        with self.assertRaises(ValueError):
            verify(output.getvalue())

    def test_independent_digest_rejects_replacement(self):
        other = render(self.data | {"project": "Another"}, "zip")[0]
        with self.assertRaises(ValueError):
            verify(other, digest(self.raw))

    def test_bad_archives(self):
        for data in (b"", self.raw[:-10], self.raw + b"extra", b"x" * (LIMIT + 1)):
            with self.assertRaises(ValueError):
                verify(data)

    def test_paginated_text_preserves_special_characters(self):
        rows = [f"line-{i:03d} (test) \\ endstream <tag>" for i in range(105)]
        raw = text_pdf(rows + ["café", "x" * 300])
        reader = PdfReader(BytesIO(raw), strict=True)
        self.assertEqual(len(reader.pages), 3)
        body = "\n".join(p.extract_text() for p in reader.pages)
        for row in rows:
            self.assertIn(row, body)
        self.assertIn(r"caf\xe9", body)
        self.assertIn("Page 3 of 3", body)

    def test_legacy_snapshot(self):
        del self.data["triage"]
        self.assertTrue(verify(render(self.data, "zip")[0])["files"])


def test_zip_permissions_and_snapshot(client):
    base = "/api/projects/1/"
    assert client.post(base + "reports", json={}).status_code == 200
    url = base + "reports/1.zip"
    result = client.get(url)
    assert result.headers["content-type"] == "application/zip"
    assert result.headers["x-report-sha256"] == digest(result.content)
    assert verify(result.content)["files"]
    client.post(base + "assets", json={"target": "app.test", "source": "Later"})
    assert client.get(url).content == result.content
    client.headers["Authorization"] = "Bearer " + "v" * 40
    assert client.get(url).status_code == 200
    assert client.get("/api/projects/2/reports/1.zip").status_code == 403
    client.headers.clear()
    assert client.get(url).status_code == 401
