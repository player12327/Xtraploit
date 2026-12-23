"""Run on an ephemeral loopback listener with an isolated database."""

import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest
from playwright.sync_api import expect, sync_playwright


@pytest.fixture
def live(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    key = secrets.token_urlsafe(32)
    env = {
        **os.environ,
        "XTRAPLOIT_KEY": key,
        "XTRAPLOIT_DB": str(tmp_path / "ui.db"),
        "XTRAPLOIT_PORT": str(port),
    }
    env.pop("XTRAPLOIT_KEYS", None)
    proc = subprocess.Popen(["xtraploit", "serve"], env=env)
    try:
        for _ in range(100):
            try:
                if httpx.get(base, trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            pytest.fail("API did not start")
        yield base, key, env
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_cli_live(live):
    _base, _key, env = live

    def cli(*args):
        return json.loads(
            subprocess.check_output(["xtraploit", "--json", *args], env=env)
        )

    assert cli("doctor")["api"] == "connected"
    cli("projects", "create", "Trial", "app.test")
    cli("assets", "import", "examples/asset.json")
    assert len(cli("assets", "list")) == 1
    assert len(cli("projects", "list")) == 1
    assert cli("modules", "info", "web.csp")["name"] == "Content security policy"
    assert len(cli("modules", "list")) == 4
    assert cli("lab", "start")["lab"]
    if os.getenv("TEST_DOCKER") == "1":
        assert cli("lab", "capture")["target"] == "app.test"
    assert cli("lab", "status")["lab"]
    assert not cli("lab", "stop")["lab"]
    assert cli("jobs", "run", "app.test", "web.csp")["id"] == 1
    assert cli("reports", "list") == []
    assert len(cli("posture", "catalog")["controls"]) == 37
    assert cli("posture", "assess", "examples/posture.json")["id"] == 1
    assert cli("posture", "show", "1")["summary"]["review"] == 1
    assert cli("posture", "sarif", "1")["version"] == "2.1.0"
    assert cli("sbom", "import", "examples/component-inventory.json")["id"] == 1
    assert cli("sbom", "show", "1")["summary"]["candidate_matches"] == 1
    assert (
        cli("traffic", "import", "app.test", "examples/ushark-projection.json")[
            "summary"
        ]["record_count"]
        == 3
    )
    assert (
        cli(
            "sbom",
            "standard",
            "app.test",
            "cyclonedx",
            "examples/cyclonedx-subset.json",
        )["summary"]["components"]
        == 1
    )
    assert cli("triage", "handoff")["disclosure"]
    assert cli("reports", "create")["id"] == 1
    assert cli("reports", "create")["id"] == 2
    assert cli("reports", "diff", "1", "2")["current"] == 2


def test_ui(live):
    base, key, _ = live
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=os.getenv("XTRAPLOIT_TEST_CHROMIUM")
            or shutil.which("chromium")
        )
        page = browser.new_page(viewport={"width": 1440, "height": 960})
        page.set_default_timeout(5000)
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.on(
            "response",
            lambda r: errors.append((r.status, r.url)) if r.status >= 400 else None,
        )
        page.goto(base)

        def click(name):
            page.get_by_role("button", name=name, exact=True).click()

        def nav(name):
            page.locator("nav").get_by_role("button", name=name, exact=True).click()

        def fill(label, value):
            page.get_by_label(label).fill(value)

        fill("Access key", key)
        click("Open workspace")
        click("+ New project")
        fill("Project name", "Atlas research")
        fill("Approved identifiers", "app.test, docs.test, mail.test")
        click("Create project")
        click("View assets")
        click("+ Import evidence")
        click("Import")
        expect(page.locator("main")).to_contain_text("Synthetic fixture")
        nav("Modules")
        fill("Search modules", "web.csp")
        expect(page.locator("#cards section")).to_have_count(1)
        nav("Campaigns")
        click("New campaign")
        fill("Campaign name", "Baseline")
        click("Run campaign")
        expect(page.locator("main")).to_contain_text("Baseline")
        nav("Lab")
        click("Start lab")
        expect(page.locator("main")).to_contain_text("Enabled")
        nav("Studio")
        click("Generate sample")
        click("Generate")
        expect(page.locator("main")).to_contain_text("process_start")
        nav("Detection")
        click("Test Sigma")
        fill("ATT&CK", "T1059")
        click("Evaluate")
        expect(page.locator("main")).to_contain_text("Pass")
        nav("Jobs")
        expect(page.locator(".pill")).to_have_text(
            ["Review"] * 4, ignore_case=True, timeout=10000
        )
        nav("Posture")
        click("New assessment")
        click("Import")
        expect(page.locator("main")).to_contain_text("app.test")
        click("Evidence")
        expect(page.locator("dialog")).to_contain_text("evidence_sha256")
        click("Close")
        nav("Components")
        click("Import inventory")
        click("Import")
        expect(page.locator("main")).to_contain_text("1 components")
        nav("Traffic")
        click("Import projection")
        click("Import")
        expect(page.locator("main")).to_contain_text("1 frames")
        click("Evidence")
        expect(page.locator("dialog")).to_contain_text("projection_sha256")
        click("Close")
        nav("Components")
        click("Standard JSON")
        click("Import")
        expect(page.locator("main")).to_contain_text("1 components")
        nav("Triage")
        click("Anonymized AI handoff")
        expect(page.locator("dialog")).to_contain_text(
            "No external model was contacted"
        )
        click("Close")
        nav("Overview")
        expect(page.locator("main h1")).to_have_text("Overview")
        if os.getenv("CAPTURE") == "1":
            page.screenshot(path="docs/dashboard.png", full_page=True)
        page.keyboard.press("Control+k")
        fill("Find a page", "reports")
        page.keyboard.press("Enter")
        click("Create report")
        with page.expect_download() as dl:
            click("JSON")
        assert len(json.loads(Path(dl.value.path()).read_text())["findings"]) == 4
        with page.expect_download() as dl:
            click("ZIP")
        checksum = hashlib.sha256(Path(dl.value.path()).read_bytes()).hexdigest()
        expect(page.locator("dialog")).to_contain_text(checksum)
        click("Close")
        click("Create report")
        click("Compare reports")
        with page.expect_download() as comparison:
            click("Download comparison")
        changes = json.loads(Path(comparison.value.path()).read_text())
        assert (changes["baseline"], changes["current"]) == (1, 2)
        for name in [
            "Intelligence",
            "Reconnaissance",
            "Activity",
            "Plugins",
            "Settings",
            "Overview",
        ]:
            nav(name)
            expect(page.locator("nav .active")).to_have_text(name)
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.body.scrollWidth <= innerWidth")
        click("Menu")
        nav("Settings")
        click("Sign out")
        expect(page.locator(".login")).to_be_visible()
        assert errors == []
        browser.close()
