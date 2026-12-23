import json

import pytest
from typer.testing import CliRunner

from xtraploit.cli import app


def test_cli(monkeypatch):
    runner = CliRunner()
    monkeypatch.setenv("XTRAPLOIT_TEAM_KEY", "secret")
    monkeypatch.setenv("XTRAPLOIT_TEAM_PORT", "8766")
    result = runner.invoke(app, ["--json", "--profile", "team", "config", "show"])
    assert "secret" not in result.output
    assert json.loads(result.output)["base"].endswith(":8766")
    assert runner.invoke(app, ["--json", "version"]).exit_code == 0
    assert runner.invoke(app, ["--project", "0", "doctor"]).exit_code != 0


@pytest.mark.parametrize("shell", ["bash", "zsh", "powershell"])
def test_shell_completion(monkeypatch, shell):
    # Hosted runners do not always have an interactive parent shell.
    monkeypatch.setattr("shellingham.detect_shell", lambda: (shell, shell))
    result = CliRunner().invoke(app, ["--show-completion"])
    assert result.exit_code == 0, result.output
    assert f"complete_{shell}" in result.output


def test_sqlite_recovery_commands(tmp_path):
    from xtraploit.store import Store, empty_project

    source = tmp_path / "source.db"
    backup = tmp_path / "backup.db"
    restored = tmp_path / "restored.db"
    Store(source).create(empty_project("Recovery", ["app.test"]), "admin")
    runner = CliRunner()
    result = runner.invoke(app, ["--json", "backup-sqlite", str(source), str(backup)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["projects"] == 1
    result = runner.invoke(
        app, ["--json", "restore-sqlite", str(backup), str(restored)]
    )
    assert result.exit_code == 0, result.output
    assert Store(restored).projects()[0]["name"] == "Recovery"
    result = runner.invoke(
        app, ["--json", "restore-sqlite", str(backup), str(restored)]
    )
    assert result.exit_code != 0


def test_offline_bundle_verification(tmp_path, monkeypatch):
    from xtraploit.report_bundle import digest
    from xtraploit.reporting import render, snapshot
    from xtraploit.store import empty_project

    monkeypatch.delenv("XTRAPLOIT_KEY", raising=False)
    data = snapshot(empty_project("Report", ["app.test"]))
    raw = render(data, "zip")[0]
    path = tmp_path / "report.zip"
    path.write_bytes(raw)
    args = ["--json", "reports", "verify", str(path), "--sha256"]
    runner = CliRunner()
    result = runner.invoke(app, [*args, digest(raw)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["matched"] is True
    assert runner.invoke(app, [*args, "0" * 64]).exit_code != 0
