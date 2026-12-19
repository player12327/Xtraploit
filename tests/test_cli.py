import json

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
    assert runner.invoke(app, ["--show-completion", "bash"]).exit_code == 0
    assert runner.invoke(app, ["--project", "0", "doctor"]).exit_code != 0
