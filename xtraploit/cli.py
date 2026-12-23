"""Local workstation entry point. Never forward keys to a remote host."""

import json
import os
import re
import secrets

import httpx
import typer
from rich.console import Console

from . import __version__

app = typer.Typer(help="Xtraploit · offline research", no_args_is_help=True)
groups = {}
for name in [
    "modules",
    "projects",
    "assets",
    "lab",
    "reports",
    "config",
    "jobs",
    "plugins",
    "posture",
    "sbom",
    "traffic",
    "triage",
]:
    groups[name] = typer.Typer(no_args_is_help=True)
    app.add_typer(groups[name], name=name)


@app.callback()
def options(
    ctx: typer.Context,
    profile: str = "local",
    project: int = 1,
    json_output: bool = typer.Option(False, "--json"),
):
    """Use a project ID, a named environment profile and optional JSON output."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", profile) or project < 1:
        raise typer.BadParameter("Invalid profile or project ID")
    prefix = "XTRAPLOIT_" + ("" if profile == "local" else profile.upper() + "_")
    port = os.getenv(prefix + "PORT", "8765")
    if not port.isdecimal() or len(port) > 5 or not 0 < int(port) < 65536:
        raise typer.BadParameter("Invalid port")
    ctx.obj = {
        "profile": profile,
        "base": "http://127.0.0.1:" + port,
        "project": project,
        "json": json_output,
        "prefix": prefix,
    }


def show(ctx, value):
    if ctx.obj["json"]:
        typer.echo(json.dumps(value))
    else:
        console = Console()
        console.print("Xtraploit", style="bold cyan")
        console.print(value, markup=False)


def call(ctx, suffix="", body=None, root=False):
    conf = ctx.obj
    key = os.environ.get(conf["prefix"] + "KEY", "")
    if not key:
        raise typer.BadParameter("Set " + conf["prefix"] + "KEY")
    url = (
        conf["base"]
        + "/api/projects"
        + ("" if root else "/" + str(conf["project"]))
        + suffix
    )
    try:
        with httpx.Client(trust_env=False, timeout=10) as client:
            response = client.request(
                "POST" if body is not None else "GET",
                url,
                json=body,
                headers={"Authorization": "Bearer " + key},
            )
            data = response.json()
            if not response.is_success:
                raise typer.BadParameter(data.get("detail", "Request rejected"))
            return data
    except (httpx.HTTPError, ValueError) as exc:
        raise typer.BadParameter("Check the local API and profile port") from exc


@app.command()
def version(ctx: typer.Context):
    show(ctx, {"version": __version__})


@app.command()
def doctor(ctx: typer.Context):
    data = call(ctx, root=True)
    show(
        ctx,
        {
            "api": "connected",
            "projects": len(data["projects"]),
            "actor": data["user"]["actor"],
        },
    )


@app.command()
def keygen():
    """Print a new random key for local setup."""
    typer.echo(secrets.token_urlsafe(32))


@app.command()
def serve(ctx: typer.Context):
    """Start a single API worker and dashboard on loopback."""
    import uvicorn

    conf = ctx.obj
    key = os.getenv(conf["prefix"] + "KEY")
    if not os.getenv("XTRAPLOIT_KEYS"):
        if not key:
            raise typer.BadParameter("Set a local KEY or XTRAPLOIT_KEYS")
        os.environ["XTRAPLOIT_KEYS"] = json.dumps(
            {"local": {"role": "admin", "token": key}}
        )
    uvicorn.run(
        "xtraploit.api:create_app",
        factory=True,
        host="127.0.0.1",
        port=int(conf["base"].split(":")[-1]),
        proxy_headers=False,
        access_log=False,
    )


@groups["config"].command("show")
def config(ctx: typer.Context):
    show(ctx, ctx.obj)


@groups["projects"].command("list")
def projects(ctx: typer.Context):
    show(ctx, call(ctx, root=True)["projects"])


@groups["projects"].command("create")
def create(ctx: typer.Context, name: str, scope: str):
    """Provide a comma-separated list of approved identifiers."""
    show(ctx, call(ctx, body={"name": name, "scope": scope.split(",")}, root=True))


@groups["modules"].command("list")
def modules(ctx: typer.Context):
    show(ctx, call(ctx, "/modules")["modules"])


@groups["modules"].command("info")
def info(ctx: typer.Context, module: str):
    for m in call(ctx, "/modules")["modules"]:
        if m["id"] == module:
            show(ctx, m)
            return
    raise typer.BadParameter("Unknown module")


@groups["jobs"].command("run")
def run(ctx: typer.Context, target: str, module: str):
    show(ctx, call(ctx, "/jobs", {"target": target, "module": module}))


@groups["jobs"].command("cancel")
def cancel(ctx: typer.Context, job: int):
    """Use zero to cancel all pending jobs in the project."""
    show(ctx, call(ctx, "/cancel/" + str(job), {}))


def register_list(name):
    @groups[name].command("list")
    def records(ctx: typer.Context):
        show(ctx, call(ctx)[name])


for group in ("assets", "reports", "jobs", "plugins"):
    register_list(group)


def register_import(name, verb):
    @groups[name].command(verb)
    def ingest(ctx: typer.Context, file: typer.FileText):
        """Import one JSON document."""
        try:
            data = json.loads(file.read(65537))
        except ValueError as exc:
            raise typer.BadParameter("Invalid JSON") from exc
        show(ctx, call(ctx, "/" + name, data))


register_import("assets", "import")
register_import("plugins", "install")


def register_lab(verb):
    @groups["lab"].command(verb)
    def lab(ctx: typer.Context):
        """Manage the project simulation gate."""
        show(
            ctx,
            {
                "lab": call(ctx)["lab"]
                if verb == "status"
                else call(ctx, "/lab", {"enabled": verb == "start"})["lab"]
            },
        )


for verb in ("start", "stop", "status"):
    register_lab(verb)


@groups["lab"].command("capture")
def fixture(ctx: typer.Context):
    """Replace app.test evidence with the fixed isolated Docker fixture."""
    import subprocess

    from .lab import capture

    if call(ctx, root=True)["user"]["role"] == "viewer":
        raise typer.BadParameter("Analyst role required")
    state = call(ctx)
    if not state["lab"] or "app.test" not in state["scope"]:
        raise typer.BadParameter("Start the lab in a project allowing app.test")
    try:
        evidence = capture()
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise typer.BadParameter(
            "Docker fixture failed. Check daemon and image access."
        ) from exc
    if not call(ctx)["lab"]:
        raise typer.BadParameter("Lab closed during capture")
    show(ctx, call(ctx, "/assets", evidence))


@groups["posture"].command("catalog")
def posture_catalog(ctx: typer.Context):
    show(ctx, call(ctx, "/posture/catalog"))


@groups["posture"].command("list")
def posture_list(ctx: typer.Context):
    show(ctx, call(ctx, "/posture"))


@groups["posture"].command("assess")
def posture_assess(ctx: typer.Context, file: typer.FileText):
    """Assess a sanitized observation JSON document without contacting targets."""
    try:
        raw = file.read(65537)
        if len(raw.encode("utf-8")) > 65536:
            raise ValueError("Input exceeds 64 KiB")
        data = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise typer.BadParameter("Expected JSON of at most 64 KiB") from exc
    show(ctx, call(ctx, "/posture", data))


@groups["posture"].command("show")
def posture_show(ctx: typer.Context, assessment: int):
    show(ctx, call(ctx, "/posture/" + str(assessment)))


@groups["posture"].command("diff")
def posture_diff(ctx: typer.Context, baseline: int, current: int):
    show(ctx, call(ctx, f"/posture/diff?baseline={baseline}&current={current}"))


@groups["posture"].command("sarif")
def posture_sarif(ctx: typer.Context, assessment: int):
    show(ctx, call(ctx, "/posture/" + str(assessment) + "/sarif"))


@groups["sbom"].command("import")
def sbom_import(ctx: typer.Context, file: typer.FileText):
    """Import a normalized component and advisory inventory."""
    try:
        raw = file.read(65537)
        if len(raw.encode("utf-8")) > 65536:
            raise ValueError("Input exceeds 64 KiB")
        data = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise typer.BadParameter("Expected JSON of at most 64 KiB") from exc
    show(ctx, call(ctx, "/sboms", data))


@groups["sbom"].command("list")
def sbom_list(ctx: typer.Context):
    show(ctx, call(ctx, "/sboms"))


@groups["sbom"].command("show")
def sbom_show(ctx: typer.Context, snapshot: int):
    show(ctx, call(ctx, "/sboms/" + str(snapshot)))


@groups["sbom"].command("diff")
def sbom_diff(ctx: typer.Context, baseline: int, current: int):
    show(ctx, call(ctx, f"/sboms/diff?baseline={baseline}&current={current}"))


def load_document(file):
    try:
        raw = file.read(65537)
        if len(raw.encode("utf-8")) > 65536:
            raise ValueError("Input exceeds 64 KiB")
        return json.loads(raw)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise typer.BadParameter("Expected JSON of at most 64 KiB") from exc


@groups["traffic"].command("import")
def traffic_import(ctx: typer.Context, target: str, file: typer.FileText):
    """Import the three-field UShark JSON projection."""
    data = {
        "target": target,
        "source": "UShark offline projection",
        "format": "ushark-3-projection",
        "frames": load_document(file),
    }
    show(ctx, call(ctx, "/traffic", data))


@groups["traffic"].command("list")
def traffic_list(ctx: typer.Context):
    show(ctx, call(ctx, "/traffic"))


@groups["traffic"].command("show")
def traffic_show(ctx: typer.Context, snapshot: int):
    show(ctx, call(ctx, "/traffic/" + str(snapshot)))


@groups["sbom"].command("standard")
def sbom_standard(ctx: typer.Context, target: str, format: str, file: typer.FileText):
    if format not in ("cyclonedx", "spdx"):
        raise typer.BadParameter("Use cyclonedx or spdx")
    show(
        ctx,
        call(
            ctx,
            "/sboms/standard",
            {
                "target": target,
                "source": "Standard JSON import",
                "format": format,
                "document": load_document(file),
            },
        ),
    )


@groups["plugins"].command("install-signed")
def signed_plugin(ctx: typer.Context, file: typer.FileText):
    show(ctx, call(ctx, "/plugins/signed", load_document(file)))


@groups["triage"].command("review")
def review_plan(ctx: typer.Context):
    show(ctx, call(ctx, "/triage"))


@groups["triage"].command("handoff")
def model_handoff(ctx: typer.Context):
    show(ctx, call(ctx, "/triage/ai-handoff"))


@app.command("migrate-postgres")
def migrate_postgres(
    ctx: typer.Context,
    source: str,
    apply: bool = typer.Option(False, "--apply"),
):
    """Dry-run by default; copy a stopped SQLite installation to an empty database."""
    from .migrate import migrate

    dsn = os.getenv("XTRAPLOIT_POSTGRES_DSN", "")
    if apply and not dsn:
        raise typer.BadParameter("Set XTRAPLOIT_POSTGRES_DSN")
    try:
        result = migrate(source, dsn, apply=apply)
    except (ValueError, OSError, ImportError) as exc:
        raise typer.BadParameter(
            "Migration failed; check source and destination"
        ) from exc
    show(ctx, result)


@groups["triage"].command("local-model")
def local_model(
    ctx: typer.Context,
    model: str,
    approve: bool = typer.Option(False, "--approve"),
):
    """Explicitly send anonymized classifications to a local Ollama server."""
    from .local_ai import review_local

    if not approve:
        raise typer.BadParameter(
            "Review the handoff and configure a local-only model, then use --approve"
        )
    try:
        show(ctx, review_local(call(ctx, "/triage/ai-handoff"), model))
    except (httpx.HTTPError, ValueError) as exc:
        raise typer.BadParameter(
            "Local model review failed; check server and model"
        ) from exc


def _copy_database(ctx: typer.Context, source: str, destination: str) -> None:
    import sqlite3

    from .recovery import copy_sqlite

    try:
        result = copy_sqlite(source, destination)
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise typer.BadParameter(
            "Database copy failed; check source integrity, destination and permissions"
        ) from exc
    show(ctx, result)


@app.command("backup-sqlite")
def backup_sqlite(ctx: typer.Context, source: str, destination: str):
    """Copy a trusted SQLite installation to a new backup file."""
    _copy_database(ctx, source, destination)


@app.command("restore-sqlite")
def restore_sqlite(ctx: typer.Context, source: str, destination: str):
    """Recover a trusted backup to a new file, without replacing a live database."""
    _copy_database(ctx, source, destination)


@groups["reports"].command("create")
def create_report(ctx: typer.Context):
    """Freeze a review snapshot in the selected project."""
    show(ctx, call(ctx, "/reports", {}))


@groups["reports"].command("diff")
def diff_reports(ctx: typer.Context, baseline: int, current: int):
    """Compare finding status and control evidence across two frozen reports."""
    show(ctx, call(ctx, f"/reports/diff?baseline={baseline}&current={current}"))


@groups["reports"].command("verify")
def verify_report(
    ctx: typer.Context,
    file: typer.FileBinaryRead,
    sha256: str | None = typer.Option(None, "--sha256"),
):
    """Check a ZIP offline, optionally against an independently retained digest."""
    from .report_bundle import LIMIT, verify

    try:
        result = verify(file.read(LIMIT + 1), sha256)
    except (ValueError, OSError) as exc:
        raise typer.BadParameter("Report bundle verification failed") from exc
    show(ctx, result)
