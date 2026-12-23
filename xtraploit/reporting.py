"""Freeze a project report once and render it in three formats."""

import json
from html import escape
from typing import Literal

from fastapi import HTTPException, Request
from fastapi.responses import Response

from .api import require
from .engine import select
from .report_bundle import bundle, digest
from .report_changes import report_changes
from .store import now
from .text_pdf import text_pdf
from .triage import triage


def snapshot(p):
    findings = sorted(
        p["findings"],
        key=lambda f: (
            f["status"] != "open",
            -f.get("cvss", 4 if f["severity"] == "Medium" else 1),
            -(f.get("epss") or 0),
        ),
    )
    count = sum(f["status"] == "open" for f in findings)
    hits = sum(r["hit"] and not r["false_positive"] for r in p["rules"])
    summary = f"{len(p['assets'])} registered assets. {count} open findings. {hits} of {len(p['rules'])} detection tests passed both controls."
    # Only the latest snapshot per target/domain set is frozen in a report.
    latest_posture = {
        (row["evidence"]["target"], tuple(row["evidence"]["domains"])): row
        for row in p.get("assessments", [])
    }
    latest_sbom = {row["evidence"]["target"]: row for row in p.get("sboms", [])}
    return {
        "posture_assessments": list(latest_posture.values()),
        "component_inventories": list(latest_sbom.values()),
        "traffic_projections": [
            {k: v for k, v in r.items() if k != "frames"}
            for r in {t["target"]: t for t in p.get("traffic", [])}.values()
        ],
        "triage": triage(p),
        "project": p["name"],
        "at": now(),
        "summary": summary,
        "scope": p["scope"],
        "findings": findings,
        "evidence": p["jobs"],
        "assets": p["assets"],
        "rules": p["rules"],
        "simulations": p["simulations"],
    }


def lines(data):
    yield "Xtraploit  /  " + data["project"]
    yield data["at"]
    yield data["summary"]
    yield "Review all imported associations before acting."
    for f in data["findings"]:
        yield ""
        yield f"{f['severity']} | {f['status']} | {f['title']} | {f['target']}"
        yield f["remediation"]
        yield (
            "CVSS "
            + str(f.get("cvss", "unscored"))
            + "   EPSS "
            + str(f.get("epss", "unavailable"))
        )
    yield ""
    yield "Offline posture assessment"
    for row in data.get("posture_assessments", []):
        yield f"{row['evidence']['target']} | {row['summary']} | Evidence {row['evidence_sha256']}"
        for result in row["results"]:
            if result["status"] != "pass":
                yield f"{result['status']} | {result['title']} | {result['remediation']}"
    yield "Component inventory (candidate matches, not confirmed vulnerabilities)"
    for row in data.get("component_inventories", []):
        yield f"{row['evidence']['target']} | {row['summary']} | Evidence {row['evidence_sha256']}"
        for match in row["matches"]:
            yield f"{match['purl']} | {match['cve']} | Candidate; verify applicability"
    yield ""
    yield "Offline traffic evidence"
    for row in data.get("traffic_projections", []):
        yield f"{row['target']} | {row['summary']} | {row['qualification']}"
    if "triage" in data:
        plan = data["triage"]
        yield ""
        yield f"Review queue | {plan['total']} tasks"
        if plan["truncated"]:
            yield "Showing the first 100 tasks by review priority."
        for task in plan["tasks"]:
            yield f"{task['priority']} | {task['target']} | {task['reference']} | {task['certainty']}"
            yield task["action"]
    yield "Evidence appendix"
    for key in ("scope", "evidence", "assets", "rules", "simulations"):
        yield key.upper()
        for item in data[key]:
            yield json.dumps(item, ensure_ascii=True)


def render(data, fmt):
    if fmt == "json":
        return json.dumps(data, indent=2).encode(), "application/json"
    if fmt == "html":
        body = escape("\n".join(lines(data)))
        return (
            '<!doctype html><meta charset="utf-8"><title>Xtraploit report</title><style>body{margin:6%;background:#f4f7fc;color:#102644}pre{font:15px/1.6 monospace;white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>Security review</h1><pre>'
            + body
            + "</pre>"
        ).encode(), "text/html"
    if fmt == "pdf":
        return text_pdf(lines(data)), "application/pdf"
    if fmt == "zip":
        files = {f"report.{f}": render(data, f)[0] for f in ("json", "html", "pdf")}
        return bundle(files), "application/zip"
    raise ValueError("Unknown report format")


def register(app):
    @app.post("/api/projects/{pid}/reports")
    async def create(pid: int, request: Request):
        with app.state.store.project(pid, require(request, pid), "Report frozen") as p:
            data = snapshot(p)
            row = {
                "id": len(p["reports"]) + 1,
                "at": data["at"],
                "summary": data["summary"],
                "data": data,
            }
            if len(json.dumps(data)) > 300000 or len(p["reports"]) >= 12:
                raise HTTPException(413, "Report quota exceeded")
            p["reports"].append(row)
            return {k: v for k, v in row.items() if k != "data"}

    @app.get("/api/projects/{pid}/reports/diff")
    def diff(pid: int, baseline: int, current: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as project:
            reports = project["reports"]
            left = select(reports, "id", baseline)
            right = select(reports, "id", current)
        try:
            return report_changes(left, right)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/api/projects/{pid}/reports/{rid}.{fmt}")
    def download(
        pid: int,
        rid: int,
        fmt: Literal["pdf", "html", "json", "zip"],
        request: Request,
    ):
        require(request, pid)
        with app.state.store.project(pid) as p:
            data = select(p["reports"], "id", rid)["data"]
        result, mime = render(data, fmt)
        return Response(
            result,
            media_type=mime,
            headers={
                "X-Report-SHA256": digest(result),
                "Content-Disposition": f'attachment; filename="xtraploit-{pid}-{rid}.{fmt}"',
            },
        )
