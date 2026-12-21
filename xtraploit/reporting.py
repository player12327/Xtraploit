"""Freeze a project report once and render it in three formats."""

import json
from html import escape
from io import BytesIO
from textwrap import wrap
from typing import Literal

from fastapi import HTTPException, Request
from fastapi.responses import Response
from reportlab.pdfgen import canvas

from .api import require
from .engine import select
from .store import now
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
    out = BytesIO()
    pdf = canvas.Canvas(out, pagesize=(612, 792))
    pdf.setTitle("Xtraploit assessment")
    y = 0
    for line in lines(data):
        for text in wrap(line.encode("ascii", "backslashreplace").decode(), 92) or [""]:
            if y < 42:
                if y:
                    pdf.showPage()
                pdf.setFillColorRGB(0.11, 0.29, 0.54)
                pdf.setFont("Helvetica-Bold", 14)
                pdf.drawString(42, 746, "XTRAPLOIT    /    RESEARCH REPORT")
                pdf.setFont("Courier", 9)
                pdf.setFillColorRGB(0.08, 0.12, 0.2)
                y = 714
            pdf.drawString(42, y, text)
            y -= 13
    pdf.save()
    return out.getvalue(), "application/pdf"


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

    @app.get("/api/projects/{pid}/reports/{rid}.{fmt}")
    def download(
        pid: int, rid: int, fmt: Literal["pdf", "html", "json"], request: Request
    ):
        require(request, pid)
        with app.state.store.project(pid) as p:
            data = select(p["reports"], "id", rid)["data"]
        result, mime = render(data, fmt)
        return Response(
            result,
            media_type=mime,
            headers={
                "Content-Disposition": f'attachment; filename="xtraploit-{pid}-{rid}.{fmt}"'
            },
        )
