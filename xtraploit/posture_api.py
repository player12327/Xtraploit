"""Authorized project routes for versioned offline posture assessments."""

from fastapi import HTTPException, Request

from .api import require, scoped
from .posture import AssessmentInput, CATALOG_VERSION, catalog, compare, evaluate, sarif
from .store import now


def find(project, aid):
    for row in project.get("assessments", []):
        if row["id"] == aid:
            return row
    raise HTTPException(404, "Unknown assessment")


def register(app):
    @app.get("/api/projects/{pid}/posture/catalog")
    async def controls(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid):
            return {"version": CATALOG_VERSION, "controls": catalog()}

    @app.get("/api/projects/{pid}/posture")
    async def assessments(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return [
                {k: v for k, v in row.items() if k not in ("results", "evidence")}
                | {
                    "target": row["evidence"]["target"],
                    "domains": row["evidence"]["domains"],
                }
                for row in p.get("assessments", [])
            ]

    @app.post("/api/projects/{pid}/posture")
    async def assess(pid: int, data: AssessmentInput, request: Request):
        actor = require(request, pid)
        with app.state.store.project(pid, actor, "Posture assessment recorded") as p:
            scoped(p, data.target)
            rows = p.setdefault("assessments", [])
            if len(rows) >= 60:
                raise HTTPException(409, "Assessment quota reached")
            row = evaluate(data) | {"id": len(rows) + 1, "at": now()}
            rows.append(row)
            return row

    @app.get("/api/projects/{pid}/posture/diff")
    async def diff(pid: int, baseline: int, current: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            try:
                return compare(find(p, baseline), find(p, current))
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from exc

    @app.get("/api/projects/{pid}/posture/{aid}")
    async def assessment(pid: int, aid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return find(p, aid)

    @app.get("/api/projects/{pid}/posture/{aid}/sarif")
    async def export(pid: int, aid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return sarif(find(p, aid))
