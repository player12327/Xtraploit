"""Scope-restricted offline traffic evidence routes."""

from fastapi import HTTPException, Request

from .api import require, scoped
from .store import now
from .traffic import TrafficImport, summarize


def register(app):
    @app.post("/api/projects/{pid}/traffic")
    async def ingest(pid: int, data: TrafficImport, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Traffic projection imported"
        ) as p:
            scoped(p, data.target)
            rows = p.setdefault("traffic", [])
            if len(rows) >= 50:
                raise HTTPException(409, "Traffic evidence quota reached")
            row = summarize(data) | {"id": len(rows) + 1, "at": now()}
            rows.append(row)
            return {k: v for k, v in row.items() if k != "frames"}

    @app.get("/api/projects/{pid}/traffic")
    async def inventory(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return [
                {k: v for k, v in row.items() if k != "frames"}
                for row in p.get("traffic", [])
            ]

    @app.get("/api/projects/{pid}/traffic/{tid}")
    async def detail(pid: int, tid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            for row in p.get("traffic", []):
                if row["id"] == tid:
                    return row
            raise HTTPException(404, "Unknown traffic projection")
