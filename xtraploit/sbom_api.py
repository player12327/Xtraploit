"""Project-scoped software composition inventory."""

from fastapi import HTTPException, Request

from .api import require, scoped
from .sbom import Inventory, compare, snapshot
from .sbom_formats import StandardInventory, convert
from .store import now


def find(project, sid):
    for row in project.get("sboms", []):
        if row["id"] == sid:
            return row
    raise HTTPException(404, "Unknown inventory")


def register(app):
    @app.post("/api/projects/{pid}/sboms")
    async def ingest(pid: int, data: Inventory, request: Request):
        actor = require(request, pid)
        with app.state.store.project(pid, actor, "Component inventory recorded") as p:
            scoped(p, data.target)
            rows = p.setdefault("sboms", [])
            if len(rows) >= 40:
                raise HTTPException(409, "Inventory quota reached")
            row = snapshot(data) | {"at": now(), "id": len(rows) + 1}
            rows.append(row)
            return row

    @app.post("/api/projects/{pid}/sboms/standard")
    async def standard(pid: int, data: StandardInventory, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Standard component inventory imported"
        ) as p:
            scoped(p, data.target)
            try:
                inventory, provenance = convert(data)
            except (TypeError, ValueError) as exc:
                raise HTTPException(422, str(exc)) from exc
            rows = p.setdefault("sboms", [])
            if len(rows) >= 40:
                raise HTTPException(409, "Inventory quota reached")
            row = snapshot(inventory) | {
                "at": now(),
                "id": len(rows) + 1,
                "import": provenance,
            }
            rows.append(row)
            return row

    @app.get("/api/projects/{pid}/sboms")
    async def inventories(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return [
                {k: v for k, v in r.items() if k not in ("evidence", "matches")}
                | {"target": r["evidence"]["target"]}
                for r in p.get("sboms", [])
            ]

    @app.get("/api/projects/{pid}/sboms/diff")
    async def diff(pid: int, baseline: int, current: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            try:
                return compare(find(p, baseline), find(p, current))
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from exc

    @app.get("/api/projects/{pid}/sboms/{sid}")
    async def inventory(pid: int, sid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return find(p, sid)
