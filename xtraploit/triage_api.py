"""Review planning and an explicitly offline model handoff."""

from fastapi import Request

from .api import require
from .triage import ai_handoff, triage


def register(app):
    @app.get("/api/projects/{pid}/triage")
    async def review(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return triage(p)

    @app.get("/api/projects/{pid}/triage/ai-handoff")
    async def handoff(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return ai_handoff(p)
