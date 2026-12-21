import asyncio
import json
import os
import re
import secrets
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import __version__
from .store import empty_project, open_store


class Model(BaseModel):
    model_config = ConfigDict(
        extra="forbid", str_strip_whitespace=True, allow_inf_nan=False
    )


Name = Annotated[str, Field(min_length=1, max_length=80, pattern=r"^[^\x00-\x1f]+$")]
Target = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9.-]{0,126}$")]


class Project(Model):
    name: Name
    scope: list[Target] = Field(min_length=1, max_length=100)


def keys():
    raw = json.loads(os.environ.get("XTRAPLOIT_KEYS", "{}"))
    if not isinstance(raw, dict) or not raw:
        raise RuntimeError("Configure XTRAPLOIT_KEYS before starting")
    principals = {}
    for actor, value in raw.items():
        token = value["token"]
        role = value["role"]
        projects = value.get("projects", [])
        project_roles = value.get("project_roles", {})
        if (
            not re.fullmatch("[a-zA-Z0-9_-]{1,40}", actor)
            or role not in ("admin", "analyst", "viewer")
            or not re.fullmatch("[A-Za-z0-9_-]{32,128}", token)
            or token in principals
            or not isinstance(projects, list)
            or any(type(p) is not int or p < 1 for p in projects)
            or not isinstance(project_roles, dict)
            or any(
                k not in {str(p) for p in projects}
                or v not in ("analyst", "viewer")
                or (role == "viewer" and v != "viewer")
                for k, v in project_roles.items()
            )
        ):
            raise RuntimeError("Invalid principal configuration")
        principals[token] = {
            "actor": actor,
            "role": role,
            "projects": projects,
            "project_roles": project_roles,
        }
    return principals


def allowed(user, pid):
    return user["role"] == "admin" or pid in user["projects"]


def require(request, pid=None, admin=False):
    u = request.state.user
    if (
        (pid is not None and not allowed(u, pid))
        or (admin and u["role"] != "admin")
        or (
            request.method != "GET"
            and u.get("project_roles", {}).get(str(pid), u["role"]) == "viewer"
        )
    ):
        raise HTTPException(403, "Permission denied")
    return u["actor"]


def scoped(project, target):
    if target not in project["scope"]:
        raise HTTPException(403, "Outside approved scope")


def create_app():
    @asynccontextmanager
    async def lifespan(app):
        app.state.keys = keys()
        app.state.store = open_store()
        from .engine import worker

        task = None
        if os.getenv("XTRAPLOIT_EMBEDDED_WORKER", "1") == "1":
            task = asyncio.create_task(worker(app.state.store))
        try:
            yield
        finally:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    app = FastAPI(
        title="Xtraploit",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    buckets: dict[str, deque] = defaultdict(deque)

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if request.url.path.startswith("/api"):
            value = request.headers.get("authorization", "")
            user = next(
                (
                    u
                    for k, u in app.state.keys.items()
                    if secrets.compare_digest(value.encode(), ("Bearer " + k).encode())
                ),
                None,
            )
            bucket = buckets[user["actor"] if user else "!"]
            clock = time.monotonic()
            while bucket and bucket[0] < clock - 60:
                bucket.popleft()
            if len(bucket) >= (240 if user else 20):
                return JSONResponse({"detail": "Rate limited"}, 429)
            bucket.append(clock)
            if not user:
                return JSONResponse({"detail": "Valid bearer key required"}, 401)
            request.state.user = user
            if request.method in ("POST", "PUT", "PATCH"):
                size = request.headers.get("content-length", "")
                if (
                    not size.isdecimal()
                    or len(size) > 6
                    or int(size) > 65536
                    or "transfer-encoding" in request.headers
                ):
                    return JSONResponse(
                        {"detail": "Send at most 64 KiB with Content-Length"}, 413
                    )
                try:
                    body = await request.body()
                    if len(body) != int(size) or len(body) > 65536:
                        return JSONResponse({"detail": "Invalid body length"}, 413)
                    if body:
                        json.loads(body)
                except (ValueError, RecursionError, UnicodeError):
                    return JSONResponse({"detail": "Invalid JSON"}, 422)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            }
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        err = exc.errors()[0]
        return JSONResponse(
            {"detail": ".".join(map(str, err["loc"])) + " " + err["msg"]}, 422
        )

    @app.get("/api/projects")
    async def projects(request: Request):
        u = request.state.user
        return {
            "user": u,
            "projects": [p for p in app.state.store.projects() if allowed(u, p["id"])],
        }

    @app.post("/api/projects")
    async def create(data: Project, request: Request):
        actor = require(request, admin=True)
        return {
            "id": app.state.store.create(
                empty_project(data.name, sorted(set(data.scope))), actor
            )
        }

    @app.get("/api/projects/{pid}")
    async def project(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            p["reports"] = [
                {k: v for k, v in r.items() if k != "data"} for r in p["reports"]
            ]
            # Dedicated bounded snapshot endpoints avoid returning
            # potentially large evidence payloads on every dashboard refresh.
            p.pop("assessments", None)
            p.pop("sboms", None)
            p.pop("traffic", None)
            return dict(p, history=app.state.store.history(pid))

    from . import (
        detection,
        engine,
        inventory,
        lab,
        posture_api,
        reporting,
        sbom_api,
        signature_api,
        traffic_api,
        triage_api,
    )

    for module in (
        engine,
        reporting,
        detection,
        lab,
        inventory,
        posture_api,
        sbom_api,
        signature_api,
        traffic_api,
        triage_api,
    ):
        module.register(app)
    app.mount(
        "/", StaticFiles(directory=Path(__file__).parent / "web", html=True), name="web"
    )
    return app
