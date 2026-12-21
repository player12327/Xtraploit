"""Manifest registry and durable, single-worker evidence queue."""

import asyncio
import logging
import os
from typing import Literal

from fastapi import HTTPException, Request
from pydantic import Field, model_validator

from .api import Model, Name, Target, require, scoped
from .store import now


class Manifest(Model):
    id: str = Field(pattern="^[a-z][a-z0-9.-]{2,47}$")
    name: Name
    author: Name
    description: str = Field(min_length=5, max_length=320)
    version: str = Field(
        pattern=r"^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})$"
    )
    category: Literal["headers", "tls"]
    platform: Literal["web"] = "web"
    permission: Literal["evidence.read"] = "evidence.read"
    documentation: str = Field(min_length=8, max_length=320)
    header: str | None = Field(default=None, pattern="^[a-z][a-z0-9-]{0,62}$")
    days: int | None = Field(default=None, ge=0, le=365)

    @model_validator(mode="after")
    def compatible(self):
        if (self.category == "headers") != (self.header is not None) or (
            self.category == "tls"
        ) != (self.days is not None):
            raise ValueError("Supply header for headers or days for tls")
        return self


BUILTINS = [
    Manifest(
        id="web." + key,
        name=name,
        author="Xtraploit",
        version="1.0.0",
        description="Checks supplied evidence for " + name.lower() + ".",
        documentation=doc,
        category="headers" if h else "tls",
        header=h,
        days=None if h else 30,
    ).model_dump()
    for key, name, h, doc in [
        (
            "csp",
            "Content security policy",
            "content-security-policy",
            "Review and deploy a restrictive policy appropriate to the application.",
        ),
        (
            "hsts",
            "Strict transport security",
            "strict-transport-security",
            "Confirm HTTPS readiness before enabling HSTS.",
        ),
        (
            "mime",
            "MIME sniffing protection",
            "x-content-type-options",
            "Set X-Content-Type-Options to nosniff.",
        ),
        (
            "certificate",
            "Certificate renewal",
            None,
            "Check the expiry date and schedule certificate renewal.",
        ),
    ]
]


def modules(p):
    return BUILTINS + p["plugins"]


def evaluate(rule, asset):
    if rule["category"] == "headers":
        values = asset.get("headers")
        if values is None:
            return "unknown"
        return "pass" if values.get(rule["header"], "").strip() else "review"
    days = asset.get("tls_days")
    return "unknown" if days is None else ("review" if days <= rule["days"] else "pass")


def select(rows, key, value):
    for r in rows:
        if r[key] == value:
            return r
    raise HTTPException(404, "No matching record")


class Run(Model):
    target: Target
    module: Name


class Campaign(Model):
    name: Name
    checks: list[Run] = Field(min_length=1, max_length=20)


def enqueue(p, run):
    scoped(p, run.target)
    asset = select(p["assets"], "target", run.target)
    rule = select(modules(p), "id", run.module)
    if len(p["jobs"]) >= 250:
        raise HTTPException(409, "Job quota reached")
    job = {
        "id": len(p["jobs"]) + 1,
        "at": now(),
        "status": "queued",
        "rule": rule,
        "evidence": asset,
    }
    p["jobs"].append(job)
    return job["id"]


def advance(store, pid):
    # One transaction covers selection AND completion. SQLite serializes
    # writes; PostgreSQL locks only this project row. Competing workers cannot
    # create duplicate findings even when both see the ready index.
    with store.project(pid, "worker", "Queue transition") as p:
        j = next(
            (j for j in p["jobs"] if j["status"] in ("queued", "running")),
            None,
        )
        if j is None:
            return False
        scoped(p, j["evidence"]["target"])
        if j["status"] == "queued":
            j["status"] = "running"
        else:
            result = evaluate(j["rule"], j["evidence"])
            j.update(status="completed", result=result, finished=now())
            if result == "review":
                p["findings"].append(
                    {
                        "id": len(p["findings"]) + 1,
                        "job": j["id"],
                        "title": j["rule"]["name"],
                        "target": j["evidence"]["target"],
                        "severity": "Medium"
                        if j["rule"]["category"] == "tls"
                        else "Low",
                        "remediation": j["rule"]["documentation"],
                        "status": "open",
                        "at": now(),
                    }
                )
    return True


async def worker(store):
    while True:
        await asyncio.sleep(0.5)
        try:
            ready = await asyncio.to_thread(store.ready)
            for pid in ready:
                try:
                    await asyncio.to_thread(advance, store, pid)
                except Exception:
                    logging.getLogger(__name__).exception(
                        "Queue failure, project %s", pid
                    )
        except Exception:
            logging.getLogger(__name__).exception("Queue storage unavailable")


def install_manifest(p, data, signer=None):
    if data.id.startswith("web."):
        raise HTTPException(409, "Reserved namespace")
    plugins = p["plugins"]
    for old in plugins.copy():
        if old["id"] == data.id:
            if tuple(map(int, old["version"].split("."))) >= tuple(
                map(int, data.version.split("."))
            ):
                raise HTTPException(409, "Increase plugin version")
            plugins.remove(old)
    if len(plugins) >= 50:
        raise HTTPException(409, "Plugin quota reached")
    row = data.model_dump()
    if signer is not None:
        row["verified_signer"] = signer
    plugins.append(row)
    return row


def register(app):
    @app.get("/api/projects/{pid}/modules")
    async def catalog(pid: int, request: Request):
        require(request, pid)
        with app.state.store.project(pid) as p:
            return {"modules": modules(p), "schema": Manifest.model_json_schema()}

    @app.post("/api/projects/{pid}/plugins")
    async def install(pid: int, data: Manifest, request: Request):
        actor = require(request, pid, True)
        if os.getenv("XTRAPLOIT_REQUIRE_SIGNED_PLUGINS") == "1":
            raise HTTPException(403, "Signed plugin required")
        with app.state.store.project(
            pid, actor, "Install " + data.id + " " + data.version
        ) as p:
            return install_manifest(p, data)

    @app.delete("/api/projects/{pid}/plugins/{key}")
    async def remove(pid: int, key: str, request: Request):
        with app.state.store.project(
            pid, require(request, pid, True), "Remove " + key
        ) as p:
            p["plugins"].remove(select(p["plugins"], "id", key))
            return {"removed": key}

    @app.post("/api/projects/{pid}/jobs")
    async def run(pid: int, data: Run, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Queue " + data.module + " for " + data.target
        ) as p:
            return {"id": enqueue(p, data)}

    @app.post("/api/projects/{pid}/campaigns")
    async def campaign(pid: int, data: Campaign, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Campaign queued"
        ) as p:
            batch = {
                "name": data.name,
                "jobs": [enqueue(p, r) for r in data.checks],
                "at": now(),
            }
            p["campaigns"].append(batch)
            return batch

    @app.post("/api/projects/{pid}/cancel/{jid}")
    async def cancel(pid: int, jid: int, request: Request):
        with app.state.store.project(
            pid, require(request, pid), f"Cancel jobs ({jid})"
        ) as p:
            jobs = p["jobs"] if jid == 0 else [select(p["jobs"], "id", jid)]
            count = 0
            for job in jobs:
                if job["status"] in ("queued", "running"):
                    job.update(status="cancelled", finished=now())
                    count += 1
            return {"cancelled": count}
