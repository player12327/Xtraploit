"""Deterministic, deliberately restricted Sigma and YARA forms."""

import json
import re
from typing import Literal

from fastapi import HTTPException, Request
from pydantic import Field

from .api import Model, Name, require, scoped
from .engine import select
from .store import now


class Simulation(Model):
    platform: Literal["linux", "windows", "macos"]
    arch: Literal["x86_64", "arm64"]
    event: Literal["process_start", "callback_simulated"]


class Rule(Model):
    name: Name
    kind: Literal["Sigma", "YARA"]
    source: str = Field(min_length=1, max_length=3000)
    simulation: int = Field(ge=1)
    technique: str = Field(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")


def evaluate(data, event):
    if data.kind == "YARA":
        match = re.fullmatch(
            r'rule\s+[A-Za-z_][A-Za-z_0-9]*\s*\{\s*strings:\s*\$a\s*=\s*"([a-zA-Z0-9._ -]{1,100})"\s*condition:\s*\$a\s*\}',
            data.source,
        )
        if not match:
            raise HTTPException(422, "Expected one YARA literal $a with condition $a")
        return match[1] in json.dumps(event, sort_keys=True)
    try:
        rule = json.loads(data.source)
        if (
            set(rule) != {"title", "logsource", "detection"}
            or rule["logsource"] != {"product": "xtraploit"}
            or not isinstance(rule["title"], str)
        ):
            raise ValueError()
        d = rule["detection"]
        if set(d) != {"selection", "condition"} or d["condition"] != "selection":
            raise ValueError()
        selection = d["selection"]
        if (
            not selection
            or not set(selection) <= {"platform", "arch", "event", "marker"}
            or not all(isinstance(x, str) for x in selection.values())
        ):
            raise ValueError()
        return all(event[k] == v for k, v in selection.items())
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
        raise HTTPException(
            422, "Expected Sigma JSON with a single exact selection for xtraploit"
        ) from None


def validate(p):
    scoped(p, "app.test")
    if not p["lab"]:
        raise HTTPException(409, "Open the simulation gate first")


def register(app):
    @app.post("/api/projects/{pid}/simulations")
    async def simulate(pid: int, data: Simulation, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Recorded synthetic " + data.event
        ) as p:
            validate(p)
            if len(p["simulations"]) >= 200:
                raise HTTPException(409, "Simulation quota reached")
            row = {
                "id": len(p["simulations"]) + 1,
                "at": now(),
                "sample": dict(data.model_dump(), marker="XTRAPLOIT_DEMO"),
            }
            p["simulations"].append(row)
            return row

    @app.post("/api/projects/{pid}/rules")
    async def test(pid: int, data: Rule, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Evaluated " + data.kind
        ) as p:
            validate(p)
            event = select(p["simulations"], "id", data.simulation)["sample"]
            negative = dict(event, event="heartbeat", marker="BASELINE")
            row = dict(
                data.model_dump(),
                id=1 + max((r["id"] for r in p["rules"]), default=0),
                at=now(),
                hit=evaluate(data, event),
                false_positive=evaluate(data, negative),
                control=negative,
            )
            p["rules"].append(row)
            return row

    @app.delete("/api/projects/{pid}/rules/{rid}")
    async def remove(pid: int, rid: int, request: Request):
        with app.state.store.project(
            pid, require(request, pid), f"Removed test {rid}"
        ) as p:
            p["rules"].remove(select(p["rules"], "id", rid))
            return {"removed": rid}
