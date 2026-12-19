"""The API can open a simulation gate. Only a local CLI can run the fixture."""

import json
import subprocess
from pathlib import Path

from fastapi import Request
from pydantic import StrictBool

from .api import Model, require, scoped

IMAGE = "python:3.12-slim@sha256:83a3d520b9b3bb2e3e81f8fec33f263e4f51c64f08673e16aba0830a2d4a5a4b"


def capture():
    script = Path(__file__).with_name("fixture.py").read_bytes()
    command = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=65534:65534",
        "--memory=64m",
        "--cpus=.5",
        "--pids-limit=16",
        "--log-driver=none",
        "-i",
        IMAGE,
        "python",
        "-I",
        "-B",
        "-",
    ]
    result = subprocess.run(
        command, input=script, capture_output=True, check=True, timeout=120
    )
    return json.loads(result.stdout)


class Gate(Model):
    enabled: StrictBool


def register(app):
    @app.post("/api/projects/{pid}/lab")
    async def gate(pid: int, data: Gate, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Lab opened" if data.enabled else "Lab closed"
        ) as p:
            scoped(p, "app.test")
            p["lab"] = data.enabled
            return {"lab": p["lab"]}
