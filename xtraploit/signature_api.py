"""Signed manifest installation; verification does not execute module content."""

from fastapi import Request

from .api import require
from .engine import install_manifest
from .signatures import SignedManifest, verify


def register(app):
    @app.post("/api/projects/{pid}/plugins/signed")
    async def install(pid: int, data: SignedManifest, request: Request):
        actor = require(request, pid, True)
        verify(data)
        with app.state.store.project(
            pid, actor, "Install verified manifest " + data.manifest.id
        ) as p:
            return install_manifest(p, data.manifest, data.signer)
