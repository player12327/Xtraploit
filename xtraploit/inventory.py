"""No DNS resolution, outbound requests or automatic product matching."""

from typing import Annotated, Literal

from fastapi import HTTPException, Request
from pydantic import Field, field_validator

from .api import Model, Name, Target, require, scoped
from .engine import select
from .store import now

Header = Annotated[str, Field(pattern="^[a-z][a-z0-9-]{0,62}$")]


class Asset(Model):
    target: Target
    source: Name
    dns: list[Name] = Field(default_factory=list, max_length=10)
    services: list[Name] = Field(default_factory=list, max_length=20)
    technology: list[Name] = Field(default_factory=list, max_length=12)
    headers: dict[Header, Annotated[str, Field(max_length=300)]] | None = Field(
        default=None, max_length=20
    )
    tls_days: int | None = Field(default=None, ge=-10000, le=10000)

    @field_validator("headers")
    @classmethod
    def reject_sensitive(cls, headers):
        if headers and set(headers).intersection(
            {
                "authorization",
                "proxy-authorization",
                "cookie",
                "set-cookie",
                "x-api-key",
            }
        ):
            raise ValueError("Remove credential and cookie headers before import")
        return headers


class Advisory(Model):
    target: Target
    cve: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")
    cvss: float = Field(ge=0, le=10)
    epss: float | None = Field(default=None, ge=0, le=1)
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d{1,6}$")
    exploit_listed: bool | None = None
    source: Name
    remediation: str = Field(min_length=5, max_length=500)


class Nvd(Model):
    target: Target
    cve: dict
    epss: float | None = Field(default=None, ge=0, le=1)
    remediation: str = Field(min_length=5, max_length=500)


def parse_nvd(data):
    c = data.cve
    try:
        scores = c["metrics"]
        score = next(
            scores[k][0]["cvssData"]["baseScore"]
            for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")
            if scores.get(k)
        )
        cwe = next(
            (
                d["value"]
                for group in c.get("weaknesses", [])
                for d in group["description"]
                if d["value"].startswith("CWE-")
            ),
            None,
        )
        listed = any(
            "Exploit" in ref.get("tags", []) for ref in c.get("references", [])
        )
        return Advisory(
            target=data.target,
            cve=c["id"],
            cvss=score,
            cwe=cwe,
            epss=data.epss,
            exploit_listed=listed,
            source="NVD import",
            remediation=data.remediation,
        )
    except (ValueError, TypeError, KeyError, IndexError, StopIteration, AttributeError):
        raise HTTPException(
            422, "Expected an NVD 2.0 CVE object with CVSS 3 or 4"
        ) from None


class Resolution(Model):
    status: Literal["open", "resolved"]


def register(app):
    @app.post("/api/projects/{pid}/assets")
    async def asset(pid: int, data: Asset, request: Request):
        with app.state.store.project(
            pid, require(request, pid), "Evidence registered for " + data.target
        ) as p:
            scoped(p, data.target)
            row = dict(data.model_dump(), at=now())
            p["assets"] = [a for a in p["assets"] if a["target"] != data.target] + [row]
            return row

    def add(pid, data, request):
        with app.state.store.project(
            pid, require(request, pid), "Associate " + data.cve + " with " + data.target
        ) as p:
            scoped(p, data.target)
            select(p["assets"], "target", data.target)
            score = data.cvss
            severity = (
                "Critical"
                if score >= 9
                else "High"
                if score >= 7
                else "Medium"
                if score >= 4
                else "Low"
                if score
                else "None"
            )
            row = dict(
                data.model_dump(),
                id=len(p["findings"]) + 1,
                title=data.cve,
                severity=severity,
                status="open",
                at=now(),
            )
            p["findings"].append(row)
            return row

    @app.post("/api/projects/{pid}/advisories")
    async def advisory(pid: int, data: Advisory, request: Request):
        return add(pid, data, request)

    @app.post("/api/projects/{pid}/nvd")
    async def nvd(pid: int, data: Nvd, request: Request):
        require(request, pid)
        return add(pid, parse_nvd(data), request)

    @app.post("/api/projects/{pid}/findings/{fid}")
    async def resolve(pid: int, fid: int, data: Resolution, request: Request):
        with app.state.store.project(
            pid, require(request, pid), f"Finding {fid} marked {data.status}"
        ) as p:
            row = select(p["findings"], "id", fid)
            scoped(p, row["target"])
            row["status"] = data.status
            return row
