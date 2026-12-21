"""Bounded offline inventory and exact advisory correlation.

This module consumes sanitized component summaries, not arbitrary SBOM files.
Package URLs are compared literally; no network, version range inference or
automatic exploitability claims are made.
"""

from collections import Counter
from hashlib import sha256
import json
from typing import Annotated

from pydantic import Field, model_validator

from .api import Model, Name, Target

Purl = Annotated[
    str,
    Field(
        min_length=9,
        max_length=240,
        pattern=r"^pkg:[a-z0-9.+-]+/[A-Za-z0-9._/%+~:-]+@[A-Za-z0-9._/%+~:-]+$",
    ),
]
Cve = Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")]
License = Annotated[
    str, Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9._+() -]+$")
]


class Component(Model):
    purl: Purl
    license: License | None = None


class Advisory(Model):
    purl: Purl
    cve: Cve
    cvss: float = Field(ge=0, le=10, strict=True)
    source: Name


class Inventory(Model):
    target: Target
    source: Name
    components: list[Component] = Field(min_length=1, max_length=150)
    advisories: list[Advisory] = Field(default_factory=list, max_length=150)

    @model_validator(mode="after")
    def distinct(self):
        purls = [c.purl for c in self.components]
        pairs = [(a.purl, a.cve) for a in self.advisories]
        if len(purls) != len(set(purls)):
            raise ValueError("Duplicate component identifier")
        if len(pairs) != len(set(pairs)):
            raise ValueError("Duplicate advisory/component pair")
        return self


def snapshot(data: Inventory):
    components = sorted(
        (c.model_dump() for c in data.components), key=lambda c: c["purl"]
    )
    advisories = sorted(
        (a.model_dump() for a in data.advisories), key=lambda a: (a["purl"], a["cve"])
    )
    evidence = {
        "target": data.target,
        "source": data.source,
        "components": components,
        "advisories": advisories,
    }
    digest = sha256(
        json.dumps(
            evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()
    purls = {c["purl"] for c in components}
    matches = [
        dict(a, status="candidate_match") for a in advisories if a["purl"] in purls
    ]
    return {
        "evidence": evidence,
        "evidence_sha256": digest,
        "summary": {
            "components": len(components),
            "candidate_matches": len(matches),
            "unmatched_advisories": len(advisories) - len(matches),
            "unknown_license": sum(c["license"] is None for c in components),
        },
        "licenses": dict(Counter(c["license"] or "unknown" for c in components)),
        "matches": matches,
    }


def compare(baseline, current):
    first, last = baseline["evidence"], current["evidence"]
    if first["target"] != last["target"]:
        raise ValueError("Comparison requires matching target")
    previous = {c["purl"]: c["license"] for c in first["components"]}
    present = {c["purl"]: c["license"] for c in last["components"]}
    return {
        "baseline": baseline.get("id"),
        "current": current.get("id"),
        "added": sorted(present.keys() - previous.keys()),
        "removed": sorted(previous.keys() - present.keys()),
        "license_changes": [
            {"purl": key, "before": previous[key], "after": present[key]}
            for key in sorted(previous.keys() & present.keys())
            if previous[key] != present[key]
        ],
    }
