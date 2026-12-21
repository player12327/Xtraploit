"""Offline, evidence-only security posture assessment and comparison.

No network operations or executable plugin content. Every outcome is based on
analyst-supplied, sanitized observations rather than an inferred exploitability.
"""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Literal

from pydantic import Field, StrictBool, model_validator

from .api import Model, Name, Target

Domain = Literal[
    "web", "tls", "identity", "host", "cloud", "container", "supply-chain", "automotive"
]
Severity = Literal["critical", "high", "medium", "low"]
CATALOG_VERSION = "1.0.0"


@dataclass(frozen=True)
class Control:
    id: str
    domain: Domain
    title: str
    severity: Severity
    remediation: str


# True means the named protective control was observed; False means evidence
# shows it was absent or disabled. Missing means unknown, never fail.
CONTROLS = (
    Control(
        "web.csp",
        "web",
        "Restrictive content security policy",
        "medium",
        "Review policy directives and deploy an appropriate restrictive CSP.",
    ),
    Control(
        "web.hsts",
        "web",
        "HTTPS strict transport policy",
        "medium",
        "After confirming HTTPS readiness, enable appropriate HSTS settings.",
    ),
    Control(
        "web.nosniff",
        "web",
        "MIME sniffing protection",
        "low",
        "Return X-Content-Type-Options: nosniff.",
    ),
    Control(
        "web.cookies",
        "web",
        "Session cookie security attributes",
        "high",
        "Review Secure, HttpOnly and appropriate SameSite attributes.",
    ),
    Control(
        "web.cors",
        "web",
        "Cross-origin access policy restricted",
        "high",
        "Restrict allowed origins and credentialed cross-origin requests.",
    ),
    Control(
        "web.authz",
        "web",
        "Server-side authorization review completed",
        "high",
        "Verify per-object and per-action authorization using approved fixtures.",
    ),
    Control(
        "tls.current",
        "tls",
        "Modern protocol versions only",
        "high",
        "Disable deprecated TLS protocol versions after compatibility testing.",
    ),
    Control(
        "tls.expiry",
        "tls",
        "Certificate renewal is timely",
        "medium",
        "Renew certificates before expiry and monitor renewal.",
    ),
    Control(
        "tls.chain",
        "tls",
        "Certificate chain validation passes",
        "high",
        "Deploy a valid certificate chain and validate trust.",
    ),
    Control(
        "tls.hostname",
        "tls",
        "Certificate identity matches service",
        "high",
        "Issue a certificate with the correct service identity.",
    ),
    Control(
        "identity.mfa",
        "identity",
        "Privileged identities require MFA",
        "high",
        "Require phishing-resistant MFA for privileged accounts where supported.",
    ),
    Control(
        "identity.least-privilege",
        "identity",
        "Least privilege reviewed",
        "high",
        "Review assigned permissions and remove unnecessary privileges.",
    ),
    Control(
        "identity.rotation",
        "identity",
        "Credential lifecycle reviewed",
        "medium",
        "Review credential rotation, expiry and account revocation.",
    ),
    Control(
        "identity.logging",
        "identity",
        "Identity audit events retained",
        "medium",
        "Enable and appropriately retain authentication and authorization events.",
    ),
    Control(
        "host.patching",
        "host",
        "Supported patch baseline",
        "high",
        "Update unsupported components and apply approved security patches.",
    ),
    Control(
        "host.disk-encryption",
        "host",
        "Storage encryption enabled",
        "medium",
        "Enable and verify appropriate encryption at rest.",
    ),
    Control(
        "host.firewall",
        "host",
        "Host firewall policy reviewed",
        "high",
        "Review inbound and outbound policy against the intended exposure.",
    ),
    Control(
        "host.logging",
        "host",
        "Security audit logging enabled",
        "medium",
        "Enable security event collection and protect retention.",
    ),
    Control(
        "host.backup",
        "host",
        "Backup restoration verified",
        "medium",
        "Test restoration from protected backups.",
    ),
    Control(
        "cloud.storage",
        "cloud",
        "Sensitive storage access restricted",
        "high",
        "Review public and cross-account storage access.",
    ),
    Control(
        "cloud.encryption",
        "cloud",
        "Cloud data encrypted at rest",
        "medium",
        "Review encryption configuration and key access.",
    ),
    Control(
        "cloud.audit",
        "cloud",
        "Cloud activity logs enabled",
        "high",
        "Enable relevant activity logs and protect their retention.",
    ),
    Control(
        "cloud.network",
        "cloud",
        "Network exposure reviewed",
        "high",
        "Limit inbound access to approved service and source ranges.",
    ),
    Control(
        "cloud.identity",
        "cloud",
        "Workload identities reviewed",
        "high",
        "Prefer managed identities with narrowly scoped permissions.",
    ),
    Control(
        "container.nonroot",
        "container",
        "Workloads use non-root identity",
        "medium",
        "Set an appropriate non-root user and test filesystem permissions.",
    ),
    Control(
        "container.privileged",
        "container",
        "Privileged execution disabled",
        "high",
        "Avoid privileged containers except an explicitly reviewed need.",
    ),
    Control(
        "container.filesystem",
        "container",
        "Root filesystem read-only where applicable",
        "medium",
        "Use read-only root filesystems and explicit writable mounts.",
    ),
    Control(
        "container.resources",
        "container",
        "Resource limits configured",
        "medium",
        "Configure workload CPU and memory budgets.",
    ),
    Control(
        "container.image",
        "container",
        "Image provenance verified",
        "high",
        "Verify source, integrity and approval of deployed artifacts.",
    ),
    Control(
        "supply-chain.sbom",
        "supply-chain",
        "Software bill of materials available",
        "medium",
        "Generate a current software bill of materials for the release.",
    ),
    Control(
        "supply-chain.lockfile",
        "supply-chain",
        "Dependency versions locked",
        "medium",
        "Use reviewed dependency lockfiles and reproducible builds.",
    ),
    Control(
        "supply-chain.signing",
        "supply-chain",
        "Release authenticity verified",
        "high",
        "Sign releases and verify signatures during deployment.",
    ),
    Control(
        "supply-chain.review",
        "supply-chain",
        "Dependency security review completed",
        "high",
        "Review applicable advisories against verified component versions.",
    ),
    Control(
        "automotive.gateway",
        "automotive",
        "Gateway segmentation reviewed",
        "high",
        "Review documented ECU trust boundaries using approved offline evidence.",
    ),
    Control(
        "automotive.updates",
        "automotive",
        "Update authenticity verified",
        "high",
        "Review signed-update verification and authorized rollback policy.",
    ),
    Control(
        "automotive.diagnostics",
        "automotive",
        "Diagnostic access policy reviewed",
        "high",
        "Review approved diagnostic access controls and audit evidence.",
    ),
    Control(
        "automotive.logging",
        "automotive",
        "Security event retention reviewed",
        "medium",
        "Review vehicle security logging and authorized diagnostic records.",
    ),
)
CONTROL_MAP = {c.id: c for c in CONTROLS}


class AssessmentInput(Model):
    target: Target
    source: Name
    domains: list[Domain] = Field(min_length=1, max_length=8)
    observations: dict[str, StrictBool | None] = Field(max_length=len(CONTROLS))

    @model_validator(mode="after")
    def validate_controls(self):
        if len(set(self.domains)) != len(self.domains):
            raise ValueError("Domains must be unique")
        for key in self.observations:
            if key not in CONTROL_MAP or CONTROL_MAP[key].domain not in self.domains:
                raise ValueError("Unknown or out-of-domain control")
        return self


def catalog():
    return [
        {
            **c.__dict__,
            "observation": "true=observed protection, false=observed gap, null=unknown",
        }
        for c in CONTROLS
    ]


def evaluate(data: AssessmentInput):
    evidence = data.model_dump()
    evidence["domains"] = sorted(data.domains)
    digest = sha256(
        json.dumps(
            evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
    ).hexdigest()
    results = []
    for c in CONTROLS:
        if c.domain not in data.domains:
            continue
        observed = data.observations.get(c.id)
        status = "unknown" if observed is None else ("pass" if observed else "review")
        results.append({**c.__dict__, "status": status, "observed": observed})
    counts = Counter(r["status"] for r in results)
    severity = Counter(r["severity"] for r in results if r["status"] == "review")
    return {
        "catalog_version": CATALOG_VERSION,
        "evidence_sha256": digest,
        "evidence": evidence,
        "results": results,
        "summary": {key: counts[key] for key in ("pass", "review", "unknown")},
        "review_by_severity": {
            key: severity[key] for key in ("critical", "high", "medium", "low")
        },
        "coverage": round((len(results) - counts["unknown"]) / len(results), 4),
    }


def compare(baseline, current):
    left, right = baseline["evidence"], current["evidence"]
    if (
        left["target"] != right["target"]
        or set(left["domains"]) != set(right["domains"])
        or baseline["catalog_version"] != current["catalog_version"]
    ):
        raise ValueError(
            "Comparison requires matching target, domains and catalog version"
        )
    prior = {r["id"]: r["status"] for r in baseline["results"]}
    later = {r["id"]: r["status"] for r in current["results"]}
    if prior.keys() != later.keys():
        raise ValueError("Control sets do not match")
    changes = []
    for key, old in prior.items():
        new = later[key]
        if old != new:
            outcome = (
                "improved"
                if old == "review" and new == "pass"
                else "regressed"
                if old == "pass" and new == "review"
                else "new_evidence"
                if old == "unknown"
                else "evidence_lost"
            )
            changes.append(
                {"control": key, "before": old, "after": new, "classification": outcome}
            )
    return {
        "baseline": baseline.get("id"),
        "current": current.get("id"),
        "changes": changes,
        "unchanged": len(prior) - len(changes),
    }


def sarif(record):
    """Export review and unknown outcomes without inventing source locations."""
    rules = [
        {
            "id": r["id"],
            "shortDescription": {"text": r["title"]},
            "help": {"text": r["remediation"]},
        }
        for r in record["results"]
    ]
    results = []
    for index, r in enumerate(record["results"]):
        if r["status"] == "pass":
            continue
        level = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
        }[r["severity"]]
        results.append(
            {
                "ruleId": r["id"],
                "ruleIndex": index,
                "level": "note" if r["status"] == "unknown" else level,
                "message": {
                    "text": (
                        "Evidence missing: "
                        if r["status"] == "unknown"
                        else "Observed gap: "
                    )
                    + r["title"]
                },
                "properties": {
                    "status": r["status"],
                    "asset": record["evidence"]["target"],
                    "evidenceHash": record["evidence_sha256"],
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Xtraploit Posture",
                        "version": CATALOG_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
