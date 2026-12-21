"""Deterministic evidence prioritization with privacy-minimized AI handoff."""

from collections import Counter

LEVELS = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def triage(project):
    tasks = []
    for f in project["findings"]:
        if f["status"] == "open":
            tasks.append(
                {
                    "kind": "finding",
                    "reference": f"finding:{f['id']}",
                    "target": f["target"],
                    "priority": str(f["severity"]).lower(),
                    "action": "Review evidence and confirm applicability.",
                    "certainty": "reported",
                }
            )
    latest = {
        (r["evidence"]["target"], tuple(r["evidence"]["domains"])): r
        for r in project.get("assessments", [])
    }
    for row in latest.values():
        for control in row["results"]:
            if control["status"] == "review":
                tasks.append(
                    {
                        "kind": "posture",
                        "reference": f"posture:{row['id']}:{control['id']}",
                        "target": row["evidence"]["target"],
                        "priority": control["severity"],
                        "action": control["remediation"],
                        "certainty": "observed gap",
                    }
                )
    for row in {r["evidence"]["target"]: r for r in project.get("sboms", [])}.values():
        for match in row["matches"]:
            score = match["cvss"]
            severity = (
                "critical"
                if score >= 9
                else "high"
                if score >= 7
                else "medium"
                if score >= 4
                else "low"
            )
            tasks.append(
                {
                    "kind": "advisory",
                    "reference": f"sbom:{row['id']}:{match['cve']}",
                    "target": row["evidence"]["target"],
                    "priority": severity,
                    "action": "Verify affected version and exposure against a trusted advisory.",
                    "certainty": "unverified candidate",
                }
            )
    tasks.sort(key=lambda r: (-LEVELS.get(r["priority"], 0), r["reference"]))
    return {
        "method": "deterministic evidence-priority v1",
        "priority_counts": dict(Counter(t["priority"] for t in tasks)),
        "total": len(tasks),
        "tasks": tasks[:100],
        "truncated": len(tasks) > 100,
    }


def ai_handoff(project):
    """No model call, asset names, source strings, package IDs or raw data."""
    result = triage(project)
    labels: dict[str, str] = {}
    rows: list[dict[str, str]] = []
    for task in result["tasks"]:
        label = labels.setdefault(task["target"], f"asset-{len(labels) + 1}")
        rows.append(
            {
                "task": f"review-{len(rows) + 1}",
                "asset": label,
                "priority": task["priority"],
                "kind": task["kind"],
                "certainty": task["certainty"],
            }
        )
    return {
        "instruction": (
            "Propose a defensive verification and remediation sequence based only "
            "on these anonymized observations. Do not infer missing vulnerabilities. "
            "Separate candidate matches from observed gaps."
        ),
        "tasks": rows,
        "truncated": result["truncated"],
        "disclosure": "Review and approve before sharing. No external model was contacted.",
    }
