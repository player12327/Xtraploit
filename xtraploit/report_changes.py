"""Compare frozen evidence without consulting a project's live state."""

from collections import Counter

from .posture import compare


def _assessments(data):
    return {
        (row["evidence"]["target"], tuple(sorted(row["evidence"]["domains"]))): row
        for row in data.get("posture_assessments", [])
    }


def report_changes(baseline, current):
    if baseline["id"] >= current["id"]:
        raise ValueError("Choose an earlier baseline and a later report")
    left, right = baseline["data"], current["data"]
    prior = {f["id"]: f for f in left["findings"]}
    later = {f["id"]: f for f in right["findings"]}
    findings = []
    for fid in sorted(prior.keys() | later.keys()):
        before = prior.get(fid, {}).get("status")
        after = later.get(fid, {}).get("status")
        if before == after:
            continue
        if before is None:
            change = "added"
        elif after is None:
            change = "missing"
        else:
            change = "resolved" if after == "resolved" else "reopened"
        item = later.get(fid) or prior[fid]
        findings.append(
            {
                "id": fid,
                "target": item["target"],
                "title": item["title"],
                "before": before,
                "after": after,
                "classification": change,
            }
        )
    old, new = _assessments(left), _assessments(right)
    coverage = []
    controls: list[dict] = []
    for key in sorted(old.keys() | new.keys()):
        scope = {"target": key[0], "domains": list(key[1])}
        if key not in old or key not in new:
            reason = "new_scope" if key in new else "missing_scope"
            coverage.append({**scope, "classification": reason})
            continue
        try:
            result = compare(old[key], new[key])
        except ValueError:
            coverage.append({**scope, "classification": "incompatible_catalog"})
            continue
        controls.extend({**scope, **change} for change in result["changes"])
    counts = Counter(r["classification"] for r in findings + controls + coverage)
    return {
        "baseline": baseline["id"],
        "current": current["id"],
        "baseline_at": left["at"],
        "current_at": right["at"],
        "counts": dict(sorted(counts.items())),
        "findings": findings,
        "controls": controls,
        "coverage": coverage,
    }
