"""Optional, explicit loopback-only AI review of anonymized evidence."""

import json
import re
from typing import Literal

import httpx
from pydantic import Field

from .api import Model


class ReviewTask(Model):
    task: str = Field(pattern=r"^review-[1-9][0-9]{0,2}$")
    asset: str = Field(pattern=r"^asset-[1-9][0-9]{0,2}$")
    kind: Literal["finding", "posture", "advisory"]
    priority: Literal["critical", "high", "medium", "low", "none"]
    certainty: Literal["reported", "observed gap", "unverified candidate"]


def review_local(handoff, model: str, transport=None):
    """Send only validated pseudonyms and classification to an opted-in model."""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,79}", model):
        raise ValueError("Use a locally installed model name")
    if "cloud" in model.lower():
        raise ValueError("Cloud models are not supported")
    tasks = handoff.get("tasks")
    if not isinstance(tasks, list) or len(tasks) > 100:
        raise ValueError("Invalid handoff")
    safe_tasks = [ReviewTask.model_validate(row).model_dump() for row in tasks]
    prompt = (
        "You are assisting defensive remediation planning. "
        "Use only these anonymized classifications. Do not infer vulnerabilities "
        "or generate exploitation instructions. Suggest review order and what evidence "
        "would be needed to validate each reported gap. Separate candidates and facts.\n"
        + json.dumps(safe_tasks, separators=(",", ":"))
    )
    body = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "options": {"num_predict": 800},
    }
    raw = bytearray()
    with (
        httpx.Client(
            trust_env=False, follow_redirects=False, timeout=60, transport=transport
        ) as client,
        client.stream(
            "POST", "http://127.0.0.1:11434/api/generate", json=body
        ) as response,
    ):
        response.raise_for_status()
        for chunk in response.iter_bytes():
            raw.extend(chunk)
            if len(raw) > 65536:
                raise ValueError("Local model response exceeds limit")
    parsed = json.loads(raw)
    if (
        not isinstance(parsed, dict)
        or parsed.get("done") is not True
        or not isinstance(parsed.get("response"), str)
        or len(parsed["response"]) > 12000
    ):
        raise ValueError("Incomplete or invalid model response")
    return {
        "model": model,
        "suggestions": parsed["response"],
        "qualification": "Unverified model suggestions; review manually. Nothing executed.",
    }
