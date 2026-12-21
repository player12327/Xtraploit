"""Import the sanitized UShark three-field offline JSON projection."""

import json
from collections import Counter
from hashlib import sha256
from itertools import pairwise
from typing import Annotated, Literal

from pydantic import Field, StrictInt, model_validator

from .api import Model, Name, Target

ProtocolPath = Annotated[
    str, Field(max_length=256, pattern=r"^[a-z0-9_.-]+(?::[a-z0-9_.-]+)*$")
]


class Frame(Model):
    number: StrictInt = Field(alias="frame.number", ge=1, le=1_000_000_000)
    length: StrictInt = Field(alias="frame.len", ge=0, le=16_777_216)
    protocols: ProtocolPath | None = Field(alias="frame.protocols")


class TrafficImport(Model):
    target: Target
    source: Name
    format: Literal["ushark-3-projection"]
    frames: list[Frame] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def ordered(self):
        numbers = [f.number for f in self.frames]
        if any(a >= b for a, b in pairwise(numbers)):
            raise ValueError("Frame numbers must strictly increase")
        return self


def summarize(data: TrafficImport):
    frames = [f.model_dump(by_alias=True) for f in data.frames]
    digest = sha256(
        json.dumps(frames, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    counts: Counter[str] = Counter()
    paths: Counter[str] = Counter()
    for frame in data.frames:
        if frame.protocols:
            counts.update(set(frame.protocols.split(":")))
            paths[frame.protocols] += 1
    return {
        "target": data.target,
        "source": data.source,
        "format": data.format,
        "projection_sha256": digest,
        "frames": frames,
        "summary": {
            "record_count": len(frames),
            "wire_bytes_reported": sum(f.length for f in data.frames),
            "unknown_protocol": sum(f.protocols is None for f in data.frames),
            "first_frame": data.frames[0].number,
            "last_frame": data.frames[-1].number,
            "unrepresented_frame_numbers": (
                data.frames[-1].number - data.frames[0].number + 1 - len(frames)
            ),
            "protocol_counts": dict(sorted(counts.items())),
            "path_counts": dict(sorted(paths.items())),
        },
        "qualification": "Selected projection only; gaps do not establish packet loss.",
    }
