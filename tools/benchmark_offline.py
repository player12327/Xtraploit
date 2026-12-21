"""Reproducible microbenchmark; not a comparison with other tools."""

import argparse
import json
import statistics
import time
import tracemalloc

from xtraploit.posture import AssessmentInput, CONTROLS, evaluate
from xtraploit.traffic import TrafficImport, summarize


def run(iterations):
    assessment = AssessmentInput(
        target="app.test",
        source="Synthetic benchmark",
        domains=list(dict.fromkeys(c.domain for c in CONTROLS)),
        observations={c.id: True for c in CONTROLS},
    )
    projection = TrafficImport(
        target="app.test",
        source="Synthetic benchmark",
        format="ushark-3-projection",
        frames=[
            {
                "frame.number": i + 1,
                "frame.len": 64,
                "frame.protocols": "ethernet:ipv4:udp:dns",
            }
            for i in range(500)
        ],
    )
    result = {}
    for label, fn, data in (
        ("posture", evaluate, assessment),
        ("traffic", summarize, projection),
    ):
        timings = []
        tracemalloc.start()
        for _ in range(iterations):
            start = time.perf_counter_ns()
            fn(data)
            timings.append((time.perf_counter_ns() - start) / 1e6)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        result[label] = {
            "median_ms": round(statistics.median(timings), 3),
            "max_ms": round(max(timings), 3),
            "peak_traced_bytes": peak,
        }
    return {
        "iterations": iterations,
        "environment": "local Python; synthetic in-memory records",
        "results": result,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.iterations <= 1000:
        parser.error("iterations must be 1 to 1000")
    print(json.dumps(run(args.iterations), indent=2))
