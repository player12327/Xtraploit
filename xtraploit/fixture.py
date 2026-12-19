"""Isolated fixture. A toy HTTP response omits recommended headers."""

import json
import os
import socket


def sample(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"training fixture"]


if __name__ == "__main__":
    assert os.getuid() == 65534
    assert {i[1] for i in socket.if_nameindex()} == {"lo"}
    assert os.statvfs("/").f_flag & os.ST_RDONLY
    with open("/proc/self/status") as f:
        limits = dict(line.strip().split(":", 1) for line in f if ":" in line)
    assert int(limits["CapEff"], 16) == 0 and int(limits["NoNewPrivs"]) == 1
    headers: dict[str, str] = {}

    def receive(status, fields):
        headers.update({k.lower(): v for k, v in fields})

    sample({}, receive)
    print(
        json.dumps(
            {
                "target": "app.test",
                "source": "Docker · header fixture v1",
                "services": ["In-process WSGI"],
                "headers": headers,
                "technology": ["Python"],
            }
        )
    )
