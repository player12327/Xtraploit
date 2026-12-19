import os

import pytest

from xtraploit.lab import capture


def test_gate(client):
    base = "/api/projects/1/lab"
    assert client.post(base, json={"enabled": True}).json()["lab"]
    assert not client.post(base, json={"enabled": False}).json()["lab"]
    client.post("/api/projects", json={"name": "Other", "scope": ["b"]})
    assert client.post("/api/projects/2/lab", json={"enabled": True}).status_code == 403


@pytest.mark.skipif(os.getenv("TEST_DOCKER") != "1", reason="requires Docker")
def test_container():
    assert capture()["headers"] == {"content-type": "text/plain"}
