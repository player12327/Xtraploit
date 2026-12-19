import json

import pytest
from fastapi.testclient import TestClient

from xtraploit.api import create_app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("XTRAPLOIT_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv(
        "XTRAPLOIT_KEYS",
        json.dumps(
            {
                r: {"token": r[0] * 40, "role": r, "projects": [1]}
                for r in ("admin", "viewer")
            }
            | {"review": {"token": "r" * 40, "role": "analyst", "projects": [1]}}
        ),
    )
    with TestClient(create_app(), headers={"Authorization": "Bearer " + "a" * 40}) as c:
        assert c.post(
            "/api/projects", json={"name": "Trial", "scope": ["app.test"]}
        ).json() == {"id": 1}
        yield c
