import pytest

from xtraploit.api import keys
from xtraploit.store import Store


def test_auth(client):
    client.headers.clear()
    assert client.get("/api/projects").status_code == 401
    assert client.get("/api/openapi.json").status_code == 401


def test_roles(client):
    client.post("/api/projects", json={"name": "Other", "scope": ["b"]})
    client.headers["Authorization"] = "Bearer " + "v" * 40
    assert len(client.get("/api/projects").json()["projects"]) == 1
    assert client.get("/api/projects/2").status_code == 403
    assert (
        client.post("/api/projects", json={"name": "x", "scope": ["y"]}).status_code
        == 403
    )


def test_migration_and_rollback(tmp_path):
    s = Store(tmp_path / "test.db")
    s.create({"name": "A"}, "me")
    with pytest.raises(ValueError), s.project(1, "me", "change") as p:
        p["name"] = "B"
        raise ValueError()
    assert Store(s.path).projects() == [{"name": "A", "id": 1}]
    assert len(s.history(1)) == 1
    with s.connection() as db:
        db.execute("pragma user_version=3")
    with pytest.raises(RuntimeError):
        Store(s.path)


def test_no_default(monkeypatch):
    monkeypatch.delenv("XTRAPLOIT_KEYS", raising=False)
    with pytest.raises(RuntimeError):
        keys()


def test_limits(client):
    assert (
        client.post("/api/projects", json={"name": "x", "scope": ["*"]}).status_code
        == 422
    )
    assert client.post("/api/projects", json={"name": "x" * 70000}).status_code == 413
    client.headers.clear()
    for _ in range(20):
        assert client.get("/api/projects").status_code == 401
    assert client.get("/api/projects").status_code == 429


def test_reject_secrets(client):
    result = client.post(
        "/api/projects/1/assets",
        json={
            "target": "app.test",
            "source": "test",
            "headers": {"cookie": "never-return-this"},
        },
    )
    assert result.status_code == 422 and "never-return-this" not in result.text
    assert not client.get("/api/projects/1").json()["assets"]


def test_viewer_denied_all_writes(client):
    import json
    from pathlib import Path

    client.headers["Authorization"] = "Bearer " + "v" * 40
    base = "/api/projects/1/"
    for path, data in [
        ("assets", {"source": "demo", "target": "app.test"}),
        ("reports", {}),
        ("jobs", {"target": "app.test", "module": "web.csp"}),
        ("findings/1", {"status": "open"}),
        ("cancel/0", {}),
        ("lab", {"enabled": True}),
        (
            "simulations",
            {"platform": "linux", "arch": "arm64", "event": "process_start"},
        ),
    ]:
        assert client.post(base + path, json=data).status_code == 403
    assert client.delete(base + "rules/1").status_code == 403
    client.headers["Authorization"] = "Bearer " + "r" * 40
    assert (
        client.post(
            base + "plugins",
            json=json.loads(Path("examples/referrer.json").read_text()),
        ).status_code
        == 403
    )
    assert client.delete(base + "plugins/any").status_code == 403


def test_schema(client):
    paths = client.get("/api/openapi.json").json()["paths"]
    assert "/api/projects/{pid}/reports/{rid}.{fmt}" in paths


def test_resume_migration(tmp_path):
    import json
    import sqlite3

    from xtraploit.engine import BUILTINS, advance
    from xtraploit.store import empty_project

    path = tmp_path / "v1.sqlite"
    db = sqlite3.connect(path)
    db.executescript(
        "create table projects(id integer primary key,body text);create table audit(id integer primary key,project integer,at text,actor text,event text);pragma user_version=1;"
    )
    p = empty_project("Migrated", ["app.test"])
    p["jobs"].append(
        {
            "id": 1,
            "status": "running",
            "evidence": {"target": "app.test"},
            "rule": BUILTINS[0],
        }
    )
    db.execute("insert into projects(body) values(?)", (json.dumps(p),))
    db.commit()
    db.close()
    store = Store(path)
    assert store.ready() == [1]
    advance(store, 1)
    assert store.ready() == []
    with store.project(1) as p:
        assert p["jobs"][0]["result"] == "unknown"
