import json
from pathlib import Path

from xtraploit.engine import BUILTINS, evaluate

base = "/api/projects/1/"


def test_install(client):
    data = json.loads(Path("examples/referrer.json").read_text())
    url = base + "plugins"
    assert client.post(url, json=data | {"execute": "no"}).status_code == 422
    assert client.post(url, json=data | {"permission": "network"}).status_code == 422
    assert client.post(url, json=data).status_code == 200
    assert client.post(url, json=data).status_code == 409
    assert client.post(url, json=data | {"version": "2.0.0"}).status_code == 200
    assert len(client.get(base + "modules").json()["modules"]) == 5
    assert client.delete(url + "/policy.referrer").status_code == 200
    assert client.delete(url + "/web.csp").status_code == 404


def test_builtins():
    for m in BUILTINS:
        assert evaluate(m, {}) == "unknown"
        assert evaluate(m, {"headers": {}, "tls_days": 4}) == "review"
        assert (
            evaluate(m, {"headers": {m["header"]: "value"}, "tls_days": 100}) == "pass"
        )


def test_queue_boundary(client):
    assert (
        client.post(
            base + "jobs", json={"target": "other", "module": "web.csp"}
        ).status_code
        == 403
    )
    assert (
        client.post(
            base + "jobs", json={"target": "app.test", "module": "web.csp"}
        ).status_code
        == 404
    )
