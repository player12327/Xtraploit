from xtraploit.engine import advance

base = "/api/projects/1/"


def test_snapshot(client):
    data = {"target": "app.test", "source": "fixture", "headers": {}}
    assert (
        client.post(
            base + "assets", json=data | {"target": "app.test.other"}
        ).status_code
        == 403
    )
    assert client.post(base + "assets", json=data).status_code == 200
    check = {"module": "web.csp", "target": "app.test"}
    assert (
        client.post(
            base + "campaigns",
            json={"name": "batch", "checks": [check, check | {"target": "other"}]},
        ).status_code
        == 403
    )
    assert not client.get(base.rstrip("/")).json()["jobs"]
    client.post(base + "campaigns", json={"name": "batch", "checks": [check, check]})
    client.post(
        base + "assets", json=data | {"headers": {"content-security-policy": "ok"}}
    )
    assert client.post(base + "cancel/2", json={}).json()["cancelled"] == 1
    for _ in range(2):
        advance(client.app.state.store, 1)
    p = client.get(base.rstrip("/")).json()
    assert p["jobs"][0]["result"] == "review"
    assert p["jobs"][1]["status"] == "cancelled"
    assert (
        client.post(base + "findings/1", json={"status": "resolved"}).json()["status"]
        == "resolved"
    )


def test_nvd(client):
    client.post(base + "assets", json={"target": "app.test", "source": "test"})
    data = {
        "target": "app.test",
        "cve": {
            "id": "CVE-2025-0000",
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1}}]},
        },
        "epss": 0.5,
        "remediation": "Check vendor guidance",
    }
    assert client.post(base + "nvd", json=data).json()["severity"] == "Critical"
    assert client.post(base + "nvd", json=data | {"cve": {}}).status_code == 422
    assert client.post(base + "nvd", json=data | {"epss": 2}).status_code == 422
