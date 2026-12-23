from xtraploit.report_changes import report_changes

BASE = "/api/projects/1/"
DIFF = BASE + "reports/diff?baseline=1&current=2"


def freeze(client):
    result = client.post(BASE + "reports", json={})
    assert result.status_code == 200
    return result.json()["id"]


def test_frozen_transitions_and_access(client):
    asset = {"target": "app.test", "source": "Fixture"}
    assert client.post(BASE + "assets", json=asset).is_success
    imported = {
        "target": "app.test",
        "cve": {
            "id": "CVE-2099-0001",
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 4.0}}]},
        },
        "epss": 0.1,
        "remediation": "Review the fixture",
    }
    assert client.post(BASE + "nvd", json=imported).is_success
    assert freeze(client) == 1
    url = BASE + "findings/1"
    assert client.post(url, json={"status": "resolved"}).is_success
    assert freeze(client) == 2
    assert client.post(url, json={"status": "open"}).is_success
    assert freeze(client) == 3
    assert client.get(DIFF).json()["counts"] == {"resolved": 1}
    path = BASE + "reports/diff?baseline=2&current=3"
    assert client.get(path).json()["counts"] == {"reopened": 1}
    client.headers["Authorization"] = "Bearer " + "v" * 40
    assert client.get(DIFF).is_success
    assert client.get(DIFF.replace("/1/", "/2/")).status_code == 403
    client.headers.clear()
    assert client.get(DIFF).status_code == 401


def test_changed_observations(client):
    data = {"target": "app.test", "source": "Fixture", "domains": ["web"]}
    for value in (False, True, None):
        data["observations"] = {"web.csp": value}
        assert client.post(BASE + "posture", json=data).is_success
        freeze(client)
    assert client.get(DIFF).json()["counts"] == {"improved": 1}
    url = BASE + "reports/diff?baseline=2&current=3"
    assert client.get(url).json()["counts"] == {"evidence_lost": 1}


def test_missing_is_not_resolved():
    item = {"id": 1, "title": "Example", "target": "app.test", "status": "open"}
    data = {"at": "earlier", "findings": [item]}
    left = {"id": 1, "data": data}
    right = {"id": 2, "data": {"at": "later", "findings": []}}
    assert report_changes(left, right)["counts"] == {"missing": 1}


def test_incompatible_evidence_is_not_a_result():
    scope = {"target": "app.test", "domains": ["web"]}
    row = {"evidence": scope, "catalog_version": "v1", "results": []}
    data = {"at": "earlier", "findings": [], "posture_assessments": [row]}
    left = {"id": 1, "data": data}
    revised = row | {"catalog_version": "v2"}
    right = {"id": 2, "data": data | {"posture_assessments": [revised]}}
    assert report_changes(left, right)["counts"] == {"incompatible_catalog": 1}
    right["data"]["posture_assessments"] = []
    assert report_changes(left, right)["counts"] == {"missing_scope": 1}


def test_invalid_pairs(client):
    freeze(client)
    freeze(client)
    for a, b, status in [(1, 1, 422), (2, 1, 422), (1, 9, 404)]:
        url = BASE + f"reports/diff?baseline={a}&current={b}"
        assert client.get(url).status_code == status
    assert client.get(DIFF).json()["counts"] == {}
