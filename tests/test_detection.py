import json


def test_detection(client):
    base = "/api/projects/1/"
    event = {"platform": "linux", "arch": "arm64", "event": "callback_simulated"}
    assert client.post(base + "simulations", json=event).status_code == 409
    client.post(base + "lab", json={"enabled": True})
    assert (
        client.post(base + "simulations", json=event | {"host": "external"}).status_code
        == 422
    )
    assert client.post(base + "simulations", json=event).json()["id"] == 1
    rule = {
        "simulation": 1,
        "technique": "T1059",
        "kind": "YARA",
        "name": "marker",
        "source": 'rule Demo { strings: $a = "XTRAPLOIT_DEMO" condition: $a }',
    }
    result = client.post(base + "rules", json=rule).json()
    assert result["hit"] and not result["false_positive"]
    assert (
        client.post(base + "rules", json=rule | {"source": "unsupported"}).status_code
        == 422
    )
    rule.update(
        kind="Sigma",
        source=json.dumps(
            {
                "title": "broad",
                "logsource": {"product": "xtraploit"},
                "detection": {
                    "selection": {"platform": "linux"},
                    "condition": "selection",
                },
            }
        ),
    )
    assert client.post(base + "rules", json=rule).json()["false_positive"]
    assert client.delete(base + "rules/1").status_code == 200
