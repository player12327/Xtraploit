from io import BytesIO

from pypdf import PdfReader


def test_exports(client):
    base = "/api/projects/1/"
    client.post(base + "assets", json={"target": "app.test", "source": "<script>"})
    assert client.post(base + "reports", json={}).status_code == 200
    client.post(base + "assets", json={"target": "app.test", "source": "edited"})
    url = base + "reports/1."
    assert client.get(url + "json").json()["assets"][0]["source"] == "<script>"
    html = client.get(url + "html").text
    assert "<script>" not in html and "&lt;script&gt;" in html
    result = PdfReader(BytesIO(client.get(url + "pdf").content))
    assert "1 registered assets" in result.pages[0].extract_text()
    assert client.get(url + "js").status_code == 422
