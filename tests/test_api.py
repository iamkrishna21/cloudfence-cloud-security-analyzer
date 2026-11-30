from uuid import uuid4

from fastapi.testclient import TestClient

from app.main import create_app


def test_scan_endpoints_and_reopen(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDFENCE_AWS_ENABLED", raising=False)
    path = tmp_path / "state.sqlite3"
    url = f"sqlite:///{path}"
    secret = "unique-synthetic-api-test"
    body = {"files": [{"path": "main.tf", "content": f'locals {{ password = "{secret}" }}'}]}
    with TestClient(create_app(url)) as client:
        assert client.get("/health").json() == {"status": "ok", "aws_enabled": False}
        assert len(client.get("/rules").json()) >= 25
        response = client.post("/scan", json=body)
        assert response.status_code == 201
        scan = response.json()
        base = "/scan/" + scan["id"]
        assert client.get(base).json() == scan
        assert client.get(base + "/summary").json()["total"] == 1
        assert len(client.get(base + "/findings", params={"severity": "High"}).json()) == 1
        assert client.get(base + "/findings", params={"severity": "Low"}).json() == []
        for fmt in ("html", "json", "sarif"):
            r = client.get(base + "/report", params={"format": fmt})
            assert r.status_code == 200 and secret not in r.text
        assert secret not in response.text
        assert client.get("/scan/" + str(uuid4())).status_code == 404
        assert client.post("/aws/inspect", json={}).status_code == 403
        bad = client.post("/scan", json={"files": secret})
        assert bad.status_code == 422 and secret not in bad.text
        assert (
            client.post("/scan", json={"files": [{"path": "../outside.tf", "content": ""}]}).status_code
            == 422
        )
        assert client.post("/scan", content=b"x" * (4 * 1024 * 1024 + 1)).status_code == 413
    assert secret.encode() not in path.read_bytes()
    with TestClient(create_app(url)) as reopened:
        assert reopened.get("/history").json()[0]["id"] == scan["id"]
        assert reopened.get("/history", params={"offset": 1}).json() == []
        assert reopened.get(base).json()["rules_executed"] == scan["rules_executed"]


def test_aws_enabled_api(tmp_path, monkeypatch):
    from aws import inspector
    from scanner.engine import scan

    expected = scan([("mock.tf", "")])
    expected["mode"] = "aws"
    monkeypatch.setattr(inspector, "inspect", lambda region, services: expected)
    monkeypatch.setenv("CLOUDFENCE_AWS_ENABLED", "true")
    with TestClient(create_app(f"sqlite:///{tmp_path / 's.db'}")) as c:
        assert c.post("/aws/inspect", json={"services": ["ec2"]}).json() == expected
        assert c.post("/aws/inspect", json={"region": "http://invalid"}).status_code == 422
