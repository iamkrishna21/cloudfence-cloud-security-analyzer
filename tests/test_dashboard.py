from pathlib import Path

from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from app.main import create_app
from frontend import console
from scanner.cli import collect


def test_all_views_read_saved_scan(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    with TestClient(create_app(f"sqlite:///{tmp_path / 'ui.db'}")) as client:
        files = [{"path": p, "content": s} for p, s in collect(root / "examples/vulnerable")]
        assert client.post("/scan", json={"files": files}).status_code == 201

        def request(method, path, **kwargs):
            response = client.request(method, path, **kwargs)
            response.raise_for_status()
            return response.json()

        monkeypatch.setattr(console, "api", request)
        ui = AppTest.from_file(str(root / "frontend/app.py"), default_timeout=15).run()
        choices = ui.radio(key="page").options
        assert len(choices) == 10
        for label in choices:
            ui.radio(key="page").set_value(label).run()
            assert not ui.exception and not ui.error, label
            assert ui.title[0].value == label
