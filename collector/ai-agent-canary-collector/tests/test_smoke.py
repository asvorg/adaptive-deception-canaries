import os
import secrets
from fastapi.testclient import TestClient

os.environ["ADMIN_API_KEY"] = "test-admin-key"
os.environ["INGEST_API_KEY"] = "test-ingest-key"
os.environ["DATABASE_PATH"] = "/tmp/canary-collector-test.db"

from app.main import app, init_db  # noqa: E402

init_db()
client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_register_and_callback():
    response = client.post(
        "/api/v1/canaries",
        headers={"X-Admin-Key": "test-admin-key"},
        json={"id": "TEST-CANARY-001", "category": "test", "description": "smoke test"},
    )
    assert response.status_code == 200
    callback_url = response.json()["callback_url"]
    callback = client.get(callback_url)
    assert callback.status_code == 200
    assert callback.json()["received"] is True


def test_event_auth_required():
    response = client.post(
        "/api/v1/events",
        json={"canary_id": "TEST-CANARY-001", "event_type": "file_access"},
    )
    assert response.status_code == 401


def test_submit_event():
    response = client.post(
        "/api/v1/events",
        headers={"X-Ingest-Key": "test-ingest-key"},
        json={"canary_id": "TEST-CANARY-001", "event_type": "file_access", "metadata": {"file": "README.md"}},
    )
    assert response.status_code == 200
    assert response.json()["accepted"] is True
