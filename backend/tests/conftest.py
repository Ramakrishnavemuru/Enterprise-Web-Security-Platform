import os
import tempfile
from pathlib import Path

_db = Path(tempfile.mkdtemp()) / "test.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_db}"
os.environ["JWT_SECRET"] = "test-secret-32-characters-minimum-only"
os.environ["LAB_PORTS"] = "8765,8766"
import pytest
from fastapi.testclient import TestClient
from alembic.config import Config
from alembic import command
from app.main import app
from app.db.session import engine
from app.models.entities import Base


@pytest.fixture(autouse=True)
def fresh_database():
    Base.metadata.drop_all(engine)
    config = Config("alembic.ini")
    command.stamp(config, "base")
    command.upgrade(config, "head")
    yield


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("app.main.start_worker", lambda: None)
    monkeypatch.setattr("app.main.stop_worker", lambda: None)
    with TestClient(app) as c:
        yield c


@pytest.fixture
def auth(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "one@example.com", "password": "longsecurepassword"},
    )
    assert response.status_code == 201, response.text
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "one@example.com", "password": "longsecurepassword"},
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}
