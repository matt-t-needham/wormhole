import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent.parent))

import config
import pastes
import web
from store import Store, open_db

ORIGIN = "https://wormhole.test"


class Clock:
    def __init__(self):
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def drop(tmp_path):
    (tmp_path / "drop").mkdir()
    return tmp_path / "drop"


@pytest.fixture
def store(tmp_path, drop, clock, monkeypatch):
    monkeypatch.setattr(config, "MIN_FREE", 0)
    return Store(drop, open_db(tmp_path), clock)


@pytest.fixture
def keys(tmp_path):
    (tmp_path / "keys").mkdir()
    pastes.generate(tmp_path / "keys")
    return pastes.Keys.load(tmp_path / "keys")


@pytest.fixture
def client(store, keys, monkeypatch):
    """Logged in, same origin. No lifespan, so the sweep loop doesn't run."""
    monkeypatch.setattr(config, "ACCESS_DEV_BYPASS", True)
    monkeypatch.setattr(config, "PUBLIC_ORIGIN", ORIGIN)
    return TestClient(web.create_app(store, keys), headers={"Origin": ORIGIN})


@pytest.fixture
def send(client):
    def send(name: str, data: bytes) -> str:
        up = client.post("/api/uploads", json={"name": name, "size": len(data), "modified": 1}).json()
        if up["item"]:
            return up["item"]
        return client.put(f"/api/uploads/{up['id']}?offset=0", content=data).json()["item"]
    return send
