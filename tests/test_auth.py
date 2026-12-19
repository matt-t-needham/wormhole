import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import auth
import config
import web

AUD = "wormhole-aud"


@pytest.fixture
def signing_key(monkeypatch):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    class Jwks:
        def get_signing_key_from_jwt(self, token):
            return type("K", (), {"key": key.public_key()})

    monkeypatch.setattr(auth, "_jwks_client", lambda: Jwks())
    monkeypatch.setattr(config, "ACCESS_DEV_BYPASS", False)
    return key


def token(key, **change):
    now = int(time.time())
    claims = {"aud": [AUD], "iss": f"https://{config.ACCESS_TEAM_DOMAIN}", "iat": now, "exp": now + 60}
    return {"cf-access-jwt-assertion": jwt.encode(claims | change, key, algorithm="RS256")}


def test_every_route_but_healthz_needs_a_login(client, signing_key, monkeypatch):
    monkeypatch.setattr(config, "ACCESS_AUD", AUD)
    routes = [r for r in client.app.routes if isinstance(r, APIRoute)]
    open_to_all = set()
    for r in routes:
        for method in r.methods:
            got = client.request(method, r.path.replace("{id}", "0" * 32).replace("{name}", "app.js"))
            if got.status_code != 403:
                open_to_all.add(r.path)
    assert len(routes) > 5 and open_to_all == {"/healthz"}


def test_only_a_valid_token_for_this_app_counts(client, signing_key, monkeypatch):
    good = token(signing_key)
    monkeypatch.setattr(config, "ACCESS_AUD", "")
    assert client.get("/api/items", headers=good).status_code == 403  # unset audience fails closed
    monkeypatch.setattr(config, "ACCESS_AUD", AUD)
    assert client.get("/api/items", headers=good).status_code == 200
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for bad in (token(signing_key, aud=["another-app"]), token(signing_key, iss="https://evil.test"),
                token(signing_key, exp=1), token(other)):
        assert client.get("/api/items", headers=bad).status_code == 403


def test_writes_need_the_pages_own_origin(store, keys, monkeypatch):
    monkeypatch.setattr(config, "ACCESS_DEV_BYPASS", True)
    bare = TestClient(web.create_app(store, keys))
    body = {"name": "a", "size": 1, "modified": 0}
    for headers in ({}, {"Origin": "https://blog.bix.computer"},
                    {"Origin": config.PUBLIC_ORIGIN, "Sec-Fetch-Site": "same-site"}):
        assert bare.post("/api/uploads", json=body, headers=headers).status_code == 403
    assert bare.post("/api/uploads", json=body, headers={"Origin": config.PUBLIC_ORIGIN}).status_code == 200


def test_an_unexpected_error_is_logged_without_the_file_name(client, store, drop, send, caplog, monkeypatch):
    item = send("very private.txt", b"x")

    def broken(e):
        raise PermissionError(13, "denied", str(drop / "very private.txt"))

    monkeypatch.setattr(store, "open", broken)
    assert client.get(f"/files/{item}").status_code == 500
    assert "PermissionError EACCES" in caplog.text
    assert "very private" not in caplog.text
