import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import config
import pastes
import web
from fastapi.testclient import TestClient
from pastes import b64, public_bytes, unb64

SECRET = "correct horse https://example.org/é"


class Page:
    """The browser's half, written out again from the description in pastes.py."""

    def __init__(self, server: bytes):
        self.server = server
        self.mine = ec.generate_private_key(ec.SECP256R1())

    @staticmethod
    def key(private, peer: bytes, info: bytes) -> AESGCM:
        shared = private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer))
        return AESGCM(HKDF(hashes.SHA256(), 32, bytes(32), info).derive(shared))

    def seal(self, text: str) -> dict:
        id, once, nonce = uuid.uuid4().hex, ec.generate_private_key(ec.SECP256R1()), os.urandom(12)
        me = public_bytes(once.public_key())
        info = b"bix-wormhole\0v1\0page-to-htpc\0" + id.encode() + me + self.server
        sealed = self.key(once, self.server, info).encrypt(nonce, text.encode(), info)
        return {"v": 1, "id": id, "key": b64(me), "nonce": b64(nonce), "sealed": b64(sealed)}

    def request(self) -> dict:
        return {"v": 1, "key": b64(public_bytes(self.mine.public_key()))}

    def open(self, id: str, m: dict) -> str:
        info = b"bix-wormhole\0v1\0htpc-to-page\0" + id.encode() + unb64(m["key"]) + public_bytes(self.mine.public_key())
        return self.key(self.mine, unb64(m["key"]), info).decrypt(unb64(m["nonce"]), unb64(m["sealed"]), info).decode()


@pytest.fixture
def page(client):
    return Page(unb64(client.get("/api/items").json()["key"]))


def test_round_trip_leaves_only_ciphertext_on_disk(client, page, tmp_path, store):
    sent = page.seal(SECRET)
    assert client.post("/api/pastes", json=sent).status_code == 200
    r = client.post(f"/api/pastes/{sent['id']}/read", json=page.request())
    assert page.open(sent["id"], r.json()) == SECRET
    for text in (SECRET, "example.org"):
        assert text not in r.text
        assert text not in client.get("/api/items").text
        for f in tmp_path.glob("wormhole.db*"):
            assert text.encode() not in f.read_bytes()


def test_tampering_is_refused_both_ways(client, page):
    good = page.seal(SECRET)
    flipped = bytearray(unb64(good["sealed"]))
    flipped[0] ^= 1
    for change in ({"sealed": b64(bytes(flipped))}, {"id": uuid.uuid4().hex}, {"nonce": b64(bytes(12))},
                   {"key": page.request()["key"]}, {"v": 2}, {"nonce": "!"}):
        r = client.post("/api/pastes", json=good | change)
        assert r.status_code == 400, change
    assert client.get("/api/items").json()["pastes"] == []

    client.post("/api/pastes", json=good)
    answer = client.post(f"/api/pastes/{good['id']}/read", json=page.request()).json()
    with pytest.raises(InvalidTag):
        page.open(uuid.uuid4().hex, answer)
    with pytest.raises(InvalidTag):
        Page(page.server).open(good["id"], answer)  # another page's key


def test_a_stored_paste_cannot_be_moved_to_another_row(store, keys):
    box = pastes.Pastes(store, keys)
    a, b = uuid.uuid4().hex, uuid.uuid4().hex
    box.add(a, "redshift", "a")
    box.add(b, "blueshift", "b")
    with store.db:
        store.db.execute("UPDATE pastes SET sealed = (SELECT sealed FROM pastes WHERE id = ?) WHERE id = ?", (a, b))
    with pytest.raises(pastes.Rejected):
        box.text(b)


@pytest.mark.parametrize("raw", [
    b"", b"\x00", b"\x04" + bytes(64), b"\x04" + b"\x01" * 64, b"\x02" + b"\x01" * 32,
])
def test_points_off_the_curve_are_refused(client, page, raw):
    sent = page.seal(SECRET)
    assert client.post("/api/pastes", json=sent | {"key": b64(raw)}).status_code == 400
    client.post("/api/pastes", json=sent)
    assert client.post(f"/api/pastes/{sent['id']}/read", json={"v": 1, "key": b64(raw)}).status_code == 400


def test_size_limit(client, page):
    assert client.post("/api/pastes", json=page.seal("x" * config.MAX_PASTE)).status_code == 200
    assert client.post("/api/pastes", json=page.seal("x" * (config.MAX_PASTE + 1))).status_code == 400


def test_pastes_expire(client, page, store, clock):
    client.post("/api/pastes", json=page.seal(SECRET))
    clock.now += config.TTL - 1
    assert len(client.get("/api/items").json()["pastes"]) == 1
    clock.now += 1
    assert client.get("/api/items").json()["pastes"] == []


def test_without_keys_files_still_work(client, store, send, monkeypatch, tmp_path):
    item = send("a.txt", b"x")
    with pytest.raises(pastes.KeysMissing):
        pastes.Keys.load(tmp_path / "nowhere")
    bare = TestClient(web.create_app(store, None), headers=dict(client.headers))
    assert bare.get("/api/items").json()["key"] is None
    assert bare.post("/api/pastes", json={}).status_code == 503
    assert bare.get(f"/files/{item}").content == b"x"


def test_keygen_writes_private_files_and_never_replaces_them(tmp_path):
    cli = [sys.executable, str(Path(__file__).parent.parent / "cli.py"), "keygen"]
    env = os.environ | {"KEYS_DIR": str(tmp_path)}
    assert subprocess.run(cli, env=env).returncode == 0
    before = {p.name: p.read_bytes() for p in tmp_path.iterdir()}
    assert {p.stat().st_mode & 0o777 for p in tmp_path.iterdir()} == {0o600}
    again = subprocess.run(cli, env=env, capture_output=True)
    assert again.returncode != 0
    (tmp_path / pastes.EXCHANGE_KEY).unlink()  # half a pair is not replaced either
    assert subprocess.run(cli, env=env, capture_output=True).returncode != 0
    assert (tmp_path / pastes.STORAGE_KEY).read_bytes() == before[pastes.STORAGE_KEY]


def test_cli_text_reaches_the_page(client, page, store, keys, tmp_path, drop):
    env = os.environ | {"KEYS_DIR": str(tmp_path / "keys"), "DATA_DIR": str(tmp_path), "DROP_DIR": str(drop)}
    cli = [sys.executable, str(Path(__file__).parent.parent / "cli.py")]
    short = subprocess.run([*cli, "text"], env=env, input=SECRET + "\n", text=True, capture_output=True).stdout.strip()
    [p] = client.get("/api/items").json()["pastes"]
    assert p["side"] == "blueshift" and p["id"].startswith(short)
    answer = client.post(f"/api/pastes/{p['id']}/read", json=page.request()).json()
    assert page.open(p["id"], answer) == SECRET
    assert subprocess.run([*cli, "read", short], env=env, text=True, capture_output=True).stdout == SECRET
