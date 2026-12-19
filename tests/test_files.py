import io
import os
import zipfile

import pytest

import config
import downloads
import names
from store import BLUESHIFT, REDSHIFT, Changed

LATER = config.SETTLE


def listed(store, clock):
    """Scan, let host files settle, and list."""
    store.tick()
    clock.now += LATER
    store.tick()
    return {e.name.decode(): e for e in store.entries()}


# ── Names ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw, want", [
    ("../../etc/passwd", "_.._etc_passwd"),
    ("..\\evil.txt", "_evil.txt"),
    ("..", "file"),
    (".bashrc", "bashrc"),
    (" . .hidden", "hidden"),
    ("a\x00b\nc\x1b[0m.txt", "abc[0m.txt"),
    ("photo\u202egpj.exe", "photogpj.exe"),
    ("Cafe\u0301.txt", "Caf\u00e9.txt"),
    ("bad\ud800.txt", "bad.txt"),
])
def test_clean(raw, want):
    assert names.clean(raw) == want


def test_long_names_keep_the_extension_and_fit_the_disk(drop, send, store):
    send("é" * 300 + ".tar.gz", b"x")
    send("é" * 300 + ".tar.gz", b"y")
    got = sorted(os.listdir(drop), key=len)
    assert len(got) == 2
    assert got[0].endswith("é.tar.gz") and got[1].endswith("é (2).tar.gz")


def test_disposition_cannot_break_out_of_the_header():
    h = names.disposition('a"; filename="x.html\r\nX: y é.txt')
    assert "\r" not in h and "\n" not in h
    assert h.count('"') == 2
    assert h.endswith("filename*=UTF-8''a%22%3B%20filename%3D%22x.html%0D%0AX%3A%20y%20%C3%A9.txt")


# ── Uploading ──────────────────────────────────────────────────────────

def test_duplicates_are_numbered_and_never_overwrite(drop, send):
    (drop / "a.txt").write_bytes(b"host")
    send("a.txt", b"one")
    send("a.txt", b"two")
    assert {p.name: p.read_bytes() for p in drop.iterdir()} == {
        "a.txt": b"host", "a (2).txt": b"one", "a (3).txt": b"two"}


def test_upload_resumes_where_the_disk_says(client, drop):
    start = {"name": "big.bin", "size": 10, "modified": 5}
    up = client.post("/api/uploads", json=start).json()
    url = f"/api/uploads/{up['id']}"
    assert client.put(f"{url}?offset=0", content=b"01234").json() == {"offset": 5, "item": None}

    wrong = client.put(f"{url}?offset=0", content=b"xxxxx")
    assert (wrong.status_code, wrong.json()["offset"]) == (409, 5)
    assert client.put(f"{url}?offset=7", content=b"xxx").status_code == 409
    assert client.put(f"{url}?offset=5", content=b"567890").status_code == 400  # one byte too many

    # The same file chosen again, after a reload; then another file of that name.
    again = client.post("/api/uploads", json=start).json()
    assert (again["id"], again["offset"]) == (up["id"], 5)
    assert client.post("/api/uploads", json={**start, "modified": 6}).json()["offset"] == 0

    assert not [p for p in drop.iterdir() if not p.name.startswith(".")]
    item = client.put(f"{url}?offset=5", content=b"56789").json()["item"]
    assert (drop / "big.bin").read_bytes() == b"0123456789"
    # The answer got lost: asking again must not start a second copy.
    assert client.post("/api/uploads", json={**start, "id": up["id"]}).json()["item"] == item


def test_a_request_left_hanging_cannot_write_after_its_successor(store, drop):
    from uploads import Superseded, Uploads
    ups = Uploads(store)
    id = ups.begin("a", 4, 0).id
    old, _ = ups.claim(id, 0, 4)
    new, _ = ups.claim(id, 0, 4)
    with pytest.raises(Superseded):
        ups.write(id, old, 0, b"old!")
    ups.write(id, new, 0, b"new!")
    ups.finish(id, new)
    assert (drop / "a").read_bytes() == b"new!"


def test_refused_when_the_disk_is_nearly_full(client, monkeypatch, drop):
    free = os.statvfs(drop).f_bavail * os.statvfs(drop).f_frsize
    monkeypatch.setattr(config, "MIN_FREE", free + 10**9)
    r = client.post("/api/uploads", json={"name": "a", "size": 1, "modified": 0})
    assert r.status_code == 507
    assert list(drop.iterdir()) == []


def test_unfinished_upload_is_hidden_and_dropped_after_a_day(client, store, drop, clock):
    up = client.post("/api/uploads", json={"name": "a", "size": 9, "modified": 0}).json()
    client.put(f"/api/uploads/{up['id']}?offset=0", content=b"123")
    assert listed(store, clock) == {}
    clock.now += config.UPLOAD_TTL - LATER - 1
    store.tick()
    assert len(list(drop.iterdir())) == 1
    clock.now += 1
    store.tick()
    assert list(drop.iterdir()) == []


# ── The folder ─────────────────────────────────────────────────────────

def test_sides_survive_a_rename_on_the_host(store, drop, clock, send):
    item = send("up.txt", b"x")
    (drop / "host.txt").write_text("y")
    assert {n: e.side for n, e in listed(store, clock).items()} == {"up.txt": REDSHIFT, "host.txt": BLUESHIFT}
    arrived = store.entry(item).arrived
    (drop / "up.txt").rename(drop / "renamed.txt")
    e = listed(store, clock)["renamed.txt"]
    assert (e.id, e.side, e.arrived) == (item, REDSHIFT, arrived)


def test_upload_moved_into_place_before_a_crash_is_still_an_upload(client, store, drop, clock):
    up = client.post("/api/uploads", json={"name": "a", "size": 9, "modified": 0}).json()
    os.link(next(drop.iterdir()), drop / "a")  # _finish got this far
    assert listed(store, clock)["a"].side == REDSHIFT, up


def test_clock_starts_at_arrival_whatever_the_mtime(store, drop, clock):
    f = drop / "old.txt"
    f.write_text("x")
    os.utime(f, (1, 1))
    store.tick()
    clock.now += config.TTL - 1
    store.tick()
    assert f.exists()
    clock.now += 1
    store.tick()
    assert not f.exists()


@pytest.mark.parametrize("in_place", [True, False])
def test_replaced_file_starts_over_as_the_hosts(store, drop, clock, send, in_place):
    item = send("a.txt", b"one")
    clock.now += config.TTL - 10
    if in_place:
        (drop / "a.txt").write_text("other")
    else:
        (drop / "new").write_text("two")
        (drop / "new").replace(drop / "a.txt")
    with pytest.raises(Changed):  # listed a moment ago, replaced before the download
        store.open(store.entry(item))
    store.tick()
    clock.now += 20
    store.tick()
    e = store.entries()[0]
    assert (drop / "a.txt").exists() and e.side == BLUESHIFT and e.id != item


def test_file_still_growing_is_not_listed_or_deleted(store, drop, clock):
    f = drop / "copying.iso"
    for n in range(5):
        with f.open("ab") as out:
            out.write(b"x")
        clock.now += config.TTL if n == 4 else LATER
        store.tick()
        assert store.entries() == []
    assert f.exists()


def test_symlinks_are_neither_listed_followed_nor_emptied(client, store, drop, clock, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret").write_text("secret")
    (drop / "link").symlink_to(outside / "secret")
    (drop / "dir-link").symlink_to(outside)
    (drop / "swapped").write_text("fine")
    (drop / "folder").mkdir()
    (drop / "folder" / "inner").symlink_to(outside)
    got = listed(store, clock)
    assert set(got) == {"swapped", "folder"}
    # Swapped for a symlink after it was listed.
    (drop / "swapped").unlink()
    (drop / "swapped").symlink_to(outside / "secret")
    assert client.get(f"/files/{got['swapped'].id}").status_code == 409
    clock.now += config.TTL
    store.tick()
    assert not (drop / "folder").exists()
    assert (outside / "secret").read_text() == "secret"


def test_hidden_and_partial_host_files_are_not_listed(store, drop, clock, send):
    for n in (".hidden", "film.mkv.part", "x.crdownload"):
        (drop / n).write_text("x")
    send("mine.part", b"x")  # uploaded under that name on purpose
    assert set(listed(store, clock)) == {"mine.part"}


# ── Downloading ────────────────────────────────────────────────────────

def test_download_ranges_and_headers(client, send):
    url = f"/files/{send('page é.html', b'0123456789')}"
    r = client.get(url)
    assert r.content == b"0123456789"
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"].startswith("attachment;")
    assert r.headers["x-content-type-options"] == "nosniff"
    r = client.get(url, headers={"Range": "bytes=4-"})
    assert (r.status_code, r.content, r.headers["content-range"]) == (206, b"456789", "bytes 4-9/10")
    stale = client.get(url, headers={"Range": "bytes=4-", "If-Range": '"another"'})
    assert (stale.status_code, stale.content) == (200, b"0123456789")
    assert client.get(url, headers={"Range": "bytes=10-"}).status_code == 416


@pytest.mark.parametrize("header, want", [
    ("bytes=0-0", (0, 1)), ("bytes=2-99", (2, 10)), ("bytes=-3", (7, 10)), ("bytes=-99", (0, 10)),
    ("bytes=5-2", None), ("bytes=0-1,3-4", None), ("bytes=-", None),
])
def test_parse_range(header, want):
    assert downloads.parse_range(header, 10) == want


def test_folder_is_one_zip_and_expires_whole(client, store, drop, clock):
    d = drop / "Träger"
    (d / "sub" / "empty").mkdir(parents=True)
    (d / "a.txt").write_bytes(b"a" * 600_000)
    (d / "sub" / "b.txt").write_text("b")
    (d / "sub" / "out").symlink_to("/etc/passwd")
    e = listed(store, clock)["Träger"]
    assert (e.is_dir, e.size) == (True, 600_001)
    r = client.get(f"/files/{e.id}")
    assert r.headers["content-disposition"].endswith("Tr%C3%A4ger.zip")
    z = zipfile.ZipFile(io.BytesIO(r.content))
    assert z.testzip() is None
    assert sorted(z.namelist()) == ["Träger/a.txt", "Träger/sub/b.txt", "Träger/sub/empty/"]
    assert z.read("Träger/a.txt") == b"a" * 600_000

    # A file added deep inside counts as the folder still arriving.
    clock.now += config.TTL - LATER - 1
    (d / "sub" / "late.txt").write_text("c")
    store.tick()
    clock.now += config.TTL - 1
    store.tick()
    assert (d / "a.txt").exists()
    clock.now += 1
    store.tick()
    assert not d.exists()
