"""The shared folder and its index.

The folder is the truth about what exists; SQLite remembers what the folder
can't say: which side a file came from and when it arrived. Every access goes
through a descriptor of DROP_DIR with O_NOFOLLOW, so a symlink is never
followed and nothing outside the folder is reachable.
"""
import errno
import hashlib
import logging
import os
import shutil
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import config

log = logging.getLogger("wormhole")

# Away from the person: sent to the HTPC. Toward the person: from the HTPC.
REDSHIFT = "redshift"
BLUESHIFT = "blueshift"

TEMP_PREFIX = ".wormhole-"
# Half-written files of other programs: tracked, so they expire, but not listed.
PARTIAL = (b".part", b".partial", b".crdownload", b".download", b".tmp", b".!qb", b".aria2")

SCHEMA = """
CREATE TABLE IF NOT EXISTS entries(
  id TEXT PRIMARY KEY, name BLOB NOT NULL UNIQUE, ident TEXT NOT NULL, side TEXT NOT NULL,
  size INTEGER NOT NULL, is_dir INTEGER NOT NULL, arrived REAL NOT NULL);
CREATE TABLE IF NOT EXISTS uploads(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, size INTEGER NOT NULL, modified INTEGER NOT NULL,
  ino INTEGER NOT NULL, updated REAL NOT NULL, item TEXT);
CREATE TABLE IF NOT EXISTS pastes(
  id TEXT PRIMARY KEY, side TEXT NOT NULL, arrived REAL NOT NULL, sealed BLOB NOT NULL);
"""


def open_db(data_dir: Path) -> sqlite3.Connection:
    db = sqlite3.connect(data_dir / "wormhole.db", timeout=10, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA secure_delete = ON")
    db.executescript(SCHEMA)
    return db


def reason(e: BaseException) -> str:
    """An error for the log without the file name an OSError carries."""
    if isinstance(e, OSError) and e.errno:
        return f"{type(e).__name__} {errno.errorcode.get(e.errno, e.errno)}"
    return type(e).__name__


def _raise(e: OSError) -> None:
    raise e


@dataclass(frozen=True)
class Entry:
    id: str
    name: bytes
    ident: str
    side: str
    size: int
    is_dir: bool
    arrived: float


class Changed(Exception):
    """The file on disk is no longer the one that was listed."""


class Store:
    def __init__(self, drop: Path, db: sqlite3.Connection, clock: Callable[[], float] = time.time):
        self.drop, self.db, self.clock = drop, db, clock
        self.lock = threading.RLock()
        self._scanned = float("-inf")
        self._undeletable: set[str] = set()

    @contextmanager
    def root(self) -> Iterator[int]:
        fd = os.open(self.drop, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield fd
        finally:
            os.close(fd)

    # ── What is on disk ────────────────────────────────────────────────

    def look(self, root: int, name: bytes) -> tuple[str, int, bool] | None:
        """(ident, size, is_dir) of one entry, or None for anything that isn't a
        plain file or folder. The ident changes whenever the content does."""
        st = os.stat(name, dir_fd=root, follow_symlinks=False)
        if stat.S_ISREG(st.st_mode):
            return f"f:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}", st.st_size, False
        if not stat.S_ISDIR(st.st_mode):
            return None
        total, parts = 0, []
        for path, dirs, files, fd in os.fwalk(name, dir_fd=root, follow_symlinks=False, onerror=_raise):
            parts += [os.path.join(path, d)[len(name):] for d in dirs]
            for f in files:
                s = os.stat(f, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISREG(s.st_mode):
                    total += s.st_size
                    parts.append(os.path.join(path, f)[len(name):]
                                 + f"\0{s.st_ino}:{s.st_size}:{s.st_mtime_ns}".encode())
        digest = hashlib.sha256(b"\n".join(sorted(parts))).hexdigest()
        return f"d:{st.st_ino}:{digest}", total, True

    def _on_disk(self, root: int) -> dict[bytes, tuple[str, int, bool]]:
        found = {}
        for text in os.listdir(root):
            name = os.fsencode(text)
            if name.startswith(b"."):
                continue
            try:
                seen = self.look(root, name)
            except FileNotFoundError:
                continue  # removed or renamed while looking; the next scan settles it
            except PermissionError:
                st = os.stat(name, dir_fd=root, follow_symlinks=False)
                seen = (f"x:{st.st_ino}", 0, True)  # a folder that can't be read
            if seen:
                found[name] = seen
        return found

    def scan(self) -> None:
        """Bring the index in line with the folder."""
        with self.lock, self.root() as root:
            now = self.clock()
            disk = self._on_disk(root)
            rows = {r["name"]: r for r in self.db.execute("SELECT * FROM entries")}
            kept = {n for n, r in rows.items() if n in disk and disk[n][0] == r["ident"]}
            # Same content under another name: renamed on the host, so it keeps
            # its id, side and clock.
            moved = {r["ident"]: r for n, r in rows.items() if n not in kept}
            uploading = {r["ino"] for r in self.db.execute("SELECT ino FROM uploads WHERE item IS NULL")}
            with self.db:
                self.db.executemany("DELETE FROM entries WHERE name = ?", [(n,) for n in rows if n not in kept])
                for name, (ident, size, is_dir) in disk.items():
                    if name in kept:
                        continue
                    old = moved.pop(ident, None)
                    if old:
                        new = (old["id"], name, ident, old["side"], size, is_dir, old["arrived"])
                    else:
                        # An upload that was moved into place just before a crash.
                        ours = not is_dir and int(ident.split(":")[1]) in uploading
                        new = (uuid.uuid4().hex, name, ident, REDSHIFT if ours else BLUESHIFT, size, is_dir, now)
                    self.db.execute("INSERT INTO entries VALUES (?,?,?,?,?,?,?)", new)
            self._scanned = now

    # ── Expiry ─────────────────────────────────────────────────────────

    def expire(self) -> None:
        """Delete what arrived TTL or longer ago. Call right after scan(), under
        the same lock: a file that changed has just had its clock restarted."""
        now = self.clock()
        with self.lock, self.root() as root:
            gone = 0
            for e in self._entries("WHERE arrived <= ?", now - config.TTL):
                try:
                    if e.is_dir:
                        shutil.rmtree(os.fsdecode(e.name), dir_fd=root)
                    else:
                        os.unlink(e.name, dir_fd=root)
                except FileNotFoundError:
                    pass  # already removed on the host, which is what we wanted
                except OSError as err:
                    if e.id not in self._undeletable:
                        self._undeletable.add(e.id)
                        log.error("item %s expired but could not be deleted: %s", e.id, reason(err))
                    continue
                with self.db:
                    self.db.execute("DELETE FROM entries WHERE id = ?", (e.id,))
                gone += 1
            with self.db:
                pastes = self.db.execute("DELETE FROM pastes WHERE arrived <= ?", (now - config.TTL,)).rowcount
                self.db.execute("DELETE FROM uploads WHERE updated <= ?", (now - config.UPLOAD_TTL,))
            partials = self._drop_partials(root)
        if gone or pastes or partials:
            log.info("expired %d files, %d pastes, %d unfinished uploads", gone, pastes, partials)

    def _drop_partials(self, root: int) -> int:
        """Temp files whose upload is no longer known, and the reverse."""
        live = {temp_name(r["id"]): r["id"] for r in
                self.db.execute("SELECT id FROM uploads WHERE item IS NULL")}
        there = {n for n in os.listdir(root) if n.startswith(TEMP_PREFIX)}
        for n in there - live.keys():
            os.unlink(n, dir_fd=root)
        with self.db:
            self.db.executemany("DELETE FROM uploads WHERE id = ?", [(live[n],) for n in live.keys() - there])
        return len(there - live.keys())

    def tick(self, max_age: float = 0) -> None:
        with self.lock:
            if self.clock() - self._scanned < max_age:
                return
            self.scan()
            self.expire()

    # ── Reading ────────────────────────────────────────────────────────

    def _entries(self, where: str, *args: object) -> list[Entry]:
        return [Entry(r["id"], r["name"], r["ident"], r["side"], r["size"], bool(r["is_dir"]), r["arrived"])
                for r in self.db.execute(f"SELECT * FROM entries {where}", args)]

    def entries(self) -> list[Entry]:
        """What to list. A host file stays out until it has stopped changing."""
        now = self.clock()
        with self.lock:
            return [e for e in self._entries("ORDER BY arrived DESC")
                    if e.side == REDSHIFT
                    or (now - e.arrived >= config.SETTLE and not e.name.lower().endswith(PARTIAL))]

    def entry(self, id: str) -> Entry | None:
        with self.lock:
            return next(iter(self._entries("WHERE id = ?", id)), None)

    def open(self, e: Entry) -> BinaryIO:
        """The listed file itself: not a symlink, pipe or later file of that name."""
        with self.root() as root:
            try:
                f = os.fdopen(os.open(e.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root), "rb")
            except OSError as err:
                if err.errno in (errno.ENOENT, errno.ELOOP, errno.ENXIO):
                    raise Changed from None
                raise
        st = os.fstat(f.fileno())
        if e.ident != f"f:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}":
            f.close()
            raise Changed
        return f


def temp_name(upload_id: str) -> str:
    return f"{TEMP_PREFIX}{upload_id}.part"
