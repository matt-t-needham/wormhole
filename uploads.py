"""Resumable uploads. The temp file in DROP_DIR is the progress: its size is the
offset to continue from, so nothing can disagree with it after a crash."""
import logging
import os
import stat
import threading
import uuid
from dataclasses import dataclass

import config
import names
from store import REDSHIFT, Store, temp_name

log = logging.getLogger("wormhole")


class NotFound(Exception):
    """No such upload."""


class NoRoom(Exception):
    """The disk would fall under MIN_FREE."""


class Superseded(Exception):
    """A newer request took over this upload."""


class TooMuch(Exception):
    """More bytes than the file was announced with."""


class WrongOffset(Exception):
    def __init__(self, have: int):
        self.have = have


@dataclass(frozen=True)
class Progress:
    id: str
    offset: int
    item: str | None = None  # the finished file's id


class Uploads:
    def __init__(self, store: Store):
        self.store = store
        self.lock = threading.Lock()
        self._writer: dict[str, object] = {}

    def _free(self, root: int) -> int:
        fs = os.fstatvfs(root)
        return fs.f_bavail * fs.f_frsize

    def _check_room(self, root: int, more: int) -> None:
        if self._free(root) - more < config.MIN_FREE:
            raise NoRoom

    def begin(self, raw_name: str, size: int, modified: int, known: str | None = None) -> Progress:
        """Start an upload, or pick up the unfinished one of the same file."""
        name = names.clean(raw_name)
        s = self.store
        with s.lock, s.root() as root:
            if known:
                row = s.db.execute("SELECT item FROM uploads WHERE id = ? AND item IS NOT NULL", (known,)).fetchone()
                if row:  # finished, but the answer got lost on the way
                    return Progress(known, size, row["item"])
            row = s.db.execute("SELECT id FROM uploads WHERE name = ? AND size = ? AND modified = ? AND item IS NULL",
                               (name, size, modified)).fetchone()
            if row:
                try:
                    have = os.stat(temp_name(row["id"]), dir_fd=root, follow_symlinks=False).st_size
                except FileNotFoundError:
                    with s.db:
                        s.db.execute("DELETE FROM uploads WHERE id = ?", (row["id"],))
                else:
                    self._check_room(root, size - have)
                    # All bytes there but not moved into place (a crash): finish now.
                    item = self._finish(row["id"]) if have == size else None
                    return Progress(row["id"], have, item)
            self._check_room(root, size)
            id = uuid.uuid4().hex
            fd = os.open(temp_name(id), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644, dir_fd=root)
            ino = os.fstat(fd).st_ino
            os.close(fd)
            with s.db:
                s.db.execute("INSERT INTO uploads VALUES (?,?,?,?,?,?,NULL)", (id, name, size, modified, ino, s.clock()))
            return Progress(id, 0, self._finish(id) if size == 0 else None)

    def claim(self, id: str, offset: int, length: int) -> tuple[object, int]:
        """Become the upload's only writer from `offset`. Any request still
        hanging from a dropped connection can't write after this."""
        s = self.store
        with s.lock, s.root() as root, self.lock:
            row = s.db.execute("SELECT * FROM uploads WHERE id = ? AND item IS NULL", (id,)).fetchone()
            if not row:
                raise NotFound
            try:
                have = os.stat(temp_name(id), dir_fd=root, follow_symlinks=False).st_size
            except FileNotFoundError:
                raise NotFound from None
            if offset != have:
                raise WrongOffset(have)
            if offset + length > row["size"]:
                raise TooMuch
            self._check_room(root, length)
            token = self._writer[id] = object()
            with s.db:
                s.db.execute("UPDATE uploads SET updated = ? WHERE id = ?", (s.clock(), id))
            return token, row["size"]

    def write(self, id: str, token: object, at: int, data: bytes) -> None:
        with self.store.root() as root, self.lock:
            if self._writer.get(id) is not token:
                raise Superseded
            fd = os.open(temp_name(id), os.O_WRONLY | os.O_NOFOLLOW, dir_fd=root)
            try:
                view = memoryview(data)
                while view:
                    n = os.pwrite(fd, view, at)
                    view, at = view[n:], at + n
            finally:
                os.close(fd)

    def finish(self, id: str, token: object) -> str:
        with self.store.lock:
            with self.lock:
                if self._writer.get(id) is not token:
                    raise Superseded
                del self._writer[id]
            return self._finish(id)

    def _finish(self, id: str) -> str:
        """Move the whole file into place under a free name; returns its id."""
        s = self.store
        temp = temp_name(id)
        with s.lock, s.root() as root:
            row = s.db.execute("SELECT * FROM uploads WHERE id = ?", (id,)).fetchone()
            if not row:
                raise NotFound
            if row["item"]:  # a second tab sending the same file got here first
                return row["item"]
            fd = os.open(temp, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=root)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size != row["size"]:
                    raise WrongOffset(st.st_size)
                os.fsync(fd)
            finally:
                os.close(fd)
            n = 1
            while True:
                final = names.numbered(row["name"], n)
                try:
                    # link() refuses an existing name, where rename() would replace it.
                    os.link(temp, final, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
                    break
                except FileExistsError:
                    n += 1
            os.unlink(temp, dir_fd=root)
            name = os.fsencode(final)
            item = uuid.uuid4().hex
            ident = f"f:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}"
            with s.db:
                s.db.execute("DELETE FROM entries WHERE name = ?", (name,))
                s.db.execute("INSERT INTO entries VALUES (?,?,?,?,?,0,?)",
                             (item, name, ident, REDSHIFT, st.st_size, s.clock()))
                s.db.execute("UPDATE uploads SET item = ?, updated = ? WHERE id = ?", (item, s.clock(), id))
            log.info("upload %s done as item %s (%d bytes)", id, item, st.st_size)
            return item
