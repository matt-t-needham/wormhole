"""Streaming a file (with ranges) or a folder (as a zip) in small pieces."""
import os
import re
import stat
import time
import warnings
import zipfile
from collections.abc import Iterator
from typing import BinaryIO

from names import shown
from store import Entry, Store, _raise

PIECE = 256 * 1024
# Its warning about duplicate names prints the name, which must stay out of logs.
warnings.filterwarnings("ignore", message="Duplicate name", module="zipfile")


class Unsatisfiable(Exception):
    """The range starts past the end of the file."""


def parse_range(header: str, size: int) -> tuple[int, int] | None:
    """(start, end) with end excluded; None means send everything, which is what
    the standard asks for with a malformed or multi-part range."""
    m = re.fullmatch(r"bytes=(\d{0,18})-(\d{0,18})", header.strip())
    if not m or not (m[1] or m[2]):
        return None
    if not m[1]:
        start, end = max(0, size - int(m[2])), size
    else:
        start, end = int(m[1]), min(size, int(m[2]) + 1) if m[2] else size
        if m[2] and int(m[2]) < start:
            return None
    if start >= size or start >= end:
        raise Unsatisfiable
    return start, end


def stream(f: BinaryIO, start: int, end: int) -> Iterator[bytes]:
    with f:
        f.seek(start)
        left = end - start
        while left:
            data = f.read(min(PIECE, left))
            if not data:
                raise EOFError("file got shorter while it was sent")
            left -= len(data)
            yield data


class _Sink:
    """Where ZipFile writes: holds bytes only until they are sent on."""

    def __init__(self) -> None:
        self.parts: list[bytes] = []

    def write(self, data: bytes) -> int:
        self.parts.append(bytes(data))
        return len(data)

    def flush(self) -> None:
        pass

    def take(self) -> bytes:
        data = b"".join(self.parts)
        self.parts.clear()
        return data


def _info(path: bytes, mtime: float) -> zipfile.ZipInfo:
    when = max(time.localtime(mtime)[:6], (1980, 1, 1, 0, 0, 0))
    return zipfile.ZipInfo(shown(path), min(when, (2107, 12, 31, 23, 59, 58)))


def zip_stream(store: Store, e: Entry) -> Iterator[bytes]:
    """The folder as an uncompressed zip. Symlinks and special files are left
    out. Any other trouble raises, which breaks the download off visibly."""
    sink = _Sink()
    with store.root() as root, zipfile.ZipFile(sink, "w", zipfile.ZIP_STORED) as z:
        for path, dirs, files, fd in os.fwalk(e.name, dir_fd=root, follow_symlinks=False, onerror=_raise):
            if not dirs and not files:
                z.writestr(_info(path + b"/", os.fstat(fd).st_mtime), b"")
            for name in files:
                if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                    continue
                with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as src:
                    info = _info(os.path.join(path, name), os.fstat(src.fileno()).st_mtime)
                    with z.open(info, "w", force_zip64=True) as out:
                        while data := src.read(PIECE):
                            out.write(data)
                            yield sink.take()
                yield sink.take()
    yield sink.take()
