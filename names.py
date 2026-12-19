"""File names: cleaning what browsers send, numbering duplicates, download headers."""
import os
import re
import unicodedata
from urllib.parse import quote

# The file system allows 255 bytes; the rest is room for " (2)".
MAX_BYTES = 240
# Invisible marks that reorder text, so "gpj.exe" can't pose as "exe.jpg".
BIDI = dict.fromkeys([0x200E, 0x200F, 0x061C, 0xFEFF, *range(0x202A, 0x202F), *range(0x2066, 0x206A)])


def split(name: str) -> tuple[str, str]:
    stem, ext = os.path.splitext(name)
    if stem.lower().endswith(".tar"):
        stem, ext = stem[:-4], stem[-4:] + ext
    return stem, ext


def _cut(text: str, limit: int) -> str:
    return text.encode()[:limit].decode(errors="ignore")


def clean(raw: str) -> str:
    """A single, visible, portable file name; never empty, never a path."""
    name = unicodedata.normalize("NFC", raw).translate(BIDI)
    name = re.sub(r"[/\\]", "_", name)
    name = "".join(c for c in name if unicodedata.category(c) not in ("Cc", "Cs", "Zl", "Zp"))
    name = name.strip().lstrip(". ").rstrip(". ")
    if len(name.encode()) > MAX_BYTES:
        stem, ext = split(name)
        if len(ext.encode()) > 32:
            stem, ext = name, ""
        name = _cut(stem, MAX_BYTES - len(ext.encode())).rstrip(". ") + ext
    return name or "file"


def numbered(name: str, n: int) -> str:
    if n == 1:
        return name
    stem, ext = split(name)
    return f"{stem} ({n}){ext}"


def shown(disk_name: bytes) -> str:
    """A name from the disk as text. It may hold bytes that aren't UTF-8."""
    return disk_name.decode("utf-8", "replace")


def disposition(name: str) -> str:
    """Attachment header: an ASCII fallback plus the real name (RFC 6266)."""
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode()
    plain = re.sub(r'[^\x20-\x7e]|["\\%/;]', "_", plain).strip() or "file"
    return f"attachment; filename=\"{plain}\"; filename*=UTF-8''{quote(name, safe='')}"
