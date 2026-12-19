"""Pasted text: encrypted on the wire past TLS, and at rest.

Everything on bix.computer passes through a proxy that ends TLS. Pastes are
therefore encrypted between the page and this process:

  page → HTPC   ECDH(page's one-off key, the server's static key)
  HTPC → page   ECDH(the server's one-off key, the page's key made at load)

Both: P-256 → HKDF-SHA256 → AES-256-GCM with a random nonce. `_context` goes into
the HKDF info and the AAD, so a message only opens for its own direction, version,
paste id and key pair. static/crypto.js is the other half: change them together.
"""
import base64
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import config
from store import Store

VERSION = 1
TO_HTPC = b"page-to-htpc"
TO_PAGE = b"htpc-to-page"
AT_REST = b"at-rest"
EXCHANGE_KEY = "exchange.pem"
STORAGE_KEY = "storage.key"
ID = re.compile(r"[0-9a-f]{32}")
CURVE = ec.SECP256R1()


class KeysMissing(Exception):
    """The paste keys aren't there or can't be used. The message says which, never a value."""


class Rejected(Exception):
    """A sealed message that doesn't open, or isn't well formed."""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        raise Rejected("not base64") from None


def generate(folder: Path) -> None:
    """Write both key files, 0600. Never replaces one: that would orphan pastes."""
    key = ec.generate_private_key(CURVE).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    files = {folder / EXCHANGE_KEY: key,
             folder / STORAGE_KEY: base64.b64encode(AESGCM.generate_key(256)) + b"\n"}
    for path in files:
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"{path.name} already exists")
    for path, content in files.items():
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(content)


def public_bytes(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def load_public(raw: bytes) -> ec.EllipticCurvePublicKey:
    if len(raw) != 65 or raw[0] != 4:
        raise Rejected("bad public key")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, raw)  # checks it is on the curve
    except ValueError:
        raise Rejected("bad public key") from None


def _context(direction: bytes, id: str, sender: bytes, receiver: bytes) -> bytes:
    """Unambiguous because every part after the direction has a fixed length."""
    return b"bix-wormhole\0v%d\0%s\0" % (VERSION, direction) + id.encode() + sender + receiver


def _cipher(private: ec.EllipticCurvePrivateKey, peer: ec.EllipticCurvePublicKey, context: bytes) -> AESGCM:
    shared = private.exchange(ec.ECDH(), peer)
    return AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(shared))


class Keys:
    def __init__(self, exchange: ec.EllipticCurvePrivateKey, storage: bytes):
        self.exchange = exchange
        self.public = public_bytes(exchange.public_key())
        self._storage = AESGCM(storage)

    @classmethod
    def load(cls, folder: Path) -> "Keys":
        try:
            exchange = serialization.load_pem_private_key((folder / EXCHANGE_KEY).read_bytes(), password=None)
            storage = base64.b64decode((folder / STORAGE_KEY).read_bytes().strip(), validate=True)
        except FileNotFoundError as e:
            raise KeysMissing(f"{Path(e.filename).name} is missing") from None
        except (OSError, ValueError, TypeError) as e:
            raise KeysMissing(f"a key file can't be used: {type(e).__name__}") from None
        if not isinstance(exchange, ec.EllipticCurvePrivateKey) or exchange.curve.name != CURVE.name:
            raise KeysMissing(f"{EXCHANGE_KEY} is not a P-256 key")
        if len(storage) != 32:
            raise KeysMissing(f"{STORAGE_KEY} is not a 256-bit key")
        return cls(exchange, storage)

    def open_from_page(self, id: str, sender: bytes, nonce: bytes, sealed: bytes) -> str:
        context = _context(TO_HTPC, id, sender, self.public)
        if len(nonce) != 12:
            raise Rejected("bad nonce")
        try:
            return _cipher(self.exchange, load_public(sender), context).decrypt(nonce, sealed, context).decode()
        except (InvalidTag, UnicodeDecodeError):
            raise Rejected("does not open") from None

    def seal_for_page(self, id: str, page: bytes, text: str) -> tuple[bytes, bytes, bytes]:
        """(one-off public key, nonce, ciphertext)"""
        once = ec.generate_private_key(CURVE)
        sender = public_bytes(once.public_key())
        context = _context(TO_PAGE, id, sender, page)
        nonce = os.urandom(12)
        return sender, nonce, _cipher(once, load_public(page), context).encrypt(nonce, text.encode(), context)

    @staticmethod
    def _rest(id: str, side: str) -> bytes:
        return b"bix-wormhole\0v%d\0%s\0" % (VERSION, AT_REST) + id.encode() + side.encode()

    def seal_at_rest(self, id: str, side: str, text: str) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._storage.encrypt(nonce, text.encode(), self._rest(id, side))

    def open_at_rest(self, id: str, side: str, sealed: bytes) -> str:
        try:
            return self._storage.decrypt(sealed[:12], sealed[12:], self._rest(id, side)).decode()
        except InvalidTag:
            raise Rejected("stored text does not open") from None


class Pastes:
    """The pastes table. Only ever sees sealed text."""

    def __init__(self, store: Store, keys: Keys):
        self.store, self.keys = store, keys

    def add(self, id: str, side: str, text: str) -> None:
        """Adding an id again changes nothing, so a retried request is safe."""
        if not text.strip():
            raise Rejected("empty")
        if len(text.encode()) > config.MAX_PASTE:
            raise Rejected("too long")
        s = self.store
        with s.lock, s.db:
            s.db.execute("INSERT OR IGNORE INTO pastes VALUES (?,?,?,?)",
                         (id, side, s.clock(), self.keys.seal_at_rest(id, side, text)))

    def text(self, id: str) -> str | None:
        with self.store.lock:
            row = self.store.db.execute("SELECT * FROM pastes WHERE id = ?", (id,)).fetchone()
        return self.keys.open_at_rest(id, row["side"], row["sealed"]) if row else None


def listing(store: Store) -> list[tuple[str, str, float]]:
    """(id, side, arrived), newest first."""
    with store.lock:
        return [tuple(r) for r in store.db.execute("SELECT id, side, arrived FROM pastes ORDER BY arrived DESC")]
