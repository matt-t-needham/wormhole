"""Run inside the container: the host's side of the wormhole, and key creation."""
import argparse
import re
import sys
import time
import uuid
from urllib.parse import urlsplit

import config
import names
import pastes
from store import BLUESHIFT, REDSHIFT, Store, open_db


def label(text: str) -> str:
    """What the page calls it (see `label` in static/app.js)."""
    text = text.strip()
    if re.fullmatch(r"https?://[^/\s]+\S*", text, re.I):
        try:
            host = urlsplit(text).hostname
        except ValueError:
            host = None
        if host:
            return f"Link to {host}"
    return "Pasted text"


def printable(text: str) -> str:
    """Names come from other devices: no terminal codes."""
    return "".join(c if c.isprintable() else "?" for c in text)


def show(store: Store, box: pastes.Pastes | None) -> None:
    rows = [(e.arrived, e.side, e.id, names.shown(e.name) + ("/" if e.is_dir else ""), f"{e.size} bytes")
            for e in store.entries()]
    for id, side, arrived in pastes.listing(store):
        try:
            what = label(box.text(id) or "") if box else "Pasted text"
        except pastes.Rejected:
            what = "Pasted text (can't be read: wrong storage key)"
        rows.append((arrived, side, id, what, "text"))
    for side, title in ((REDSHIFT, "Redshift (to the HTPC)"), (BLUESHIFT, "Blueshift (from the HTPC)")):
        print(title)
        for arrived, _, id, what, size in sorted((r for r in rows if r[1] == side), reverse=True):
            when = time.strftime("%Y-%m-%dT%H:%MZ", time.gmtime(arrived))
            left = max(0, arrived + config.TTL - store.clock()) / 3600
            print(f"  {id[:8]}  {printable(what)}  ({size}, arrived {when}, {left:.0f} h left)")


def find(store: Store, prefix: str) -> str:
    ids = [id for id, _, _ in pastes.listing(store) if re.fullmatch(r"[0-9a-f]+", prefix) and id.startswith(prefix)]
    if len(ids) != 1:
        sys.exit("wormhole: no such paste" if not ids else "wormhole: more than one paste starts with that id")
    return ids[0]


def main() -> None:
    p = argparse.ArgumentParser(prog="wormhole")
    sub = p.add_subparsers(dest="do", required=True)
    sub.add_parser("list", help="what is in the wormhole")
    sub.add_parser("read", help="print a paste").add_argument("id")
    sub.add_parser("text", help="send text from stdin to the page")
    sub.add_parser("keygen", help="create the paste keys in KEYS_DIR")
    args = p.parse_args()

    if args.do == "keygen":
        try:
            pastes.generate(config.KEYS_DIR)
        except OSError as e:
            sys.exit(f"wormhole: no keys written: {e}")
        print(f"wrote {pastes.EXCHANGE_KEY} and {pastes.STORAGE_KEY}")
        return

    store = Store(config.DROP_DIR, open_db(config.DATA_DIR))
    try:
        box = pastes.Pastes(store, pastes.Keys.load(config.KEYS_DIR))
    except pastes.KeysMissing as e:
        if args.do != "list":
            sys.exit(f"wormhole: pasting is off: {e}")
        box = None
    if args.do == "list":
        show(store, box)
        return
    assert box is not None
    try:
        if args.do == "read":
            text = box.text(find(store, args.id))
            sys.stdout.write(text or "")
        else:
            id = uuid.uuid4().hex
            box.add(id, BLUESHIFT, sys.stdin.buffer.read(config.MAX_PASTE + 2).decode().removesuffix("\n"))
            print(id[:8])
    except UnicodeDecodeError:
        sys.exit("wormhole: that isn't UTF-8 text; put it in the folder as a file instead")
    except pastes.Rejected as e:
        sys.exit(f"wormhole: {e}")


if __name__ == "__main__":
    main()
