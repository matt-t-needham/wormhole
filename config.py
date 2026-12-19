import os
from pathlib import Path

# The one folder files travel through, shared with the host.
DROP_DIR = Path(os.environ.get("DROP_DIR", "/drop"))
# The index holds file names, so it lives outside the apps tree (not in logs/).
DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
# Paste keys, mounted read-only. Made once with `python cli.py keygen`.
KEYS_DIR = Path(os.environ.get("KEYS_DIR", "/keys"))
LOG_DIR = Path(os.environ.get("LOG_DIR", "/app/logs"))

TTL = 48 * 3600
# An upload nobody has continued for this long is dropped.
UPLOAD_TTL = 24 * 3600
# A host file is listed once it has stopped changing for this long.
SETTLE = 2
SCAN_EVERY = 10

# Cloudflare refuses request bodies over 100 MB; small pieces also lose less
# when a connection drops.
CHUNK = 8 * 1024 * 1024
MIN_FREE = 20 * 10**9
MAX_PASTE = 1024 * 1024

# Cloudflare Access in front; the app checks the JWT itself. Unset ACCESS_AUD
# fails closed: every request is refused.
ACCESS_TEAM_DOMAIN = os.environ.get("ACCESS_TEAM_DOMAIN", "bixcomputer.cloudflareaccess.com")
ACCESS_AUD = os.environ.get("ACCESS_AUD", "")
# Local testing only (the port is on 127.0.0.1). Logged as a WARNING at startup.
ACCESS_DEV_BYPASS = os.environ.get("ACCESS_DEV_BYPASS", "") == "1"

# The page's own origin. State-changing requests from anywhere else are refused
# (CSRF: sibling *.bix.computer sites are same-site and carry the Access cookie).
PUBLIC_ORIGIN = os.environ.get("PUBLIC_ORIGIN", "https://wormhole.bix.computer")
