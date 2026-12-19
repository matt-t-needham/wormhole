# wormhole

Wormhole (wormhole.bix.computer, port 3021): moves files and text between any
browser and the HTPC. **Redshift** = away from the person, to the HTPC;
**Blueshift** = toward the person, from the HTPC. One host folder holds both.

## Commands

- Tests: `docker build --target test .` (the final image is gated on them).
- Deploy: `docker compose build wormhole && docker compose up -d wormhole` from `bix-infra/`.
- Host side: `./wormhole list | read <id> | text [words]` (text also from stdin).
  It runs `cli.py` in the container `apps-wormhole-1` (`WORMHOLE_CONTAINER` overrides).
- Keys, once; refuses to replace existing ones:
  `docker run --rm --network none --user 1000:1000 -v ~/.config/bix/wormhole:/keys <image> python cli.py keygen`

## Modules

| File | Does |
|------|------|
| `store.py` | The folder and its SQLite index: `scan()` (which side, when it arrived, renames, replacements), `expire()`, `open()` |
| `uploads.py` | Resumable uploads: `begin` → `claim`/`write` per piece → `_finish` (link into place under a free name) |
| `downloads.py` | Range parsing, file streaming, folder → streamed zip |
| `names.py` | Cleaning names, " (2)", `Content-Disposition` |
| `pastes.py` | Paste encryption (scheme in its docstring), keys, the pastes table |
| `web.py` | Routes, security headers, the sweep loop, name-free error logging (`Outer`) |
| `cli.py` | Host commands and `keygen` |
| `auth.py` | Access JWT + origin check; unlike fetch, a missing `Origin` is refused |
| `static/` | `index.html`, `style.css`, `app.js` (page), `crypto.js` (browser half of `pastes.py`) |

## Invariants

- **Arrival time is ours, never the mtime:** upload time, or first seen in the
  folder. An entry is recognised by inode + size + mtime (a folder: by everything
  in it). Same content under a new name keeps its id, side and clock. Any change
  makes a new entry with a new clock, on the Blueshift side, because the host wrote
  it. Even `touch` counts.
- Delete only right after a scan under the same lock. A file still being written
  keeps changing, so its clock keeps restarting; it is listed after `SETTLE` quiet seconds.
- Reach the folder only through `Store.root()` with `O_NOFOLLOW`. Symlinks at the top
  level are ignored, never deleted; inside a folder they are left out of the zip.
- `link()` + `unlink()` puts an upload in place because, unlike `rename()`, it refuses
  an existing name. The temp file's size is the resume offset; nothing else stores it.
- One uvicorn worker: the index lock and upload writers live in the process.
- File names and pasted text never reach a log, stdout included. An `OSError` carries the
  name, so log `reason(e)`, never `e` or a traceback.
- Paste text, its kind and its host never leave encryption except in page memory, in this
  process, and in the CLI's output. `pastes.py`, `static/crypto.js` and the `Page` class in
  `tests/test_pastes.py` must agree; a format change bumps `VERSION`.
- No inline script or style: the CSP blocks both.

## Gotchas

- Files are **not** encrypted beyond TLS; only pastes are. The paste scheme keeps
  text from whoever only records traffic. It can't help if the page's own code is
  altered on the way.
- Losing or replacing `storage.key` makes stored pastes unreadable (they show as such)
  until they expire. Without keys the app logs an ERROR at start and runs files only.
- Unfinished uploads are hidden `.wormhole-<id>.part` files in the folder, resumed by
  name + size + modified time, dropped after 24 h untouched.
- Host `*.part`, `*.crdownload`, `*.tmp` and the like aren't listed, but do expire.
- A host file shows up after up to about 6 s (settle time + poll).
- Every poll walks the shared folders in full; a folder with very many files makes it slow.
- Uploads are refused when free space would fall under 20 GB.

## Deployment

Port 3021; Cloudflare Access + in-app JWT check (`ACCESS_AUD` unset refuses everything).
uid 1000, read-only root, `/tmp` tmpfs, 512 MB. Needs egress for Access's signing keys.

| Mount | Host | Note |
|-------|------|------|
| `/drop` | `~/Downloads/wormhole` | `create_host_path: false` |
| `/app/data` | `~/wormhole/data` | outside the apps tree: the index holds file names |
| `/keys:ro` | `~/.config/bix/wormhole` | `exchange.pem`, `storage.key`, both 0600 |
| `/app/logs` | `bix-infra/logs/wormhole` | `app.log` |
