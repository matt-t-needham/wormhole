"""wormhole — move files and text between a browser and the HTPC."""
import asyncio
import logging
import time
import traceback
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from logging.handlers import RotatingFileHandler
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, ValidationError
from starlette.datastructures import MutableHeaders
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

import auth
import config
import downloads
import names
import pastes
from store import REDSHIFT, Changed, Store, open_db, reason
from uploads import NoRoom, NotFound, Superseded, TooMuch, Uploads, WrongOffset

log = logging.getLogger("wormhole")
STATIC = Path(__file__).parent / "static"
ASSETS = {"app.js": "text/javascript", "crypto.js": "text/javascript", "style.css": "text/css"}
WRITE_SIZE = 1024 * 1024

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self' https://bix.computer; "
        "img-src 'self' https://bix.computer; connect-src 'self'; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


def setup_logging() -> None:
    logging.Formatter.converter = time.gmtime
    fmt = logging.Formatter("%(asctime)s %(levelname)s wormhole %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    fh = RotatingFileHandler(config.LOG_DIR / "app.log", maxBytes=10_000_000, backupCount=3)
    fh.setFormatter(fmt)
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    root.addHandler(fh)
    root.addHandler(sh)


class Outer:
    """Security headers on every answer, and unexpected errors logged by type and
    place only: a traceback could carry a file name."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False

        async def send_on(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                for k, v in HEADERS.items():
                    headers.setdefault(k, v)
            await send(message)

        try:
            await self.app(scope, receive, send_on)
        except ClientDisconnect:
            log.info("client left during %s", scope["method"])
        except Exception as e:
            at = traceback.extract_tb(e.__traceback__)[-1]
            route = getattr(scope.get("route"), "path", "?")
            log.error("%s %s failed: %s at %s:%s", scope["method"], route, reason(e), Path(at.filename).name, at.lineno)
            # Once the answer has started, returning without its end makes
            # uvicorn drop the connection, so the browser sees a broken download.
            if not started:
                await JSONResponse({"detail": "Something went wrong."}, status_code=500)(scope, receive, send_on)


class NewUpload(BaseModel):
    name: str = Field(max_length=4096)
    size: int = Field(ge=0, lt=2**53)
    modified: int = Field(ge=-(2**53), lt=2**53)
    id: str | None = Field(None, pattern=r"^[0-9a-f]{32}$")


class NewPaste(BaseModel):
    v: int
    id: str = Field(pattern=r"^[0-9a-f]{32}$")
    key: str
    nonce: str
    sealed: str


class ReadPaste(BaseModel):
    v: int
    key: str


async def read_body[T: BaseModel](request: Request, model: type[T], limit: int) -> T:
    """The JSON body, never buffering more than `limit`. A bad one is refused
    without echoing it back."""
    body = bytearray()
    async for part in request.stream():
        body += part
        if len(body) > limit:
            raise HTTPException(413, "too large")
    try:
        return model.model_validate_json(bytes(body))
    except ValidationError:
        raise HTTPException(422, "bad request") from None


def create_app(store: Store, keys: pastes.Keys | None) -> FastAPI:
    uploads = Uploads(store)
    texts = pastes.Pastes(store, keys) if keys else None

    async def sweep() -> None:
        broken = ""
        while True:
            try:
                await asyncio.to_thread(store.tick)
                broken = ""
            except Exception as e:  # logged; the loop must survive to delete later
                if reason(e) != broken:
                    broken = reason(e)
                    log.error("sweep FAILED: %s", broken)
            await asyncio.sleep(config.SCAN_EVERY)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(sweep())
        yield
        task.cancel()

    app = FastAPI(title="wormhole", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(Outer)
    read = [Depends(auth.require_access)]
    control = [Depends(auth.require_control)]

    @app.get("/healthz")
    def healthz():
        if not store.drop.is_dir():
            log.error("health check FAILED: the drop folder is missing")
            raise HTTPException(503, "the drop folder is missing")
        return {"ok": True}

    @app.get("/", dependencies=read)
    def index():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})

    @app.get("/static/{name}", dependencies=read)
    def asset(name: str):
        if name not in ASSETS:
            raise HTTPException(404, "not found")
        return FileResponse(STATIC / name, media_type=ASSETS[name], headers={"Cache-Control": "no-cache"})

    # ── The lists ──────────────────────────────────────────────────────

    @app.get("/api/items", dependencies=read)
    def items():
        store.tick(max_age=1)
        return {
            "now": store.clock(), "ttl": config.TTL,
            "key": pastes.b64(keys.public) if keys else None, "max_paste": config.MAX_PASTE,
            "files": [{"id": e.id, "side": e.side, "size": e.size, "arrived": e.arrived,
                       "name": names.shown(e.name) + (".zip" if e.is_dir else "")} for e in store.entries()],
            "pastes": [{"id": i, "side": side, "arrived": at} for i, side, at in pastes.listing(store)],
        }

    @app.api_route("/files/{id}", methods=["GET", "HEAD"], dependencies=read)
    def download(id: str, request: Request):
        store.tick(max_age=1)
        e = store.entry(id)
        if not e:
            raise HTTPException(404, "This file is gone.")
        headers = {"Content-Disposition": names.disposition(names.shown(e.name) + (".zip" if e.is_dir else "")),
                   "Content-Security-Policy": "sandbox"}
        head = request.method == "HEAD"
        if e.is_dir:
            body = iter(()) if head else downloads.zip_stream(store, e)
            return StreamingResponse(body, media_type="application/octet-stream", headers=headers)
        try:
            f = store.open(e)
        except Changed:
            raise HTTPException(409, "This file has just changed. Reload the page.") from None
        # The id changes with the content, so it identifies these exact bytes.
        etag = f'"{e.id}"'
        headers |= {"Accept-Ranges": "bytes", "ETag": etag}
        start, end, status = 0, e.size, 200
        wanted = request.headers.get("range")
        if wanted and request.headers.get("if-range", etag) == etag:
            try:
                part = downloads.parse_range(wanted, e.size)
            except downloads.Unsatisfiable:
                f.close()
                return Response(status_code=416, headers={"Content-Range": f"bytes */{e.size}"})
            if part:
                (start, end), status = part, 206
                headers["Content-Range"] = f"bytes {start}-{end - 1}/{e.size}"
        headers["Content-Length"] = str(end - start)
        if head:
            f.close()
            return Response(status_code=status, media_type="application/octet-stream", headers=headers)
        return StreamingResponse(downloads.stream(f, start, end), status_code=status,
                                 media_type="application/octet-stream", headers=headers)

    # ── Uploads ────────────────────────────────────────────────────────

    def no_room() -> HTTPException:
        log.warning("upload refused: free space would fall under %d GB", config.MIN_FREE // 10**9)
        return HTTPException(507, "There isn't enough room on the HTPC.")

    @app.post("/api/uploads", dependencies=control)
    async def begin(request: Request):
        new = await read_body(request, NewUpload, 32 * 1024)
        try:
            p = await asyncio.to_thread(uploads.begin, new.name, new.size, new.modified, new.id)
        except NoRoom:
            raise no_room() from None
        return {"id": p.id, "offset": p.offset, "item": p.item, "chunk": config.CHUNK}

    @app.put("/api/uploads/{id}", dependencies=control)
    async def piece(id: str, offset: int, request: Request):
        try:
            length = int(request.headers.get("content-length", ""))
        except ValueError:
            raise HTTPException(411, "length required") from None
        if not 0 < length <= config.CHUNK:
            raise HTTPException(413, "piece too large")
        try:
            token, size = await asyncio.to_thread(uploads.claim, id, offset, length)
            at, held = offset, bytearray()

            async def flush() -> None:
                nonlocal at, held
                data, held = bytes(held), bytearray()
                await asyncio.to_thread(uploads.write, id, token, at, data)
                at += len(data)

            try:
                async for part in request.stream():
                    held += part
                    if len(held) >= WRITE_SIZE:
                        await flush()
            finally:
                # Also when the connection drops: what arrived needn't be sent again.
                if held:
                    await flush()
            item = await asyncio.to_thread(uploads.finish, id, token) if at == size else None
        except NotFound:
            raise HTTPException(404, "no such upload") from None
        except WrongOffset as e:
            return JSONResponse({"detail": "wrong offset", "offset": e.have}, status_code=409)
        except Superseded:
            raise HTTPException(409, "a newer request took over") from None
        except TooMuch:
            raise HTTPException(400, "more bytes than announced") from None
        except NoRoom:
            raise no_room() from None
        return {"offset": at, "item": item}

    # ── Pastes ─────────────────────────────────────────────────────────

    def need_texts() -> pastes.Pastes:
        if not texts:
            raise HTTPException(503, "Pasting isn't set up.")
        return texts

    @app.post("/api/pastes", dependencies=control)
    async def add_paste(request: Request):
        box = need_texts()
        new = await read_body(request, NewPaste, config.MAX_PASTE * 4 // 3 + 4096)

        def add() -> None:
            if new.v != pastes.VERSION:
                raise pastes.Rejected("unknown version")
            text = box.keys.open_from_page(new.id, pastes.unb64(new.key), pastes.unb64(new.nonce),
                                           pastes.unb64(new.sealed))
            box.add(new.id, REDSHIFT, text)

        try:
            await asyncio.to_thread(add)
        except pastes.Rejected as e:
            log.warning("paste refused: %s", e)
            raise HTTPException(400, "The text couldn't be read.") from None
        log.info("paste %s added", new.id)
        return {"id": new.id}

    @app.post("/api/pastes/{id}/read", dependencies=control)
    async def read_paste(id: str, request: Request):
        box = need_texts()
        ask = await read_body(request, ReadPaste, 4096)
        if ask.v != pastes.VERSION:
            raise HTTPException(400, "unknown version")
        try:
            page = pastes.unb64(ask.key)
            pastes.load_public(page)
        except pastes.Rejected:
            raise HTTPException(400, "bad key") from None
        try:
            text = await asyncio.to_thread(box.text, id)
        except pastes.Rejected as e:
            log.error("paste %s can't be read: %s", id, e)
            raise HTTPException(422, "This text can't be read.") from None
        if text is None:
            raise HTTPException(404, "gone")
        sender, nonce, sealed = await asyncio.to_thread(box.keys.seal_for_page, id, page, text)
        return {"v": pastes.VERSION, "key": pastes.b64(sender), "nonce": pastes.b64(nonce), "sealed": pastes.b64(sealed)}

    return app


def main_app() -> FastAPI:
    setup_logging()
    if config.ACCESS_DEV_BYPASS:
        log.warning("ACCESS_DEV_BYPASS is on: every request is treated as logged in")
    elif not config.ACCESS_AUD:
        log.warning("ACCESS_AUD is not set: every request is refused")
    try:
        keys = pastes.Keys.load(config.KEYS_DIR)
    except pastes.KeysMissing as e:
        keys = None
        log.error("pasting is off: %s (files still work)", e)
    return create_app(Store(config.DROP_DIR, open_db(config.DATA_DIR)), keys)
