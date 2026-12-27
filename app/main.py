from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile, WebSocket
from pathlib import Path

from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.limits import DailyBudget, SlidingWindowLimiter
from app.api.uploads import sniff_image_mime
from app.config import Settings
from app.live import run_session
from app.llm import LLMClient, LLMError
from app.models import Verdict
from app.pipeline.analyze import Tools, analyze
from app.pipeline.extractor import ExtractionError

log = logging.getLogger("tripwire.api")

STATIC_DIR = Path(__file__).parent / "static"

SECURITY_HEADERS = {
    # no inline scripts or styles, nothing loaded from other sites; the page only talks to its own server
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; "
                               "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",  # results can contain the user's private message
}


def client_address(headers, peer: str | None, trust_proxy: bool) -> str:
    """Who is calling, for rate limits. Behind a host's proxy the TCP peer is the proxy, so read the forwarded address.

    Cloudflare (which fronts most hosts) overwrites CF-Connecting-IP, so a visitor cannot forge it. Failing that,
    the left-most X-Forwarded-For entry is the visitor and the proxies append theirs after it.
    """
    if trust_proxy:
        cf = headers.get("cf-connecting-ip", "").strip()
        if cf:
            return cf
        fwd = headers.get("x-forwarded-for", "")
        if fwd.strip():
            return fwd.split(",")[0].strip()
    return peer or "unknown"


def create_app(
    *,
    settings: Settings | None = None,
    llm: LLMClient | None = None,
    tools: Tools | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.llm = llm or LLMClient(settings)
        yield
        if llm is None:
            await app.state.llm.aclose()

    app = FastAPI(title="Tripwire", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    limiter = SlidingWindowLimiter(settings.rate_per_minute)
    budget = DailyBudget(settings.daily_cap)
    slots = asyncio.Semaphore(settings.max_concurrent)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        host = request.headers.get("host", "")
        ws_host = host if all(c.isalnum() or c in ".-:[]" for c in host) else ""
        for k, v in SECURITY_HEADERS.items():
            if k == "Content-Security-Policy" and ws_host:
                v = v.replace("connect-src 'self';", f"connect-src 'self' ws://{ws_host} wss://{ws_host};")  # the live call socket, same host only
            response.headers.setdefault(k, v)
        return response

    def client_key(request: Request) -> str:
        return client_address(request.headers, request.client.host if request.client else None, settings.trust_proxy)

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html")

    @app.get("/live", include_in_schema=False)
    async def live_page() -> FileResponse:
        return FileResponse(STATIC_DIR / "live.html", media_type="text/html")

    live_clients: set[str] = set()

    @app.websocket("/ws/live")
    async def live_socket(ws: WebSocket) -> None:
        """Real-time call analysis. Receives transcript text only; see app/live.py."""
        origin = ws.headers.get("origin")
        host = ws.headers.get("host", "")
        if origin and origin.split("://", 1)[-1] != host:
            await ws.close(code=1008)  # a page on another site may not open this socket
            return
        key = client_address(ws.headers, ws.client.host if ws.client else None, settings.trust_proxy)
        if key in live_clients or len(live_clients) >= settings.max_live_sessions:
            await ws.close(code=1013)  # one live session per person, and a cap overall
            return
        if not limiter.allow(key) or not budget.take():
            await ws.close(code=1013)
            return
        live_clients.add(key)
        await ws.accept()
        try:
            await run_session(ws, ws.app.state.llm)
        finally:
            live_clients.discard(key)
            try:
                await ws.close()
            except RuntimeError:
                pass

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(status_code=204)  # no icon on purpose; avoids a 404 in every browser log

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    async def prepare(request: Request, text: str | None, image: UploadFile | None) -> tuple[str | None, bytes | None, str]:
        """Check the input and take a rate-limit and daily-budget slot. Raises HTTPException before any work starts."""
        text = (text or "").strip()
        has_image = image is not None and bool(image.filename)
        if not text and not has_image:
            raise HTTPException(422, "Paste the message text or upload a screenshot.")
        if text and has_image:
            raise HTTPException(422, "Send either text or a screenshot, not both.")
        if len(text) > settings.max_text_chars:
            raise HTTPException(413, f"The message is too long (limit {settings.max_text_chars} characters).")

        image_bytes: bytes | None = None
        mime = "image/png"
        if has_image:
            image_bytes = await image.read(settings.max_upload_bytes + 1)
            if len(image_bytes) > settings.max_upload_bytes:
                raise HTTPException(413, "The screenshot is too large (limit 5 MB).")
            sniffed = sniff_image_mime(image_bytes)
            if sniffed is None:
                raise HTTPException(415, "Upload a PNG, JPEG or WebP screenshot.")
            mime = sniffed

        key = client_key(request)
        if not limiter.allow(key):
            raise HTTPException(429, "Too many checks in a short time. Please wait a minute.", headers={"Retry-After": str(limiter.retry_after(key))})
        if not budget.take():
            raise HTTPException(503, "Tripwire has reached its free daily limit. Please try again tomorrow.")
        return (text or None), image_bytes, mime

    def failure(exc: BaseException) -> tuple[int, str]:
        """Map an analysis failure to a status and a message that leaks nothing."""
        if isinstance(exc, ExtractionError):
            return 422, str(exc)
        if isinstance(exc, (LLMError, asyncio.TimeoutError)):
            log.warning("analysis unavailable: %s", type(exc).__name__)
            return 503, "The analysis service is busy. Please try again in a minute."
        log.error("unexpected analysis failure: %s", type(exc).__name__)  # never the message content
        return 500, "Something went wrong while checking this message."

    async def run_analysis(request: Request, prep: tuple[str | None, bytes | None, str], on_event=None) -> Verdict:
        text, image_bytes, mime = prep
        async with slots:
            return await asyncio.wait_for(
                analyze(request.app.state.llm, text=text, image=image_bytes, image_mime=mime, tools=tools, on_event=on_event),
                timeout=settings.analysis_timeout_s,
            )

    @app.post("/api/analyze", response_model=Verdict)
    async def analyze_endpoint(request: Request, text: str | None = Form(default=None), image: UploadFile | None = File(default=None)):
        prep = await prepare(request, text, image)
        started = time.monotonic()
        try:
            verdict = await run_analysis(request, prep)
        except Exception as exc:  # noqa: BLE001
            budget.refund()
            status, message = failure(exc)
            raise HTTPException(status, message) from exc
        log.info("analyzed verdict=%s score=%s kind=%s ms=%d", verdict.verdict, verdict.score, "image" if prep[1] else "text", (time.monotonic() - started) * 1000)
        return verdict

    @app.post("/api/analyze/stream")
    async def analyze_stream(request: Request, text: str | None = Form(default=None), image: UploadFile | None = File(default=None)):
        """Same as /api/analyze, but sends one JSON object per line as each check finishes, ending with the result."""
        prep = await prepare(request, text, image)  # input and limit errors are normal HTTP errors
        queue: asyncio.Queue[dict | None] = asyncio.Queue()

        async def work() -> None:
            started = time.monotonic()
            try:
                verdict = await run_analysis(request, prep, on_event=queue.put)
                await queue.put({"type": "result", "verdict": verdict.model_dump(mode="json")})
                log.info("streamed verdict=%s score=%s kind=%s ms=%d", verdict.verdict, verdict.score, "image" if prep[1] else "text", (time.monotonic() - started) * 1000)
            except asyncio.CancelledError:  # the visitor closed the page
                budget.refund()
                raise
            except Exception as exc:  # noqa: BLE001
                budget.refund()
                status, message = failure(exc)
                await queue.put({"type": "error", "status": status, "message": message})
            finally:
                await queue.put(None)

        task = asyncio.create_task(work())

        async def lines():
            try:
                while (item := await queue.get()) is not None:
                    yield json.dumps(item, ensure_ascii=False) + "\n"
            finally:
                task.cancel()

        return StreamingResponse(lines(), media_type="application/x-ndjson", headers={"X-Accel-Buffering": "no"})

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    return app


app = create_app()
