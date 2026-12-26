from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from pathlib import Path

from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.limits import DailyBudget, SlidingWindowLimiter
from app.api.uploads import sniff_image_mime
from app.config import Settings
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
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        return response

    def client_key(request: Request) -> str:
        if settings.trust_proxy:
            fwd = request.headers.get("x-forwarded-for", "")
            if fwd:
                return fwd.split(",")[-1].strip()  # the address our own proxy saw, not one the client wrote
        return request.client.host if request.client else "unknown"

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(status_code=204)  # no icon on purpose; avoids a 404 in every browser log

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/analyze", response_model=Verdict)
    async def analyze_endpoint(
        request: Request,
        text: str | None = Form(default=None),
        image: UploadFile | None = File(default=None),
    ):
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

        started = time.monotonic()
        try:
            async with slots:
                verdict = await asyncio.wait_for(
                    analyze(request.app.state.llm, text=text or None, image=image_bytes, image_mime=mime, tools=tools),
                    timeout=settings.analysis_timeout_s,
                )
        except ExtractionError as exc:
            budget.refund()
            raise HTTPException(422, str(exc)) from exc
        except (LLMError, asyncio.TimeoutError) as exc:
            budget.refund()
            log.warning("analysis unavailable: %s", type(exc).__name__)
            raise HTTPException(503, "The analysis service is busy. Please try again in a minute.") from exc
        except Exception:  # noqa: BLE001
            budget.refund()
            log.exception("unexpected analysis failure")  # no message content is logged
            raise HTTPException(500, "Something went wrong while checking this message.")

        log.info("analyzed verdict=%s score=%s kind=%s ms=%d", verdict.verdict, verdict.score, "image" if image_bytes else "text", (time.monotonic() - started) * 1000)
        return verdict

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    return app


app = create_app()
