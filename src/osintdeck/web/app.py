"""FastAPI application: JSON API plus the single-page OSINTdeck portal."""

from __future__ import annotations

import logging
import re
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from osintdeck import __version__
from osintdeck.config import Settings, get_settings
from osintdeck.core.cache import TTLCache
from osintdeck.core.http import build_client
from osintdeck.core.models import ModuleInfo, ModuleResult
from osintdeck.core.ratelimit import RateLimiter
from osintdeck.core.registry import registry
from osintdeck.core.report import build_report, summarize, to_markdown
from osintdeck.core.runner import Runner
from osintdeck.core.validators import detect_type

STATIC_DIR = Path(__file__).parent / "static"
log = logging.getLogger("osintdeck.web")

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class RunRequest(BaseModel):
    module: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=1_000_000)


class ScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    modules: list[str] | None = Field(default=None, max_length=32)
    format: Literal["json", "md"] = "json"


class DetectRequest(BaseModel):
    target: str = Field(max_length=2048)


class DetectResponse(BaseModel):
    type: str
    modules: list[str]


def _safe_filename(name: str | None) -> str:
    name = Path(name or "upload.bin").name
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:120].lstrip(".")
    return name or "upload.bin"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        registry.discover()
        async with build_client(settings) as client:
            app.state.runner = Runner(
                settings, client, TTLCache(settings.cache_ttl, settings.cache_size)
            )
            yield

    app = FastAPI(
        title="OSINTdeck",
        version=__version__,
        description="Modular OSINT portal for defenders.",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    limiter = RateLimiter(settings.rate_limit_per_minute)

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        path = request.url.path
        if path.startswith("/api/") and path not in {"/api/health", "/api/modules"}:
            client_id = request.client.host if request.client else "unknown"
            if request.method == "POST" and not limiter.allow(client_id):
                return JSONResponse(
                    {"detail": "rate limit exceeded"},
                    status_code=429,
                    headers={"Retry-After": str(limiter.retry_after(client_id))},
                )
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            if path.startswith("/api/docs"):
                break  # Swagger UI loads its own inline assets
            response.headers.setdefault(header, value)
        return response

    def runner(request: Request) -> Runner:
        return request.app.state.runner

    @app.get("/api/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/modules", response_model=list[ModuleInfo])
    async def modules() -> list[ModuleInfo]:
        return [m.info(settings) for m in registry.all()]

    @app.post("/api/detect", response_model=DetectResponse)
    async def detect(body: DetectRequest, request: Request) -> DetectResponse:
        return DetectResponse(
            type=detect_type(body.target), modules=runner(request).modules_for(body.target)
        )

    @app.post("/api/run", response_model=ModuleResult)
    async def run_module(body: RunRequest, request: Request) -> ModuleResult:
        try:
            module = registry.get(body.module)
        except KeyError as exc:
            raise HTTPException(404, f"unknown module: {body.module}") from exc
        if module.name == "file-forensics":
            raise HTTPException(400, "use POST /api/file for file analysis")
        return await runner(request).run_one(body.module, body.target)

    @app.post("/api/scan", response_model=None)
    async def scan(body: ScanRequest, request: Request) -> Response | dict:
        names = body.modules or None
        if names and "file-forensics" in names:
            raise HTTPException(400, "use POST /api/file for file analysis")
        results = await runner(request).scan(body.target, names)
        if body.format == "md":
            return PlainTextResponse(to_markdown(body.target, results), media_type="text/markdown")
        return build_report(body.target, results)

    @app.post("/api/file")
    async def analyse_file(request: Request, file: UploadFile = File(...)) -> dict:
        limit = settings.max_upload_mb * 1024 * 1024
        name = _safe_filename(file.filename)
        with tempfile.TemporaryDirectory(prefix="osintdeck-") as tmp:
            path = Path(tmp) / name
            size = 0
            with path.open("wb") as handle:
                while chunk := await file.read(1024 * 1024):
                    size += len(chunk)
                    if size > limit:
                        raise HTTPException(413, f"file exceeds {settings.max_upload_mb} MB")
                    handle.write(chunk)
            result = await runner(request).run_one("file-forensics", str(path))
        result = result.model_copy(update={"target": name})
        return {"summary": summarize([result]), "results": [result.model_dump(mode="json")]}

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    return app
