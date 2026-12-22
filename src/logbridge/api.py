"""HTTP routes for the loopback LogBridge dashboard."""

import asyncio
import json
import re
import secrets
import sqlite3
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager, suppress
from importlib.metadata import version
from math import isfinite
from pathlib import Path
from typing import Annotated, Literal

from fastapi import FastAPI, Query, Request
from fastapi import Path as PathParameter
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException
from starlette.types import Scope

from logbridge.collection_api import collection_routes
from logbridge.collection_queries import event_transport_details
from logbridge.import_api import (
    DEFAULT_UPLOAD_LIMIT,
    import_routes,
    upload_limit_from_environment,
)
from logbridge.imports import ImportFailure, ImportService, load_import_provenance
from logbridge.parsers.registry import PARSERS
from logbridge.registry_api import registry_routes
from logbridge.registry_storage import RegistryError
from logbridge.reprocessing import ReprocessingService
from logbridge.reprocessing_api import reprocessing_routes
from logbridge.reprocessing_storage import provenance as reprocessing_provenance
from logbridge.search import EventQuery, search_page
from logbridge.statistics import event_statistics
from logbridge.storage import load_event, verify_event
from logbridge.unknown_api import unknown_routes
from logbridge.unknown_storage import SampleIntegrityError

_LOCAL_HOST = re.compile(r"(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?", re.I | re.ASCII)
_EVENT_ID = Annotated[str, PathParameter(min_length=1, max_length=128)]
_PACKAGE = Path(__file__).parent
_DASHBOARD_POLICY = (
    "default-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'; connect-src 'self'; "
    "script-src 'self'; style-src 'self'; frame-src 'none'"
)
_DOCS_POLICY = _DASHBOARD_POLICY + "; img-src 'self' data:"


_COMMON_HEADERS = {
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}
_DASHBOARD_FILES = frozenset(
    """
    activation.js app.js columns.js events.js imports.css imports.js investigate.js
    mapping-editor.js parser-draft.js registry.js reprocessing.js semantic-review.js sources.css
    sources.js studio-ui.js studio.css studio.js styles.css ui.js
""".split()
)
_DOCS_FILES = frozenset(
    """
    swagger-ui-bundle.js init.js swagger-ui.css favicon-32x32.png
    LICENSE NOTICE swagger-ui-bundle.js.LICENSE.txt VENDOR.md
""".split()
)


class _Assets(StaticFiles):
    """Only publish named distribution files, never arbitrary directory contents."""

    def __init__(self, directory: Path, public: frozenset[str]):
        super().__init__(directory=directory)
        self.public = public

    async def get_response(self, path: str, scope: Scope) -> Response:
        if path not in self.public or (Path(self.directory) / path).is_symlink():
            raise HTTPException(status_code=404)
        return await super().get_response(path, scope)


def _local_host(hosts: list[str]) -> bool:
    if len(hosts) != 1 or not _LOCAL_HOST.fullmatch(hosts[0]):
        return False
    port = hosts[0].partition(":")[2]
    return not port or 1 <= int(port) <= 65535


class _SearchParameters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parser: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    event_type: str | None = None
    category: str | None = None
    protocol: str | None = None
    outcome: str | None = None
    http_status: int | None = Field(default=None, ge=100, le=599)
    action: str | None = None
    has_warnings: bool | None = None
    reprocessing_batch: str | None = Field(default=None, min_length=1, max_length=128)
    import_id: str | None = Field(default=None, min_length=1, max_length=128)
    collection_session: str | None = Field(default=None, min_length=1, max_length=128)
    observed_ip: str | None = Field(default=None, max_length=128)
    transport: Literal["udp", "tcp"] | None = None
    since: str | None = None
    until: str | None = None
    limit: int = Field(default=100, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=2**63 - 1)


class _EventPage(BaseModel):
    events: list[dict[str, object]]
    total: int
    limit: int
    offset: int


class _Verification(BaseModel):
    event_id: str
    status: Literal["verified", "mismatch", "missing_digest"]


def _error(
    status: int, code: str, message: str, *, headers: Mapping[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        content={"error": {"code": code, "message": message}},
        headers=headers,
    )


def _missing_event() -> JSONResponse:
    return _error(404, "event_not_found", "Event not found.")


def _decode_event(payload: str) -> dict[str, object]:
    event = json.loads(payload)
    if not isinstance(event, dict):
        raise ValueError("Stored event must be an object")
    return event


def create_app(
    database_path: Path, *, upload_limit: int | None = None, preview_ttl: float = 600
) -> FastAPI:
    """Create a local API bound to a database chosen at startup."""
    database = Path(database_path).absolute()
    app_version = version("logbridge")
    limit = upload_limit_from_environment() if upload_limit is None else upload_limit
    if type(limit) is not int or not 1 <= limit <= DEFAULT_UPLOAD_LIMIT:
        raise ValueError(
            f"Upload limit must be between 1 and {DEFAULT_UPLOAD_LIMIT} bytes."
        )
    if not isfinite(preview_ttl) or preview_ttl <= 0:
        raise ValueError("Preview lifetime must be finite and positive.")
    reprocessing = ReprocessingService(database, ttl_seconds=preview_ttl)
    service = ImportService(database, ttl_seconds=preview_ttl)
    mutation_token = secrets.token_urlsafe(32)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        async def prune_previews() -> None:
            while True:
                await asyncio.sleep(min(preview_ttl, 30))
                service.prune()
                reprocessing.prune()

        cleanup = asyncio.create_task(prune_previews())
        try:
            yield
        finally:
            cleanup.cancel()
            with suppress(asyncio.CancelledError):
                await cleanup

    app = FastAPI(
        title="LogBridge",
        version=app_version,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
    )
    app.mount(
        "/dashboard/static",
        _Assets(_PACKAGE / "dashboard", _DASHBOARD_FILES),
        name="dashboard",
    )
    app.mount(
        "/docs/static",
        _Assets(_PACKAGE / "swagger_ui", _DOCS_FILES),
        name="swagger_ui",
    )

    @app.middleware("http")
    async def local_requests(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        hosts = request.headers.getlist("host")
        path = request.scope["path"]
        sensitive = path.startswith("/api/") and path != "/api/v1/health"
        if not _local_host(hosts):
            response = _error(400, "invalid_host", "Only local hosts are allowed.")
        elif sensitive and (
            request.headers.getlist("origin")
            not in ([], [f"{request.url.scheme}://{hosts[0]}"])
            or request.headers.getlist("sec-fetch-site")
            not in ([], ["same-origin"], ["none"])
        ):
            response = _error(403, "invalid_origin", "Use the same local origin.")
        elif len(request.scope["query_string"]) > 8192:
            response = _error(414, "query_too_long", "Shorten the request query.")
        elif sensitive and len(request.query_params.multi_items()) != len(
            request.query_params
        ):
            response = _error(422, "invalid_parameters", "Repeated query parameter.")
        else:
            # Keep server exception logs free of traceback details and request data.
            try:
                response = await call_next(request)
            except Exception:
                response = _error(
                    500, "internal_error", "Unable to complete the request."
                )
        response.headers.update(_COMMON_HEADERS)
        response.headers["Content-Security-Policy"] = (
            _DOCS_POLICY if path == "/docs" else _DASHBOARD_POLICY
        )
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid_request(
        _request: Request, _error_detail: RequestValidationError
    ) -> JSONResponse:
        return _error(422, "invalid_parameters", "Invalid request parameters.")

    @app.exception_handler(RegistryError)
    @app.exception_handler(ImportFailure)
    async def import_error(
        _request: Request, error: ImportFailure | RegistryError
    ) -> JSONResponse:
        return _error(error.status, error.code, str(error))

    @app.exception_handler(HTTPException)
    async def http_error(_request: Request, error: HTTPException) -> JSONResponse:
        if error.status_code == 404:
            return _error(404, "not_found", "Route not found.")
        return _error(
            error.status_code, "http_error", "Request rejected.", headers=error.headers
        )

    @app.exception_handler(SampleIntegrityError)
    async def sample_error(
        _request: Request, _error_detail: SampleIntegrityError
    ) -> JSONResponse:
        return _error(
            409,
            "sample_integrity",
            "Retained sample integrity check failed. Check the database backup.",
        )

    @app.exception_handler(sqlite3.Error)
    @app.exception_handler(OSError)
    async def database_error(
        _request: Request, _error_detail: sqlite3.Error | OSError
    ) -> JSONResponse:
        return _error(503, "database_unavailable", "Event database unavailable.")

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": app_version}

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(_PACKAGE / "dashboard.html")

    @app.get("/docs", include_in_schema=False)
    def documentation() -> FileResponse:
        return FileResponse(_PACKAGE / "swagger_ui" / "index.html")

    @app.get("/redoc", include_in_schema=False)
    def legacy_documentation() -> RedirectResponse:
        return RedirectResponse("/docs")

    @app.get("/api/v1/stats")
    def stats() -> dict[str, object]:
        return event_statistics(database)

    @app.get("/api/v1/events", response_model=_EventPage)
    def events(
        parameters: Annotated[_SearchParameters, Query()],
    ) -> dict[str, object] | Response:
        try:
            query = EventQuery(**parameters.model_dump())
        except ValueError as error:
            return _error(422, "invalid_parameters", str(error))
        payloads, total = search_page(database, query)
        return {
            "events": [_decode_event(payload) for payload in payloads],
            "total": total,
            "limit": query.limit,
            "offset": query.offset,
        }

    @app.get("/api/v1/events/{event_id}", response_model=dict[str, object])
    def event_detail(event_id: _EVENT_ID) -> dict[str, object] | Response:
        payload = load_event(database, event_id)
        if payload is None:
            return _missing_event()
        event = _decode_event(payload)
        provenance = load_import_provenance(database, event_id)
        if provenance is not None:
            event["import_provenance"] = provenance
        historical = reprocessing_provenance(database, event_id)
        if historical is not None:
            event["reprocessing_provenance"] = historical
        transport = event_transport_details(database, event_id)
        if transport is not None:
            event["transport_provenance"] = transport
        return event

    @app.get("/api/v1/events/{event_id}/verify", response_model=_Verification)
    def event_verification(event_id: _EVENT_ID) -> dict[str, str] | Response:
        status = verify_event(database, event_id)
        return (
            _missing_event()
            if status is None
            else {"event_id": event_id, "status": status}
        )

    @app.get("/api/v1/parsers")
    def parsers() -> dict[str, list[dict[str, str]]]:
        return {
            "parsers": [
                {"parser_id": parser_id, "version": parser.version}
                for parser_id, parser in sorted(PARSERS.items())
            ]
        }

    app.include_router(import_routes(service, limit, mutation_token))
    app.include_router(collection_routes(database, mutation_token))
    app.include_router(reprocessing_routes(reprocessing, mutation_token, limit))
    app.include_router(registry_routes(database, mutation_token, limit))
    app.include_router(unknown_routes(database, mutation_token, limit))
    return app
