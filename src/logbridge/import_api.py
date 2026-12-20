"""Loopback HTTP transport for the bounded log import workflow."""

import asyncio
import json
import os
import re
import secrets
from typing import Annotated
from urllib.parse import unquote

from fastapi import APIRouter, Path, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from logbridge.imports import ImportFailure, ImportService

DEFAULT_UPLOAD_LIMIT = 10 * 1024 * 1024
_UPLOAD_LIMIT_ENV = "LOGBRIDGE_UPLOAD_LIMIT_BYTES"
_BODY_TIMEOUT = 30
_IMPORT_ID = Annotated[str, Path(min_length=1, max_length=128)]
_NO_STORE = {"Cache-Control": "no-store", "Cross-Origin-Resource-Policy": "same-origin"}


def upload_limit_from_environment() -> int:
    """Resolve the byte limit once at server startup."""
    value = os.environ.get(_UPLOAD_LIMIT_ENV, str(DEFAULT_UPLOAD_LIMIT))
    if (
        not re.fullmatch(r"[0-9]{1,10}", value)
        or not 1 <= int(value) <= DEFAULT_UPLOAD_LIMIT
    ):
        raise ValueError(
            f"{_UPLOAD_LIMIT_ENV} must be between 1 and {DEFAULT_UPLOAD_LIMIT}"
        )
    return int(value)


def unique_keys(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate property.")
    return obj


def _single_header(request: Request, name: str) -> str:
    values = request.headers.getlist(name)
    return values[0] if len(values) == 1 else ""


def _validate_mutation(
    request: Request, token: str, *, operation: str = "Import"
) -> None:
    origin = _single_header(request, "origin")
    expected = f"{request.url.scheme}://{request.headers['host']}"
    site = request.headers.getlist("sec-fetch-site")
    if origin != expected or (site and site != ["same-origin"]):
        raise ImportFailure(
            403, "invalid_origin", f"{operation} requests require the same origin."
        )
    supplied = _single_header(request, "x-logbridge-csrf")
    if not secrets.compare_digest(supplied.encode("utf-8"), token.encode("ascii")):
        raise ImportFailure(
            403, "invalid_csrf", f"{operation} CSRF token is missing or invalid."
        )


def _no_query(request: Request) -> None:
    if request.query_params:
        raise ImportFailure(422, "invalid_parameters", "Unexpected query parameters.")


def _filename(request: Request) -> str:
    value = _single_header(request, "x-logbridge-filename")
    if (
        len(value) > 3060
        or re.search(r"%(?![0-9a-fA-F]{2})", value)
        or not value.isascii()
    ):
        raise ImportFailure(400, "invalid_filename", "Supply a valid upload filename.")
    try:
        name = unquote(value, errors="strict")
    except UnicodeError:
        name = ""
    if not name.strip() or len(name) > 255 or not name.isprintable():
        raise ImportFailure(400, "invalid_filename", "Supply a valid upload filename.")
    return name


def _media_type(request: Request) -> str:
    value = _single_header(request, "content-type").lower()
    kind, _, parameter = value.partition(";")
    encoding = request.headers.getlist("content-encoding")
    if (parameter and parameter.strip() != "charset=utf-8") or (
        encoding and [item.lower() for item in encoding] != ["identity"]
    ):
        raise ImportFailure(
            415, "unsupported_media_type", "Use an uncompressed UTF-8 request body."
        )
    return kind.strip()


async def _read_body(request: Request, limit: int) -> bytes:
    lengths = request.headers.getlist("content-length")
    if lengths:
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,20}", lengths[0]):
            raise ImportFailure(400, "invalid_length", "Invalid request body length.")
        if int(lengths[0]) > limit:
            raise ImportFailure(
                413, "upload_too_large", "Request body exceeds the byte limit."
            )
    body = bytearray()
    try:
        async with asyncio.timeout(_BODY_TIMEOUT):
            async for chunk in request.stream():
                if len(body) + len(chunk) > limit:
                    raise ImportFailure(
                        413, "upload_too_large", "Request body exceeds the byte limit."
                    )
                body.extend(chunk)
    except TimeoutError as error:
        raise ImportFailure(
            408, "upload_timeout", "The request body took too long to arrive."
        ) from error
    except ClientDisconnect as error:
        raise ImportFailure(
            400, "incomplete_upload", "The upload was interrupted."
        ) from error
    if lengths and int(lengths[0]) != len(body):
        raise ImportFailure(400, "invalid_length", "Invalid request body length.")
    return bytes(body)


def import_routes(service: ImportService, upload_limit: int, token: str) -> APIRouter:
    """Build app-scoped routes with a same-origin CSRF token."""
    router = APIRouter(prefix="/api/v1/imports", tags=["imports"])

    @router.get("/csrf")
    def csrf() -> JSONResponse:
        return JSONResponse({"token": token}, headers=_NO_STORE)

    @router.post(
        "/preview",
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/octet-stream": {
                        "schema": {"type": "string", "format": "binary"}
                    }
                },
            }
        },
    )
    async def preview(request: Request, parser: str = "auto") -> JSONResponse:
        _validate_mutation(request, token)
        if request.query_params.keys() - {"parser"}:
            raise ImportFailure(
                422, "invalid_parameters", "Unexpected query parameters."
            )
        if _media_type(request) not in {"text/plain", "application/octet-stream"}:
            raise ImportFailure(
                415, "unsupported_media_type", "Upload a UTF-8 text log file."
            )
        filename = _filename(request)
        with service.upload_slot():
            body = await _read_body(request, upload_limit)
            result = await run_in_threadpool(service.preview, body, filename, parser)
        return JSONResponse(result, headers=_NO_STORE)

    @router.post("/{import_id}/commit")
    async def commit(request: Request, import_id: _IMPORT_ID) -> JSONResponse:
        _validate_mutation(request, token)
        _no_query(request)
        if _media_type(request) != "application/json":
            raise ImportFailure(
                415, "unsupported_media_type", "Commit requires a JSON request body."
            )
        body = await _read_body(request, 1024)
        try:
            options = json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
        except (UnicodeError, ValueError, RecursionError):
            options = None
        if (
            not isinstance(options, dict)
            or options.keys() - {"allow_duplicate"}
            or (type(options.get("allow_duplicate", False)) is not bool)
        ):
            raise ImportFailure(
                422, "invalid_parameters", "Invalid import confirmation options."
            )
        result = await run_in_threadpool(
            service.commit,
            import_id,
            allow_duplicate=options.get("allow_duplicate", False),
        )
        return JSONResponse(result, headers=_NO_STORE)

    @router.delete("/{import_id}", status_code=204, response_class=Response)
    async def cancel(request: Request, import_id: _IMPORT_ID) -> Response:
        _validate_mutation(request, token)
        _no_query(request)
        await _read_body(request, 0)
        await run_in_threadpool(service.cancel, import_id)
        return Response(status_code=204, headers=_NO_STORE)

    return router
