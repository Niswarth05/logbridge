"""Local HTTP views of collector health and observed peer provenance."""

import json
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from fastapi import Path as PathParameter
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from logbridge.collection_queries import (
    collection_stats,
    get_source,
    list_diagnostics,
    list_sessions,
    list_sources,
    set_source_label,
)
from logbridge.import_api import (
    _media_type,
    _no_query,
    _read_body,
    _validate_mutation,
    unique_keys,
)
from logbridge.imports import ImportFailure

_Transport = Literal["udp", "tcp"]
_ObservedIP = Annotated[str, PathParameter(min_length=1, max_length=128)]


class _Page(BaseModel):
    model_config = ConfigDict(extra="forbid")

    limit: int = Field(default=100, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=2**63 - 1)


def _page_payload(
    key: str, result: tuple[list[dict], int], page: _Page
) -> dict[str, object]:
    rows, total = result
    return {key: rows, "total": total, **page.model_dump()}


def _observed_address(raw: str) -> str:
    try:
        return str(ip_address(raw))
    except ValueError as error:
        raise ImportFailure(
            422, "invalid_parameters", "Invalid observed IP address."
        ) from error


def _unknown_source() -> ImportFailure:
    return ImportFailure(404, "source_not_found", "Observed source not found.")


def collection_routes(database: Path, mutation_token: str) -> APIRouter:
    """Expose read-only monitoring and a protected source-label update."""
    router = APIRouter(prefix="/api/v1", tags=["collection"])

    @router.get("/sources")
    def sources(page: Annotated[_Page, Query()]) -> dict[str, object]:
        return _page_payload(
            "sources", list_sources(database, page.limit, page.offset), page
        )

    @router.get("/sources/{transport}/{observed_ip}")
    def source_detail(
        transport: _Transport, observed_ip: _ObservedIP, page: Annotated[_Page, Query()]
    ) -> dict[str, object]:
        address = _observed_address(observed_ip)
        result = get_source(
            database, transport, address, limit=page.limit, offset=page.offset
        )
        if result is None:
            raise _unknown_source()
        return result

    @router.patch(
        "/sources/{transport}/{observed_ip}", status_code=204, response_class=Response
    )
    async def label_source(
        request: Request, transport: _Transport, observed_ip: _ObservedIP
    ) -> Response:
        _validate_mutation(request, mutation_token, operation="Source label")
        _no_query(request)
        address = _observed_address(observed_ip)
        if _media_type(request) != "application/json":
            raise ImportFailure(
                415, "unsupported_media_type", "Send a JSON source label."
            )
        body = await _read_body(request, 2048)
        try:
            value = json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
        except (UnicodeError, ValueError, RecursionError):
            value = None
        if not isinstance(value, dict) or value.keys() != {"label"}:
            raise ImportFailure(
                422, "invalid_parameters", "Supply a label string or null."
            )
        label = value["label"]
        if label is not None and (
            not isinstance(label, str)
            or len(label) > 120
            or not label.isprintable()
            or not label.strip()
        ):
            raise ImportFailure(
                422, "invalid_parameters", "Use 1 to 120 printable characters or null."
            )
        saved = await run_in_threadpool(
            set_source_label, database, transport, address, label
        )
        if not saved:
            raise _unknown_source()
        return Response(status_code=204)

    @router.get("/collections/sessions")
    def sessions(page: Annotated[_Page, Query()]) -> dict[str, object]:
        return _page_payload(
            "sessions", list_sessions(database, page.limit, page.offset), page
        )

    @router.get("/collections/stats")
    def stats() -> dict[str, object]:
        return collection_stats(database)

    @router.get("/collections/diagnostics")
    def diagnostics(page: Annotated[_Page, Query()]) -> dict[str, object]:
        return _page_payload(
            "diagnostics", list_diagnostics(database, page.limit, page.offset), page
        )

    return router
