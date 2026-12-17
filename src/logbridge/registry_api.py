"""Read-only, local HTTP inspection of the inactive parser archive."""

from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Query
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from logbridge.registry_storage import (
    export_registered,
    inspect_registered,
    list_registered,
    verify_registered,
)


class _Page(BaseModel):
    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=10, ge=1, le=50)
    offset: int = Field(default=0, ge=0, le=2**63 - 1)
    parser_id: str | None = Field(default=None, max_length=64)


def registry_routes(database: Path) -> APIRouter:
    """Inspect only the server-selected database."""
    router = APIRouter(prefix="/api/v1/registry", tags=["registry"])

    @router.get("")
    def listing(query: Annotated[_Page, Query()]) -> dict:
        return list_registered(database, query.limit, query.offset, query.parser_id)

    @router.get("/{parser_id}/{version}")
    def detail(parser_id: str, version: str) -> dict:
        return inspect_registered(database, parser_id, version)

    @router.get("/{parser_id}/{version}/verify")
    def verify(parser_id: str, version: str) -> dict:
        return verify_registered(database, parser_id, version)

    @router.get("/{parser_id}/{version}/export")
    def export(parser_id: str, version: str) -> Response:
        payload = export_registered(database, parser_id, version)
        return Response(
            payload,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="{parser_id}-{version}.json"'
            },
        )

    return router
