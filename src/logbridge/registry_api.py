"""Read-only registry inspection and protected activation requests."""

import json
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from logbridge.activation import Change, transition
from logbridge.import_api import (
    _media_type,
    _read_body,
    _validate_mutation,
    unique_keys,
)
from logbridge.parsers.registry import PARSERS
from logbridge.registry_runtime import load_snapshot
from logbridge.registry_state import RegistryError, history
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


class _Listing(_Page):
    parser_id: str | None = Field(default=None, max_length=64)


class _Change(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    expected_revision: int = Field(ge=0, lt=2**63)
    definition_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    version: str = Field(min_length=1, max_length=64)
    request_id: str = Field(pattern="^[a-zA-Z0-9]{1,64}$")
    confirmed: bool


def registry_routes(database: Path, token: str, upload_limit: int) -> APIRouter:
    """Inspect only the server-selected database."""
    router = APIRouter(prefix="/api/v1/registry", tags=["registry"])

    @router.get("")
    def listing(query: Annotated[_Listing, Query()]) -> dict:
        return list_registered(database, query.limit, query.offset, query.parser_id)

    @router.get("/active")
    def active() -> dict:
        current = load_snapshot(database)
        return {
            "registry_revision": current.revision,
            "parsers": [
                {"parser_id": name, "version": factory().version}
                for name, factory in current.parsers.items()
                if name not in PARSERS
            ],
        }

    @router.get("/{parser_id}/history")
    def transitions(parser_id: str, query: Annotated[_Page, Query()]) -> dict:
        return history(database, parser_id, query.limit, query.offset)

    @router.post("/{parser_id}/{action}")
    async def update(
        parser_id: str,
        action: Literal["activate", "deactivate", "rollback"],
        request: Request,
    ) -> dict:
        _validate_mutation(request, token, operation="Registry change")
        if _media_type(request) != "application/json":
            raise RegistryError(
                "unsupported_media_type", "Send a JSON confirmation.", 415
            )
        body = await _read_body(request, min(upload_limit, 4096))
        try:
            if request.query_params or len(parser_id) > 64:
                raise ValueError
            fields = _Change.model_validate(
                json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
            )
        except (ValueError, RecursionError):
            raise RegistryError(
                "invalid_change",
                "Check the version, digest, revision and confirmation.",
                422,
            ) from None
        return await run_in_threadpool(
            transition, database, Change(parser_id, action, **fields.model_dump())
        )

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
