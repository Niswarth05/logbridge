"""Local, protected review and confirmation of server-held reprocessing results."""

import json
from typing import Annotated

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from logbridge.import_api import (
    _media_type,
    _read_body,
    _validate_mutation,
    unique_keys,
)
from logbridge.registry_state import RegistryError
from logbridge.reprocessing import ReprocessingService
from logbridge.reprocessing_storage import batch_detail, list_batches
from logbridge.unknown_storage import MAX_SAMPLES_PER_GROUP

_Identifier = Annotated[
    str, Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9._-]+$")
]


class _History(BaseModel):
    model_config = ConfigDict(extra="forbid")
    group_id: _Identifier | None = None
    limit: int = Field(default=20, ge=1, le=50)
    offset: int = Field(default=0, ge=0, lt=2**63)


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class _Selection(_Body):
    group_id: _Identifier
    parser_id: _Identifier
    sample_ids: list[_Identifier] | None = Field(
        default=None, min_length=1, max_length=MAX_SAMPLES_PER_GROUP
    )
    sample_revision: _Identifier | None = None
    parser_version: str | None = Field(default=None, min_length=1, max_length=64)
    registry_revision: int | None = Field(default=None, ge=0, lt=2**63)


class _Inspection(_Body):
    sample_id: _Identifier


class _Confirmation(_Body):
    confirmed: bool
    allow_repeat: bool = False


def reprocessing_routes(
    service: ReprocessingService, token: str, upload_limit: int
) -> APIRouter:
    """Accept selections and confirmations only, never client events or evidence."""
    router = APIRouter(prefix="/api/v1/reprocessing", tags=["reprocessing"])

    async def fields(request: Request, schema: type[_Body]) -> dict:
        _validate_mutation(request, token, operation="Historical reprocessing")
        if _media_type(request) != "application/json":
            raise RegistryError("unsupported_media_type", "Send a JSON request.", 415)
        body = await _read_body(request, min(upload_limit, 4096))
        try:
            if request.query_params:
                raise ValueError
            return schema.model_validate(
                json.loads(body.decode(), object_pairs_hook=unique_keys)
            ).model_dump()
        except (ValueError, RecursionError):
            raise RegistryError(
                "invalid_request", "Check the selection and confirmation fields.", 422
            ) from None

    @router.get("")
    def history(query: Annotated[_History, Query()]) -> dict:
        return list_batches(service.path, **query.model_dump())

    @router.get("/{batch_id}")
    def detail(batch_id: _Identifier) -> dict:
        return batch_detail(service.path, batch_id)

    @router.post("/preview")
    async def preview(request: Request) -> dict:
        return await run_in_threadpool(
            service.preview, **await fields(request, _Selection)
        )

    @router.post("/{batch_id}/inspect")
    async def inspect(batch_id: _Identifier, request: Request) -> dict:
        return await run_in_threadpool(
            service.inspect, batch_id, **await fields(request, _Inspection)
        )

    @router.post("/{batch_id}/confirm")
    async def confirm(batch_id: _Identifier, request: Request) -> dict:
        return await run_in_threadpool(
            service.confirm, batch_id, **await fields(request, _Confirmation)
        )

    return router
