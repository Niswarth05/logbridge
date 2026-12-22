"""Discovery and explicit approval routes. Record text requires an explicit sample or preview request."""

import base64
import binascii
import json
from pathlib import Path
from typing import Annotated, TypeVar

from fastapi import APIRouter, Query, Request
from fastapi import Path as PathParameter
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from logbridge.expectations import MAX_BYTES
from logbridge.import_api import (
    _media_type,
    _read_body,
    _validate_mutation,
    unique_keys,
)
from logbridge.imports import ImportFailure
from logbridge.mapping_validation import Assignment, InvalidDraft, validate_mappings
from logbridge.parser_generation import GenerationError, ParserSettings, generate_parser
from logbridge.parsers.definition import MAX_FIELDS, DefinitionError
from logbridge.registration import RegistrationService, Review
from logbridge.tabular import PositionSchema
from logbridge.unknown_queries import (
    DiscoveryIndex,
    draft_snapshot,
    overview,
    retained_group,
    sample_page,
    structure,
    suggestions,
    variant_report,
)
from logbridge.unknown_storage import MAX_SAMPLES_PER_GROUP

_RequestModel = TypeVar("_RequestModel", bound=BaseModel)
_GroupId = Annotated[str, PathParameter(min_length=1, max_length=128)]


class _Groups(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: str = Field(default="", max_length=80, pattern="^[a-zA-Z0-9-]*$")
    limit: int = Field(default=10, ge=1, le=20)
    offset: int = Field(default=0, ge=0, le=2**63 - 1)


class _Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")


class _Samples(_Snapshot):
    limit: int = Field(default=3, ge=1, le=4)
    offset: int = Field(default=0, ge=0, le=2**63 - 1)


class _Choice(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    position: int = Field(ge=0, lt=MAX_FIELDS)
    key: str | None = Field(max_length=64)
    target: str | None = Field(max_length=32)


class _Columns(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    delimiter: str = Field(min_length=1, max_length=1)
    header: str = Field(max_length=8192)
    automatic: bool
    zeek_time: bool = False
    confirmed: bool

    def schema(self) -> PositionSchema:
        if not self.confirmed:
            raise InvalidDraft(
                "Confirm the delimiter and column names before continuing."
            )
        return PositionSchema(
            self.delimiter, self.header, self.automatic, self.zeek_time
        )


class _InspectColumns(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    revision: str = Field(pattern="^[0-9a-f]{64}$")
    positional: _Columns


class _Draft(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    revision: str = Field(pattern="^[0-9a-f]{64}$")
    positional: _Columns | None = None
    mappings: list[_Choice] = Field(min_length=1, max_length=MAX_FIELDS)

    def assignments(self) -> list[Assignment]:
        return [Assignment(m.position, m.key, m.target) for m in self.mappings]


class _Settings(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    parser_id: str = Field(max_length=64)
    version: str = Field(max_length=64)
    name: str = Field(max_length=128)
    category: str = Field(max_length=128)
    event_type: str = Field(max_length=128)
    source_type: str = Field(max_length=128)
    prefix: str = Field(max_length=128)
    contains: list[Annotated[str, Field(max_length=128)]] = Field(max_length=8)
    confirm_metadata: bool
    confirm_detection: bool


class _Generate(_Draft):
    settings: _Settings

    def configuration(self) -> ParserSettings:
        return ParserSettings(
            **self.settings.model_dump(exclude={"contains"}),
            contains=tuple(self.settings.contains),
            positional=self.positional.schema() if self.positional else None,
        )


_DRAFT_LIMIT = 16 * 1024
_ENCODED_LIMIT = 4 * ((MAX_BYTES + 2) // 3)


class _Reviewed(_Generate):
    expectations_base64: str | None = Field(default=None, max_length=_ENCODED_LIMIT)

    def expectations(self) -> bytes | None:
        if self.expectations_base64 is None:
            return None
        try:
            payload = base64.b64decode(self.expectations_base64, validate=True)
        except (ValueError, binascii.Error):
            raise ImportFailure(
                422,
                "invalid_expectations",
                "Supply an unmodified UTF-8 expectation file.",
            ) from None
        # The last base64 quartet can contain one, two or three bytes.
        if len(payload) > MAX_BYTES:
            raise ImportFailure(413, "review_limit", "Limit expectations to 256 KiB.")
        return payload

    definition_sha256: str = Field(pattern="^[0-9a-f]{64}$")

    def review(self, group_id: str) -> Review:
        return Review(
            group_id,
            self.revision,
            tuple(self.assignments()),
            self.configuration(),
            self.definition_sha256,
        )


class _Register(_Reviewed):
    approved: bool
    acknowledge_warnings: bool = False
    acknowledge_semantic_risk: bool = False
    notes: str = Field(default="", max_length=1000)
    review_token: str = Field(pattern="^[0-9]{10}\\.[0-9a-f]{32}\\.[0-9a-f]{64}$")


class _Test(_Reviewed):
    preview_index: int | None = Field(default=None, ge=0, lt=MAX_SAMPLES_PER_GROUP)


def unknown_routes(database: Path, token: str, upload_limit: int) -> APIRouter:
    """Bind discovery to the server database, independent of the browser import API."""
    router = APIRouter(prefix="/api/v1/unknown/groups", tags=["discovery"])
    index = DiscoveryIndex(database)
    registrations = RegistrationService(database)

    def read(
        group_id: str, query: _Snapshot, *, variants: bool = False
    ) -> dict | JSONResponse:
        page = (variant_report if variants else retained_group)(database, group_id)
        if page is None:
            return JSONResponse(
                {
                    "error": {
                        "code": "group_not_found",
                        "message": "Unknown group not found.",
                    }
                },
                status_code=404,
            )
        if query.revision is not None and page["revision"] != query.revision:
            return JSONResponse(
                {
                    "error": {
                        "code": "samples_changed",
                        "message": "Retained samples changed. Refresh the group.",
                    }
                },
                status_code=409,
            )
        return page

    @router.get("")
    def groups(query: Annotated[_Groups, Query()]) -> dict:
        return index.groups(query.limit, query.offset, query.q)

    @router.get("/{group_id}", response_model=dict)
    def group(group_id: _GroupId, query: Annotated[_Snapshot, Query()]):
        page = read(group_id, query)
        return page if isinstance(page, JSONResponse) else overview(page)

    @router.get("/{group_id}/variants", response_model=dict)
    def variants(group_id: _GroupId, query: Annotated[_Snapshot, Query()]):
        return read(group_id, query, variants=True)

    @router.get("/{group_id}/analysis", response_model=dict)
    def analysis(group_id: _GroupId, query: Annotated[_Snapshot, Query()]):
        page = read(group_id, query)
        return page if isinstance(page, JSONResponse) else structure(page)

    @router.get("/{group_id}/suggestions", response_model=dict)
    def mappings(group_id: _GroupId, query: Annotated[_Snapshot, Query()]):
        page = read(group_id, query)
        return page if isinstance(page, JSONResponse) else suggestions(page)

    def check_draft(group_id: str, draft: _Draft) -> dict | JSONResponse:
        page = read(group_id, _Snapshot(revision=draft.revision))
        if isinstance(page, JSONResponse):
            return page
        try:
            return validate_mappings(
                page,
                draft.assignments(),
                draft.positional.schema() if draft.positional else None,
            )
        except InvalidDraft as exc:
            raise ImportFailure(422, "invalid_mapping", str(exc)) from exc

    async def read_draft(request: Request, model: type[_RequestModel]) -> _RequestModel:
        _validate_mutation(request, token, operation="Mapping validation")
        if _media_type(request) != "application/json":
            raise ImportFailure(
                415, "unsupported_media_type", "Send a JSON mapping draft."
            )
        limit = _DRAFT_LIMIT + (_ENCODED_LIMIT if issubclass(model, _Reviewed) else 0)
        body = await _read_body(request, min(limit, upload_limit))
        try:
            if request.query_params:
                raise ValueError
            draft = model.model_validate(
                json.loads(body.decode("utf-8"), object_pairs_hook=unique_keys)
            )
            if len(body) > _DRAFT_LIMIT and (
                not isinstance(draft, _Reviewed)
                or len(body) - len(draft.expectations_base64 or "") > _DRAFT_LIMIT
            ):
                raise ValueError
        except (ValueError, RecursionError):
            if len(body) > _DRAFT_LIMIT:
                raise ImportFailure(
                    413,
                    "review_limit",
                    "Limit the draft to 16 KiB and expectations to 256 KiB.",
                ) from None
            raise ImportFailure(
                422,
                "invalid_parameters",
                "Check the sample revision, field assignments and required settings.",
            ) from None
        return draft

    def review_columns(group_id: str, draft: _InspectColumns):
        page = read(group_id, _Snapshot(revision=draft.revision))
        if isinstance(page, JSONResponse):
            return page
        try:
            return suggestions(page, draft.positional.schema())
        except InvalidDraft as error:
            raise ImportFailure(422, "invalid_columns", str(error)) from error

    @router.post("/{group_id}/columns", response_model=dict)
    async def columns(group_id: _GroupId, request: Request):
        """Review a confirmed positional interpretation without saving it."""
        return await run_in_threadpool(
            review_columns, group_id, await read_draft(request, _InspectColumns)
        )

    @router.post("/{group_id}/validate-mappings", response_model=dict)
    async def validate(group_id: _GroupId, request: Request):
        """Check a complete, revision-bound draft. Nothing is saved."""
        return await run_in_threadpool(
            check_draft, group_id, await read_draft(request, _Draft)
        )

    def generate_definition(group_id: str, draft: _Generate) -> dict:
        page, used, _ = draft_snapshot(
            database, group_id, draft.settings.parser_id, controls=False
        )
        if page is None:
            raise ImportFailure(
                404,
                "group_not_found",
                "Group no longer retained. Return to all groups.",
            )
        if page["revision"] != draft.revision:
            raise ImportFailure(
                409, "samples_changed", "Retained samples changed. Refresh the group."
            )
        if used:
            raise ImportFailure(
                422,
                "parser_id_collision",
                "Parser ID already appears in saved events. Choose another ID.",
            )
        generated = generate_parser(
            page, group_id, draft.revision, draft.assignments(), draft.configuration()
        )
        return {
            "group_id": group_id,
            "revision": draft.revision,
            "definition_sha256": generated.digest,
            "warnings": generated.warnings,
            "definition": json.loads(generated.payload),
        }

    def build(group_id: str, draft: _Generate) -> JSONResponse:
        try:
            if isinstance(draft, _Register):
                result = registrations.register(
                    draft.review(group_id),
                    review_token=draft.review_token,
                    approved=draft.approved,
                    acknowledge_warnings=draft.acknowledge_warnings,
                    notes=draft.notes,
                    expectations=draft.expectations(),
                    acknowledge_semantic_risk=draft.acknowledge_semantic_risk,
                )
            elif isinstance(draft, _Test):
                result = registrations.test(
                    draft.review(group_id),
                    draft.preview_index,
                    expectations=draft.expectations(),
                )
            else:
                result = generate_definition(group_id, draft)
        except GenerationError as error:
            return JSONResponse(
                {
                    "error": {
                        "code": error.code,
                        "message": str(error),
                        "position": error.position,
                    }
                },
                status_code=422,
            )
        except (InvalidDraft, DefinitionError) as error:
            raise ImportFailure(422, "invalid_definition", str(error)) from error
        response = JSONResponse(result)
        response_limit = (
            2 * 1024 * 1024
            if isinstance(draft, _Test) and draft.expectations_base64
            else 512 * 1024
        )
        if len(response.body) > response_limit:
            raise ImportFailure(
                413, "response_limit", "Preview exceeds the response limit."
            )
        return response

    @router.post("/{group_id}/generate-parser")
    async def generate(group_id: _GroupId, request: Request) -> JSONResponse:
        """Generate a schema-checked draft without saving or activating it."""
        return await run_in_threadpool(
            build, group_id, await read_draft(request, _Generate)
        )

    @router.post("/{group_id}/test-parser")
    async def test_parser(group_id: _GroupId, request: Request) -> JSONResponse:
        """Regenerate the bound definition, test all records and optionally preview one."""
        return await run_in_threadpool(
            build, group_id, await read_draft(request, _Test)
        )

    @router.post("/{group_id}/register-parser")
    async def register(group_id: _GroupId, request: Request) -> JSONResponse:
        """Approve the exact tested version and archive it inactive."""
        return await run_in_threadpool(
            build, group_id, await read_draft(request, _Register)
        )

    @router.get("/{group_id}/samples", response_model=dict)
    def samples(group_id: _GroupId, query: Annotated[_Samples, Query()]):
        """Reveal original text and provenance for the requested page."""
        page = read(group_id, query)
        return (
            page
            if isinstance(page, JSONResponse)
            else sample_page(page, query.limit, query.offset)
        )

    return router
