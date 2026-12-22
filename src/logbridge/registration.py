"""Issue process-local review receipts and approve tested versions atomically."""

import hmac
import json
import secrets
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from threading import Lock

from logbridge.expectations import parse_expectations
from logbridge.mapping_validation import Assignment
from logbridge.parser_generation import GeneratedParser, ParserSettings, generate_parser
from logbridge.parser_testing import run_parser_tests
from logbridge.parsers.declarative import DeclarativeParser
from logbridge.registry_storage import (
    RegistryError,
    detection_conflicts,
    existing_registration,
    insert_registration,
    legacy_registry,
    upgrade_registry,
)
from logbridge.semantic_validation import validate_samples
from logbridge.storage import connect_read_only
from logbridge.unknown_queries import load_draft_snapshot


@dataclass(frozen=True, slots=True)
class Review:
    """Only user choices and the digest of the bytes displayed in Studio."""

    group_id: str
    revision: str
    mappings: tuple[Assignment, ...]
    settings: ParserSettings
    definition_sha256: str


def _review_data(review: Review) -> dict:
    """Keep v1 receipt and persisted retry hashes compatible across upgrades."""
    data = asdict(review)
    if review.settings.positional is None:
        del data["settings"]["positional"]
    elif not review.settings.positional.zeek_time:
        del data["settings"]["positional"]["zeek_time"]
    return data


def _hash(value: object) -> str:
    return sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _evaluate(
    db: sqlite3.Connection, review: Review, preview_index: int | None = None
) -> tuple[GeneratedParser, dict, str]:
    page, used, controls = load_draft_snapshot(
        db, review.group_id, review.settings.parser_id, controls=True
    )
    if page is None:
        raise RegistryError(
            "group_not_found", "Group no longer retained. Return to all groups.", 404
        )
    if page["revision"] != review.revision:
        raise RegistryError(
            "samples_changed", "Retained samples changed. Refresh the group."
        )
    if used:
        raise RegistryError(
            "parser_id_collision",
            "Parser ID already appears in saved events. Choose another ID.",
            422,
        )
    draft = generate_parser(
        page, review.group_id, review.revision, review.mappings, review.settings
    )
    if draft.digest != review.definition_sha256:
        raise RegistryError(
            "definition_changed", "The draft changed. Generate the definition again."
        )
    results = run_parser_tests(draft, page, controls, preview_index=preview_index)
    records = [s["raw_record"] for s in page["samples"]]
    conflicts = detection_conflicts(db, draft, records)
    if conflicts:
        results["parser_collisions"] = sorted(
            set(results["parser_collisions"] + conflicts)
        )
        results["passed"] = False
    return draft, results, _hash([records, controls])


def _summary(draft: GeneratedParser, results: dict) -> dict:
    summary = {
        k: v
        for k, v in results.items()
        if k not in {"preview", "samples", "unmapped_sources"}
    }
    summary["warnings"] = sorted(
        {w["message"] for w in draft.warnings}
        | {message for row in results["samples"] for message in row["warnings"]}
    )
    return summary


def _assess(draft: GeneratedParser, payload: bytes | None) -> tuple[dict, list]:
    """Keep comparisons transient. Only aggregate evidence enters the signed summary."""
    if payload is None:
        report = dict(
            status="unassessed",
            total=0,
            compared=0,
            mismatches=0,
            parse_errors=0,
            samples=[],
        )
    else:
        try:
            labels = parse_expectations(payload)
        except ValueError as error:
            raise RegistryError("invalid_expectations", str(error), 422) from error
        report = validate_samples(DeclarativeParser(draft.definition).parse, labels)
    return {
        "definition_sha256": draft.digest,
        "expectation_sha256": sha256(payload).hexdigest()
        if payload is not None
        else None,
        **{
            k: report[k]
            for k in (
                "status",
                "total",
                "compared",
                "mismatches",
                "parse_errors",
                "direction_warnings",
            )
            if k in report
        },
    }, report["samples"]


@dataclass(frozen=True, slots=True)
class _Receipt:
    token: str | None
    issued: int
    labeled: bool
    failed: bool


class RegistrationService:
    """A passing test authorizes one review for 15 minutes on this server."""

    def __init__(self, path: Path):
        self.path = path
        self._key = secrets.token_bytes(32)
        # A newer test (even a failed one) supersedes older receipts for these bytes.
        self._latest: dict[str, _Receipt] = {}
        self._lock = Lock()

    def _sign(self, nonce: str, review: Review, evidence: str, summary: dict) -> str:
        material = _hash([nonce, _review_data(review), evidence, summary])
        return hmac.digest(self._key, material.encode(), "sha256").hex()

    def test(
        self,
        review: Review,
        preview_index: int | None = None,
        *,
        expectations: bytes | None = None,
    ) -> dict:
        """Test in a read snapshot and bind a receipt to all reviewed evidence."""
        with closing(connect_read_only(self.path)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            draft, result, evidence = _evaluate(db, review, preview_index)
        summary = _summary(draft, result)
        semantic, samples = _assess(draft, expectations)
        summary["semantic"] = semantic
        with self._lock:
            now = int(time.time())
            previous = self._latest.pop(draft.digest, None)
            if previous and 0 <= now - previous.issued <= 900:
                if (previous.labeled and expectations is None) or (
                    previous.failed
                    and semantic["status"] in ("partially_assessed", "unassessed")
                ):
                    self._latest[draft.digest] = previous
                    raise RegistryError(
                        "expectations_required",
                        "This definition has a recent independent review. Supply the labels again or revise the definition. A failed review requires a passing retest.",
                    )
            token = None
            if result["passed"] and semantic["status"] != "failed":
                nonce = f"{now}.{secrets.token_hex(16)}"
                token = nonce + "." + self._sign(nonce, review, evidence, summary)
                result["review_token"] = token
            if len(self._latest) >= 256:
                del self._latest[next(iter(self._latest))]
            self._latest[draft.digest] = _Receipt(
                token, now, expectations is not None, semantic["status"] == "failed"
            )
        return {
            **result,
            "semantic": {**semantic, "samples": samples},
            "group_id": review.group_id,
            "revision": review.revision,
            "warnings": draft.warnings,
            "definition_sha256": draft.digest,
            "summary": summary,
        }

    def register(
        self,
        review: Review,
        *,
        review_token: str,
        approved: bool,
        acknowledge_warnings: bool,
        notes: str = "",
        expectations: bytes | None = None,
        acknowledge_semantic_risk: bool = False,
    ) -> dict:
        """Rebuild, retest and commit under one writer lock, or roll everything back."""
        if approved is not True:
            raise RegistryError(
                "approval_required", "Confirm approval before registering.", 422
            )
        if len(notes) > 1000 or not notes.replace("\n", " ").isprintable():
            raise RegistryError(
                "invalid_notes", "Use up to 1,000 printable characters for notes.", 422
            )
        key = (review.settings.parser_id, review.settings.version)
        # Preserve exact pre-8B retry hashes for already committed versions.
        request = [_review_data(review), review_token, acknowledge_warnings, notes]
        if expectations is not None or acknowledge_semantic_risk:
            request.extend(
                [
                    sha256(expectations).hexdigest()
                    if expectations is not None
                    else None,
                    acknowledge_semantic_risk,
                ]
            )
        fingerprint = _hash(request)
        uri = self.path.absolute().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True)) as db, db:
            db.row_factory = sqlite3.Row
            # SQLite requires foreign keys off before BEGIN for a parent table rebuild.
            migrate = review.settings.positional is not None and legacy_registry(db)
            db.execute(
                "PRAGMA foreign_keys=OFF" if migrate else "PRAGMA foreign_keys=ON"
            )
            db.execute("BEGIN IMMEDIATE")
            prior = existing_registration(db, key, fingerprint)
            if prior:
                return {**prior, "replayed": True}
            draft, result, evidence = _evaluate(db, review)
            if not result["passed"]:
                if result["parser_collisions"] or result["potential_false_positives"]:
                    raise RegistryError(
                        "detection_collision",
                        "Detection overlaps another format. Revise the rule and retest.",
                    )
                raise RegistryError(
                    "tests_failed",
                    "Required tests failed. Review the draft and retest.",
                )
            summary = _summary(draft, result)
            semantic, _ = _assess(draft, expectations)
            if semantic["status"] == "failed":
                # Only the current receipt may revoke itself. A retry must not
                # discard failed evidence or invalidate a concurrent passing retest.
                with self._lock:
                    latest = self._latest.get(draft.digest)
                    if latest and latest.token == review_token:
                        self._latest[draft.digest] = _Receipt(
                            None, int(time.time()), labeled=True, failed=True
                        )
                raise RegistryError(
                    "semantic_failed",
                    "Independent validation failed. Correct mismatches and parse errors before approval.",
                )
            summary["semantic"] = semantic
            nonce, _, signature = review_token.rpartition(".")
            issued = nonce.partition(".")[0]
            if not (
                len(issued) == 10
                and issued.isascii()
                and issued.isdecimal()
                and 0 <= int(time.time()) - int(issued) <= 900
                and hmac.compare_digest(
                    signature.encode(),
                    self._sign(nonce, review, evidence, summary).encode(),
                )
            ):
                raise RegistryError(
                    "invalid_review",
                    "The review expired or the evidence changed. Test the draft again.",
                )
            if summary["warnings"] and acknowledge_warnings is not True:
                raise RegistryError(
                    "warnings_required",
                    "Acknowledge the validation warnings before approving.",
                    422,
                )
            needs_risk = semantic["status"] != "passed"
            if needs_risk and acknowledge_semantic_risk is not True:
                raise RegistryError(
                    "semantic_risk_required",
                    "Acknowledge incomplete independent evidence before approval.",
                    422,
                )
            semantic["risk_acknowledged"] = needs_risk
            # Serialize the last receipt check through commit against concurrent retests.
            with self._lock:
                latest = self._latest.get(draft.digest)
                if not latest or latest.token != review_token:
                    raise RegistryError(
                        "invalid_review",
                        "Review superseded. Retest with the current expectations.",
                    )
                if migrate:
                    upgrade_registry(db)
                saved = insert_registration(
                    db, draft, summary, notes, acknowledge_warnings, fingerprint
                )
                if migrate and db.execute("PRAGMA foreign_key_check").fetchone():
                    raise RegistryError(
                        "invalid_registry",
                        "Registry references failed migration checks.",
                    )
                db.commit()
            return {**saved, "replayed": False}
