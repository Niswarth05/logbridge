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

from logbridge.mapping_validation import Assignment
from logbridge.parser_generation import GeneratedParser, ParserSettings, generate_parser
from logbridge.parser_testing import run_parser_tests
from logbridge.registry_storage import (
    RegistryError,
    detection_conflicts,
    existing_registration,
    insert_registration,
    legacy_registry,
    upgrade_registry,
)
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


class RegistrationService:
    """A passing test authorizes one review for 15 minutes on this server."""

    def __init__(self, path: Path):
        self.path = path
        self._key = secrets.token_bytes(32)

    def _sign(self, nonce: str, review: Review, evidence: str, summary: dict) -> str:
        material = _hash([nonce, _review_data(review), evidence, summary])
        return hmac.digest(self._key, material.encode(), "sha256").hex()

    def test(self, review: Review, preview_index: int | None = None) -> dict:
        """Test in a read snapshot and bind a receipt to all reviewed evidence."""
        with closing(connect_read_only(self.path)) as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            draft, result, evidence = _evaluate(db, review, preview_index)
        summary = _summary(draft, result)
        if result["passed"]:
            nonce = f"{int(time.time())}.{secrets.token_hex(16)}"
            result["review_token"] = (
                nonce + "." + self._sign(nonce, review, evidence, summary)
            )
        return {
            **result,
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
        fingerprint = _hash(
            [_review_data(review), review_token, acknowledge_warnings, notes]
        )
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
            if migrate:
                upgrade_registry(db)
            saved = insert_registration(
                db, draft, summary, notes, acknowledge_warnings, fingerprint
            )
            if migrate and db.execute("PRAGMA foreign_key_check").fetchone():
                raise RegistryError(
                    "invalid_registry", "Registry references failed migration checks."
                )
            return {**saved, "replayed": False}
