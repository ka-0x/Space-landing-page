"""Canonical approval record shape and strict structural validation."""

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone


RECORD_VERSION = 2
RECORD_FIELDS = {
    "record_version",
    "approval_id",
    "target",
    "worker",
    "config_sha256",
    "database_fingerprint",
    "schema_fingerprint",
    "migration_state_fingerprint",
    "migration",
    "prerequisites",
    "evidence",
    "inspected_at",
    "approved_at",
    "expires_at",
    "approver",
    "scope",
    "runner",
    "approval_status",
}
SIGNATURE_FIELDS = {"algorithm", "key_id", "value"}
TARGET_FIELDS = {"environment", "cloudflare_account_id", "d1_database_id"}
WORKER_FIELDS = {"name", "binding"}
MIGRATION_FIELDS = {"filename", "sha256"}
PREREQUISITE_FIELDS = {"filename", "sha256"}
EVIDENCE_FIELDS = {
    "manifest_sha256",
    "preflight_tool_sha256",
    "schema_gate_tool_sha256",
    "preflight_report_sha256",
    "schema_gate_report_sha256",
}
APPROVER_FIELDS = {"identity", "role"}
SCOPE_FIELDS = {
    "target_environment",
    "cloudflare_account_id",
    "d1_database_id",
    "migration_filename",
    "migration_sha256",
}
RUNNER_FIELDS = {"version", "wrangler_version"}
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:/+-]{0,255}$")


class ApprovalRecordError(ValueError):
    """Raised when an approval record is malformed or ambiguous."""


def _require_exact_fields(value, expected, label):
    if not isinstance(value, dict):
        raise ApprovalRecordError(f"{label} must be an object")
    missing = expected - value.keys()
    extra = value.keys() - expected
    if missing:
        raise ApprovalRecordError(f"{label} is missing fields: {sorted(missing)}")
    if extra:
        raise ApprovalRecordError(f"{label} has unsupported fields: {sorted(extra)}")


def _require_identifier(value, label):
    if not isinstance(value, str) or not SAFE_IDENTIFIER.fullmatch(value):
        raise ApprovalRecordError(f"{label} is missing or malformed")
    if any(character in value for character in "*?[]"):
        raise ApprovalRecordError(f"{label} must not contain wildcard characters")


def _require_text(value, label):
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
        or any(ord(character) < 32 for character in value)
        or any(character in value for character in "*?[]")
    ):
        raise ApprovalRecordError(f"{label} is missing or malformed")


def _require_hash(value, label):
    if not isinstance(value, str) or not HEX_SHA256.fullmatch(value):
        raise ApprovalRecordError(f"{label} must be a lowercase SHA-256 digest")


def _require_filename(value, label):
    if (
        not isinstance(value, str)
        or not value
        or value in {".", ".."}
        or "/" in value
        or "\\" in value
        or any(character in value for character in "*?[]")
    ):
        raise ApprovalRecordError(f"{label} must be one exact filename")


def parse_utc_timestamp(value, label):
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ApprovalRecordError(f"{label} must be a UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ApprovalRecordError(f"{label} is not a valid timestamp") from exc
    if parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ApprovalRecordError(f"{label} must use UTC")
    if format_utc_timestamp(parsed) != value:
        raise ApprovalRecordError(
            f"{label} must use canonical UTC format with six fractional digits"
        )
    return parsed


def format_utc_timestamp(value):
    if value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
        raise ApprovalRecordError("timestamp value must be timezone-aware UTC")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def validate_record(record):
    _require_exact_fields(record, RECORD_FIELDS, "approval record")
    if type(record["record_version"]) is not int:
        raise ApprovalRecordError("record_version must be an integer")
    if record["record_version"] != RECORD_VERSION:
        raise ApprovalRecordError("unsupported approval record version")

    approval_id = record["approval_id"]
    try:
        parsed_id = uuid.UUID(approval_id)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ApprovalRecordError("approval_id must be a canonical UUID") from exc
    if str(parsed_id) != approval_id:
        raise ApprovalRecordError("approval_id must be a lowercase canonical UUID")

    _require_exact_fields(record["target"], TARGET_FIELDS, "target")
    _require_identifier(record["target"]["environment"], "target environment")
    _require_identifier(
        record["target"]["cloudflare_account_id"], "Cloudflare account ID"
    )
    try:
        database_id = uuid.UUID(record["target"]["d1_database_id"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise ApprovalRecordError("D1 database ID must be a canonical UUID") from exc
    if str(database_id) != record["target"]["d1_database_id"]:
        raise ApprovalRecordError("D1 database ID must be lowercase canonical UUID")

    _require_exact_fields(record["worker"], WORKER_FIELDS, "worker")
    for key in WORKER_FIELDS:
        _require_identifier(record["worker"][key], f"worker {key}")

    for key in (
        "config_sha256",
        "database_fingerprint",
        "schema_fingerprint",
        "migration_state_fingerprint",
    ):
        _require_hash(record[key], key)

    _require_exact_fields(record["migration"], MIGRATION_FIELDS, "migration")
    _require_filename(record["migration"]["filename"], "migration filename")
    _require_hash(record["migration"]["sha256"], "migration SHA-256")

    prerequisites = record["prerequisites"]
    if not isinstance(prerequisites, list) or not prerequisites:
        raise ApprovalRecordError("prerequisites must be a non-empty list")
    prerequisite_names = []
    for item in prerequisites:
        _require_exact_fields(item, PREREQUISITE_FIELDS, "prerequisite")
        _require_filename(item["filename"], "prerequisite filename")
        _require_hash(item["sha256"], "prerequisite SHA-256")
        prerequisite_names.append(item["filename"])
    if prerequisite_names != sorted(set(prerequisite_names)):
        raise ApprovalRecordError(
            "prerequisites must be unique and sorted by exact filename"
        )

    _require_exact_fields(record["evidence"], EVIDENCE_FIELDS, "evidence")
    for key, value in record["evidence"].items():
        _require_hash(value, key)

    inspected_at = parse_utc_timestamp(record["inspected_at"], "inspected_at")
    approved_at = parse_utc_timestamp(record["approved_at"], "approved_at")
    expires_at = parse_utc_timestamp(record["expires_at"], "expires_at")
    if not inspected_at <= approved_at < expires_at:
        raise ApprovalRecordError("approval timestamps are inconsistent")

    _require_exact_fields(record["approver"], APPROVER_FIELDS, "approver")
    for key in APPROVER_FIELDS:
        _require_text(record["approver"][key], f"approver {key}")

    _require_exact_fields(record["scope"], SCOPE_FIELDS, "approval scope")
    for key in ("target_environment", "cloudflare_account_id"):
        _require_identifier(record["scope"][key], f"scope {key}")
    try:
        scope_database_id = uuid.UUID(record["scope"]["d1_database_id"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise ApprovalRecordError("scope D1 database ID must be a UUID") from exc
    if str(scope_database_id) != record["scope"]["d1_database_id"]:
        raise ApprovalRecordError("scope D1 database ID must be canonical")
    _require_filename(record["scope"]["migration_filename"], "scope migration filename")
    _require_hash(record["scope"]["migration_sha256"], "scope migration SHA-256")
    if record["scope"] != {
        "target_environment": record["target"]["environment"],
        "cloudflare_account_id": record["target"]["cloudflare_account_id"],
        "d1_database_id": record["target"]["d1_database_id"],
        "migration_filename": record["migration"]["filename"],
        "migration_sha256": record["migration"]["sha256"],
    }:
        raise ApprovalRecordError(
            "approval scope must exactly match one target and one migration"
        )

    _require_exact_fields(record["runner"], RUNNER_FIELDS, "runner")
    for key in RUNNER_FIELDS:
        _require_identifier(record["runner"][key], f"runner {key}")
    if record["approval_status"] != "APPROVED":
        raise ApprovalRecordError("signed approval record must have APPROVED status")


def validate_signature_metadata(signature):
    _require_exact_fields(signature, SIGNATURE_FIELDS, "signature metadata")
    for key in ("algorithm", "key_id"):
        _require_identifier(signature[key], f"signature {key}")
    signature_value = signature["value"]
    if (
        not isinstance(signature_value, str)
        or not 1 <= len(signature_value) <= 8192
        or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", signature_value)
    ):
        raise ApprovalRecordError("signature value is missing or malformed")


def canonical_record_bytes(record):
    validate_record(record)
    try:
        return json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ApprovalRecordError("approval record is not canonical JSON data") from exc


def canonical_envelope_bytes(envelope):
    if not isinstance(envelope, dict) or set(envelope) != {"record", "signature"}:
        raise ApprovalRecordError("approval envelope must contain record and signature")
    canonical_record_bytes(envelope["record"])
    validate_signature_metadata(envelope["signature"])
    try:
        return json.dumps(
            envelope,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ApprovalRecordError("approval envelope is not canonical JSON data") from exc


def envelope_sha256(envelope):
    return hashlib.sha256(canonical_envelope_bytes(envelope)).hexdigest()
