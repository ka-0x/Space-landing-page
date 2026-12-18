"""Fail-closed verification for a signed approval and its evidence artifacts."""

import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Mapping

from .approval_record import (
    ApprovalRecordError,
    canonical_envelope_bytes,
    canonical_record_bytes,
    parse_utc_timestamp,
    validate_signature_metadata,
)
from .signing import ApprovalSigner


class ApprovalRejected(ValueError):
    """Raised when an approval cannot be safely used."""


@dataclass(frozen=True)
class ApprovalContext:
    target_environment: str
    cloudflare_account_id: str
    d1_database_id: str
    worker_name: str
    worker_binding: str
    database_fingerprint: str
    schema_fingerprint: str
    migration_state_fingerprint: str
    migration_path: pathlib.Path
    prerequisite_paths: Mapping[str, pathlib.Path]
    applied_prerequisites: Mapping[str, str]
    artifact_paths: Mapping[str, pathlib.Path]
    runner_version: str
    wrangler_version: str


@dataclass(frozen=True)
class VerificationPolicy:
    max_inspection_age: timedelta = timedelta(hours=4)
    max_approval_ttl: timedelta = timedelta(hours=1)


ARTIFACT_FIELDS = {
    "config": "config_sha256",
    "manifest": "manifest_sha256",
    "preflight_tool": "preflight_tool_sha256",
    "schema_gate_tool": "schema_gate_tool_sha256",
    "preflight_report": "preflight_report_sha256",
    "schema_gate_report": "schema_gate_report_sha256",
}
REQUIRED_PREFLIGHT_CHECKS = {
    "database_unchanged",
    "sqlite_integrity",
    "required_tables",
    "null_session_ids",
    "dangling_session_references",
    "dangling_visitor_references",
    "multiple_open_sessions",
    "open_session_closed_at",
    "duplicate_active_visits",
    "duplicate_idempotency_keys",
    "foreign_key_check",
    "unexpected_visit_columns",
    "unexpected_visit_indexes",
    "unexpected_visit_triggers",
    "unexpected_visit_views",
    "expected_schema_match",
    "unexpected_schema_objects",
    "migration_history_and_state",
}
REQUIRED_SCHEMA_GATE_CHECKS = {
    "sqlite_integrity_check",
    "foreign_key_check",
    "migration_0003_data_integrity",
    "null_or_empty_session_ids",
    "dangling_session_references",
    "dangling_visitor_references",
    "duplicate_active_visit_groups",
    "duplicate_non_null_idempotency_groups",
    "multiple_open_sessions",
    "open_sessions_with_closed_at",
}
EXPECTED_MIGRATION = "0003_kiosk_pairing_and_session_integrity.sql"
EXPECTED_PREREQUISITES = (
    "0001_visitor_management.sql",
    "0002_security_remediation.sql",
)
MAX_EVIDENCE_FILE_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_TOTAL_BYTES = 32 * 1024 * 1024


class VerifiedApproval(Mapping):
    """Immutable capability containing one verified record and its byte snapshots."""

    __slots__ = (
        "_record_bytes",
        "_envelope_bytes",
        "_record_digest",
        "_approval_id",
        "_capability_id",
        "_evidence_snapshot",
        "_evidence_digests",
        "_issuer_token",
        "_issuer_check",
    )

    def __init_subclass__(cls, **kwargs):
        raise TypeError("VerifiedApproval cannot be subclassed")

    def __init__(self, *args, **kwargs):
        raise TypeError("VerifiedApproval instances are created by the verifier")

    def __setattr__(self, name, value):
        raise AttributeError("VerifiedApproval is immutable")

    @property
    def approval_id(self):
        return self._approval_id

    @property
    def record_digest(self):
        return self._record_digest

    @property
    def capability_id(self):
        return self._capability_id

    @property
    def evidence_snapshot(self):
        return self._evidence_snapshot

    @property
    def evidence_digests(self):
        return self._evidence_digests

    @property
    def canonical_envelope(self):
        return self._envelope_bytes

    def __getitem__(self, key):
        record = json.loads(self._record_bytes.decode("utf-8"))
        return record[key]

    def __iter__(self):
        return iter(json.loads(self._record_bytes.decode("utf-8")))

    def __len__(self):
        return len(json.loads(self._record_bytes.decode("utf-8")))

    def _assert_valid(self):
        issuer_check = getattr(self, "_issuer_check", None)
        if not callable(issuer_check) or not issuer_check(self):
            raise ApprovalRejected("verified approval capability is invalid")

        def reject_duplicate_keys(pairs):
            parsed = {}
            for key, value in pairs:
                if key in parsed:
                    raise ValueError(f"duplicate JSON key: {key}")
                parsed[key] = value
            return parsed

        try:
            if (
                type(self._record_bytes) is not bytes
                or type(self._envelope_bytes) is not bytes
            ):
                raise ApprovalRejected("verified approval bytes are not immutable")
            envelope = json.loads(
                self._envelope_bytes.decode("utf-8"),
                object_pairs_hook=reject_duplicate_keys,
            )
            canonical_envelope = canonical_envelope_bytes(envelope)
            canonical_record = canonical_record_bytes(envelope["record"])
            record = envelope["record"]
            snapshot = self._evidence_snapshot
            digests = self._evidence_digests
            if (
                canonical_envelope != self._envelope_bytes
                or canonical_record != self._record_bytes
                or record["approval_id"] != self._approval_id
                or not isinstance(self._capability_id, str)
                or re.fullmatch(r"[0-9a-f]{64}", self._capability_id) is None
                or hashlib.sha256(self._envelope_bytes).hexdigest()
                != self._record_digest
                or type(snapshot) is not MappingProxyType
                or type(digests) is not MappingProxyType
            ):
                raise ApprovalRejected("verified approval capability is inconsistent")

            expected_evidence = {
                "migration": record["migration"]["sha256"],
                **{
                    artifact: (
                        record["config_sha256"]
                        if artifact == "config"
                        else record["evidence"][record_key]
                    )
                    for artifact, record_key in ARTIFACT_FIELDS.items()
                },
                **{
                    f"prerequisite:{item['filename']}": item["sha256"]
                    for item in record["prerequisites"]
                },
            }
            if set(snapshot) != set(expected_evidence) or set(digests) != set(snapshot):
                raise ApprovalRejected("verified evidence snapshot is inconsistent")
            for name, contents in snapshot.items():
                if type(contents) is not bytes:
                    raise ApprovalRejected("verified evidence snapshot is not immutable")
                digest = hashlib.sha256(contents).hexdigest()
                if digests[name] != digest or expected_evidence[name] != digest:
                    raise ApprovalRejected("verified evidence snapshot is inconsistent")
        except ApprovalRejected:
            raise
        except (
            ApprovalRecordError,
            KeyError,
            TypeError,
            ValueError,
            AttributeError,
            UnicodeDecodeError,
            RecursionError,
        ) as exc:
            raise ApprovalRejected("verified approval capability is invalid") from exc


def _read_evidence_file(path, label):
    try:
        raw_path = os.fspath(path)
    except TypeError as exc:
        raise ApprovalRejected(f"{label} evidence path is invalid") from exc
    if not isinstance(raw_path, str) or "\x00" in raw_path:
        raise ApprovalRejected(f"{label} evidence path is invalid")
    if ".." in raw_path.split(os.sep):
        raise ApprovalRejected(f"{label} evidence path contains traversal")
    path = pathlib.Path(raw_path)
    if not path.is_absolute():
        raise ApprovalRejected(f"{label} evidence path must be absolute")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ApprovalRejected("safe no-follow evidence opening is unsupported")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    file_flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    directory_fd = None
    file_fd = None
    try:
        directory_fd = os.open(os.path.sep, directory_flags)
        parts = path.parts[1:]
        if not parts:
            raise ApprovalRejected(f"{label} evidence path is not a file")
        for component in parts[:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
            os.close(directory_fd)
            directory_fd = next_fd
        file_fd = os.open(parts[-1], file_flags, dir_fd=directory_fd)
        before = os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode):
            raise ApprovalRejected(f"{label} evidence is not a regular file")
        if before.st_size > MAX_EVIDENCE_FILE_BYTES:
            raise ApprovalRejected(f"{label} evidence exceeds the size limit")
        chunks = []
        total = 0
        while True:
            chunk = os.read(
                file_fd,
                min(1024 * 1024, MAX_EVIDENCE_FILE_BYTES + 1 - total),
            )
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_EVIDENCE_FILE_BYTES:
                raise ApprovalRejected(f"{label} evidence exceeds the size limit")
        after = os.fstat(file_fd)
        before_identity = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if before_identity != after_identity or total != after.st_size:
            raise ApprovalRejected(f"{label} evidence changed while being read")
        return b"".join(chunks)
    except ApprovalRejected:
        raise
    except OSError as exc:
        raise ApprovalRejected(f"{label} evidence is missing or unsafe: {path}") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)


def _read_evidence_snapshots(paths):
    snapshots = {}
    seen_paths = set()
    total = 0
    for label, path in paths.items():
        try:
            raw_path = os.fspath(path)
            absolute = isinstance(raw_path, str) and pathlib.Path(raw_path).is_absolute()
        except (TypeError, ValueError) as exc:
            raise ApprovalRejected(f"{label} evidence path is invalid") from exc
        if not absolute:
            raise ApprovalRejected(f"{label} evidence path must be absolute")
        normalized_path = os.path.normpath(raw_path)
        if normalized_path in seen_paths:
            raise ApprovalRejected("evidence paths must be unique")
        seen_paths.add(normalized_path)
        content = _read_evidence_file(path, label)
        total += len(content)
        if total > MAX_EVIDENCE_TOTAL_BYTES:
            raise ApprovalRejected("total evidence exceeds the size limit")
        snapshots[label] = content
    return snapshots


def _require_equal(actual, expected, label):
    if actual != expected:
        raise ApprovalRejected(f"{label} does not match the approved value")


def _read_report(contents, label):
    def reject_duplicate_keys(pairs):
        parsed = {}
        for key, value in pairs:
            if key in parsed:
                raise ValueError(f"duplicate JSON key: {key}")
            parsed[key] = value
        return parsed

    def reject_non_finite(value):
        raise ValueError(f"non-finite JSON value: {value}")

    try:
        report = json.loads(
            contents.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=reject_non_finite,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ApprovalRejected(f"{label} report is unreadable or invalid JSON") from exc
    if not isinstance(report, dict):
        raise ApprovalRejected(f"{label} report must contain a JSON object")
    return report


def _parse_report_timestamp(value, label):
    if not isinstance(value, str):
        raise ApprovalRejected(f"{label} inspection timestamp is missing")
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ApprovalRejected(f"{label} inspection timestamp is invalid") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() != timezone.utc.utcoffset(timestamp):
        raise ApprovalRejected(f"{label} inspection timestamp must be UTC")
    return timestamp.astimezone(timezone.utc)


def _verify_report_context(
    report, label, timestamp_value, record, context, now, policy
):
    if report.get("target") != record["target"]:
        raise ApprovalRejected(f"{label} report target does not match the signed target")
    _require_equal(
        report.get("database_fingerprint"),
        record["database_fingerprint"],
        f"{label} database fingerprint",
    )
    _require_equal(
        record["database_fingerprint"],
        context.database_fingerprint,
        "database fingerprint",
    )
    _require_equal(
        report.get("schema_fingerprint"),
        record["schema_fingerprint"],
        f"{label} schema fingerprint",
    )
    if report.get("database_unchanged") is not True:
        raise ApprovalRejected(f"{label} report does not prove database_unchanged is true")
    report_inspected_at = _parse_report_timestamp(timestamp_value, label)
    record_inspected_at = parse_utc_timestamp(record["inspected_at"], "inspected_at")
    if report_inspected_at > record_inspected_at or report_inspected_at > now:
        raise ApprovalRejected(f"{label} report inspection is newer than signed approval context")
    if now - report_inspected_at > policy.max_inspection_age:
        raise ApprovalRejected(f"{label} report inspection evidence is too old")


def _verify_preflight_report(contents, record, context, now, policy):
    report = _read_report(contents, "preflight")
    if report.get("overall") != "READY FOR HUMAN APPROVAL":
        raise ApprovalRejected("preflight report is not clear for human approval")
    inspection = report.get("inspection")
    if not isinstance(inspection, dict):
        raise ApprovalRejected("preflight report inspection context is missing")
    _verify_report_context(
        report,
        "preflight",
        inspection.get("timestamp"),
        record,
        context,
        now,
        policy,
    )
    checks = report.get("checks")
    if not isinstance(checks, list):
        raise ApprovalRejected("preflight report checks are missing")
    check_map = {
        check.get("id"): check
        for check in checks
        if isinstance(check, dict) and isinstance(check.get("id"), str)
    }
    if (
        len(check_map) != len(checks)
        or not REQUIRED_PREFLIGHT_CHECKS <= check_map.keys()
        or any(check.get("status") != "pass" for check in checks)
    ):
        raise ApprovalRejected("preflight report contains blocking or incomplete checks")


def _verify_schema_gate_report(contents, record, context, now, policy):
    report = _read_report(contents, "schema-gate")
    if report.get("outcome") != "READY FOR HUMAN APPROVAL":
        raise ApprovalRejected("schema-gate report is not clear for human approval")
    _verify_report_context(
        report,
        "schema-gate",
        report.get("inspection_time"),
        record,
        context,
        now,
        policy,
    )
    checks = report.get("integrity_checks")
    comparison = report.get("schema_comparison")
    if not isinstance(checks, list):
        raise ApprovalRejected("schema-gate report integrity checks are missing")
    check_map = {
        check.get("id"): check
        for check in checks
        if isinstance(check, dict) and isinstance(check.get("id"), str)
    }
    if (
        len(check_map) != len(checks)
        or not REQUIRED_SCHEMA_GATE_CHECKS <= check_map.keys()
        or any(check.get("status") != "PASS" for check in checks)
    ):
        raise ApprovalRejected("schema-gate report contains blocking or incomplete checks")
    if (
        not isinstance(comparison, dict)
        or comparison.get("matches") is not True
        or comparison.get("missing") != []
        or comparison.get("unexpected") != []
        or comparison.get("changed") != []
    ):
        raise ApprovalRejected("schema-gate report contains schema differences")


def validate_approval_evidence(envelope, context, signer, now=None, policy=None):
    """Validate the signed record and evidence before registering its ledger event."""
    policy = policy or VerificationPolicy()
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() != timezone.utc.utcoffset(now):
        raise ApprovalRejected("verification clock must be timezone-aware UTC")
    now = now.astimezone(timezone.utc)

    try:
        envelope_bytes = canonical_envelope_bytes(envelope)
        envelope = json.loads(envelope_bytes.decode("utf-8"))
        record = envelope["record"]
        signature = envelope["signature"]
        validate_signature_metadata(signature)
        record_bytes = canonical_record_bytes(record)
        inspected_at = parse_utc_timestamp(record["inspected_at"], "inspected_at")
        approved_at = parse_utc_timestamp(record["approved_at"], "approved_at")
        expires_at = parse_utc_timestamp(record["expires_at"], "expires_at")
    except (
        ApprovalRecordError,
        KeyError,
        TypeError,
        ValueError,
        UnicodeDecodeError,
        RecursionError,
    ) as exc:
        raise ApprovalRejected(str(exc)) from exc

    if signature["algorithm"] != signer.algorithm or signature["key_id"] != signer.key_id:
        raise ApprovalRejected("signature algorithm or key identity is not trusted")
    if not signer.verify(record_bytes, signature["value"]):
        raise ApprovalRejected("approval signature is invalid")

    if inspected_at > now or approved_at > now:
        raise ApprovalRejected("approval timestamps are in the future")
    if now >= expires_at:
        raise ApprovalRejected("approval has expired")
    if now - inspected_at > policy.max_inspection_age:
        raise ApprovalRejected("inspection evidence is too old")
    if expires_at - approved_at > policy.max_approval_ttl:
        raise ApprovalRejected("approval lifetime exceeds policy")

    target = record["target"]
    _require_equal(target["environment"], context.target_environment, "target environment")
    _require_equal(
        target["cloudflare_account_id"],
        context.cloudflare_account_id,
        "Cloudflare account ID",
    )
    _require_equal(target["d1_database_id"], context.d1_database_id, "D1 database UUID")
    _require_equal(record["worker"]["name"], context.worker_name, "Worker name")
    _require_equal(record["worker"]["binding"], context.worker_binding, "Worker binding")
    _require_equal(
        record["database_fingerprint"],
        context.database_fingerprint,
        "database fingerprint",
    )
    _require_equal(
        record["schema_fingerprint"],
        context.schema_fingerprint,
        "schema fingerprint",
    )
    _require_equal(
        record["migration_state_fingerprint"],
        context.migration_state_fingerprint,
        "migration-state fingerprint",
    )
    _require_equal(record["runner"]["version"], context.runner_version, "runner version")
    _require_equal(
        record["runner"]["wrangler_version"],
        context.wrangler_version,
        "Wrangler version",
    )

    migration = record["migration"]
    _require_equal(
        migration["filename"],
        EXPECTED_MIGRATION,
        "approved migration filename",
    )
    if context.migration_path.name != migration["filename"]:
        raise ApprovalRejected("migration filename differs from the approved migration")

    prerequisites = {
        item["filename"]: item["sha256"] for item in record["prerequisites"]
    }
    if tuple(sorted(prerequisites)) != EXPECTED_PREREQUISITES:
        raise ApprovalRejected("required prerequisite migration set differs from policy")
    if set(context.prerequisite_paths) != set(prerequisites):
        raise ApprovalRejected("prerequisite migration set differs from approval")
    if dict(context.applied_prerequisites) != prerequisites:
        raise ApprovalRejected("applied prerequisite state differs from approval")
    evidence_paths = {"migration": context.migration_path}
    for filename, approved_hash in prerequisites.items():
        prerequisite_path = pathlib.Path(context.prerequisite_paths[filename])
        if prerequisite_path.name != filename:
            raise ApprovalRejected(f"prerequisite filename differs: {filename}")
        evidence_paths[f"prerequisite:{filename}"] = prerequisite_path

    if set(context.artifact_paths) != set(ARTIFACT_FIELDS):
        raise ApprovalRejected("evidence artifact set differs from policy")
    for artifact in ARTIFACT_FIELDS:
        path = context.artifact_paths[artifact]
        if path is None:
            raise ApprovalRejected(f"required evidence artifact is missing: {artifact}")
        evidence_paths[artifact] = path

    snapshots = _read_evidence_snapshots(evidence_paths)
    _require_equal(
        hashlib.sha256(snapshots["migration"]).hexdigest(),
        migration["sha256"],
        "migration checksum",
    )
    for filename, approved_hash in prerequisites.items():
        _require_equal(
            hashlib.sha256(snapshots[f"prerequisite:{filename}"]).hexdigest(),
            approved_hash,
            f"prerequisite checksum for {filename}",
        )

    for artifact, record_key in ARTIFACT_FIELDS.items():
        _require_equal(
            hashlib.sha256(snapshots[artifact]).hexdigest(),
            record["config_sha256"] if artifact == "config"
            else record["evidence"][record_key],
            f"{artifact} checksum",
        )
    _verify_preflight_report(
        snapshots["preflight_report"], record, context, now, policy
    )
    _verify_schema_gate_report(
        snapshots["schema_gate_report"], record, context, now, policy
    )

    verified = object.__new__(VerifiedApproval)
    issuer_token = object()

    def is_verifier_issued(candidate):
        return getattr(candidate, "_issuer_token", None) is issuer_token

    object.__setattr__(verified, "_issuer_token", issuer_token)
    object.__setattr__(verified, "_issuer_check", is_verifier_issued)
    record_bytes = memoryview(record_bytes).tobytes()
    envelope_bytes = memoryview(envelope_bytes).tobytes()
    object.__setattr__(verified, "_record_bytes", record_bytes)
    object.__setattr__(verified, "_envelope_bytes", envelope_bytes)
    object.__setattr__(
        verified, "_record_digest", hashlib.sha256(envelope_bytes).hexdigest()
    )
    object.__setattr__(verified, "_approval_id", record["approval_id"])
    object.__setattr__(verified, "_capability_id", secrets.token_hex(32))
    immutable_snapshots = MappingProxyType(
        {
            name: memoryview(content).tobytes()
            for name, content in snapshots.items()
        }
    )
    object.__setattr__(verified, "_evidence_snapshot", immutable_snapshots)
    object.__setattr__(
        verified,
        "_evidence_digests",
        MappingProxyType(
            {
                name: hashlib.sha256(content).hexdigest()
                for name, content in immutable_snapshots.items()
            }
        ),
    )
    verified._assert_valid()
    return verified


def verify_approval(envelope, context, ledger, signer, now=None, policy=None):
    """Validate evidence and observe an unused APPROVED ledger entry.

    This read-only check is advisory; reserve with verify_and_reserve() to avoid
    relying on the state observed here.
    """
    if ledger is None:
        raise ApprovalRejected("an approval ledger is required")
    record = validate_approval_evidence(
        envelope,
        context,
        signer,
        now=now,
        policy=policy,
    )
    approval_state = ledger.current_state(record["approval_id"])
    if approval_state != "APPROVED":
        raise ApprovalRejected(
            f"approval is not unused and approved in the ledger: {approval_state or 'missing'}"
        )
    _require_equal(
        ledger.record_digest(record.approval_id),
        record.record_digest,
        "stored approval record",
    )
    return record


def verify_and_reserve(envelope, context, ledger, signer, now=None, policy=None):
    """Revalidate signed evidence and atomically reserve its ledger entry."""
    from .ledger import ApprovalExpired, ApprovalLedgerError

    if ledger is None:
        raise ApprovalRejected("an approval ledger is required")
    try:
        return ledger.verify_and_reserve(
            envelope, context, signer, at=now, policy=policy
        )
    except ApprovalRejected:
        raise
    except (ApprovalExpired, ApprovalLedgerError) as exc:
        raise ApprovalRejected(str(exc)) from exc
