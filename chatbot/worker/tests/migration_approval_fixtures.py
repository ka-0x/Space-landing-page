"""Synthetic-only evidence and signing helpers for migration approval tests."""

import hashlib
import hmac
import json
import pathlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from migration_approval.approval_record import canonical_record_bytes
from migration_approval.approval_record import envelope_sha256
from migration_approval.ledger import ApprovalLedger
from migration_approval.verifier import (
    ApprovalContext,
    REQUIRED_PREFLIGHT_CHECKS,
    REQUIRED_SCHEMA_GATE_CHECKS,
)


NOW = datetime(2026, 12, 15, 11, 55, tzinfo=timezone.utc)
TEST_KEY = b"synthetic-only-key-never-use-for-real-approval"
ALGORITHM = "HMAC-SHA256-TEST-ONLY"
KEY_ID = "synthetic-fixture-key"
PREREQUISITE_NAMES = (
    "0001_visitor_management.sql",
    "0002_security_remediation.sql",
)


class SyntheticHmacSigner:
    """Test-only HMAC signer; not a production approval implementation."""

    algorithm = ALGORITHM
    key_id = KEY_ID

    def sign(self, canonical_record):
        return hmac.new(TEST_KEY, canonical_record, hashlib.sha256).hexdigest()

    def verify(self, canonical_record, signature_hex):
        return hmac.compare_digest(self.sign(canonical_record), signature_hex)


def _write(path, value):
    path.write_bytes(("synthetic-fixture:" + value).encode("utf-8"))
    return path


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sign_record(record, signer):
    return {
        "record": record,
        "signature": {
            "algorithm": signer.algorithm,
            "key_id": signer.key_id,
            "value": signer.sign(canonical_record_bytes(record)),
        },
    }


@dataclass
class SyntheticApproval:
    signer: SyntheticHmacSigner
    record: dict
    envelope: dict
    context: ApprovalContext
    ledger: ApprovalLedger
    record_digest: str
    files: dict
    prerequisite_paths: dict


def create_synthetic_approval(
    directory,
    approval_id="12345678-1234-4234-8234-123456789abc",
    expires_at=None,
    preflight_status="READY FOR HUMAN APPROVAL",
    schema_gate_status="READY FOR HUMAN APPROVAL",
    preflight_failed_check=False,
    schema_gate_failed_check=False,
    register=True,
):
    """Create fictional artifacts and a temporary, local approval ledger."""
    directory = pathlib.Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    file_values = {
        "config": "configuration-synthetic",
        "manifest": "manifest-synthetic",
        "preflight_tool": "preflight-tool-synthetic",
        "schema_gate_tool": "schema-gate-tool-synthetic",
    }
    files = {
        key: _write(directory / f"{key}.artifact", value)
        for key, value in file_values.items()
    }
    target = {
        "environment": "synthetic-staging",
        "cloudflare_account_id": "synthetic-account-001",
        "d1_database_id": "00000000-0000-4000-8000-000000000003",
    }
    database_fingerprint = hashlib.sha256(b"synthetic-database").hexdigest()
    schema_fingerprint = hashlib.sha256(b"synthetic-schema").hexdigest()
    report_inspected_at = (NOW - timedelta(minutes=10)).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")
    files["preflight_report"] = directory / "preflight-report.json"
    files["preflight_report"].write_text(
        json.dumps(
            {
                "overall": preflight_status,
                "target": target,
                "database_fingerprint": database_fingerprint,
                "schema_fingerprint": schema_fingerprint,
                "database_unchanged": True,
                "inspection": {"timestamp": report_inspected_at},
                "checks": [
                    {
                        "id": check_id,
                        "status": "pass"
                        if preflight_status == "READY FOR HUMAN APPROVAL"
                        and not preflight_failed_check
                        else "fail",
                    }
                    for check_id in sorted(REQUIRED_PREFLIGHT_CHECKS)
                ],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    files["schema_gate_report"] = directory / "schema-gate-report.json"
    files["schema_gate_report"].write_text(
        json.dumps(
            {
                "outcome": schema_gate_status,
                "target": target,
                "database_fingerprint": database_fingerprint,
                "schema_fingerprint": schema_fingerprint,
                "database_unchanged": True,
                "inspection_time": report_inspected_at,
                "integrity_checks": [
                    {
                        "id": check_id,
                        "status": "PASS"
                        if schema_gate_status == "READY FOR HUMAN APPROVAL"
                        and not schema_gate_failed_check
                        else "BLOCKED",
                    }
                    for check_id in sorted(REQUIRED_SCHEMA_GATE_CHECKS)
                ],
                "schema_comparison": {
                    "matches": schema_gate_status == "READY FOR HUMAN APPROVAL",
                    "missing": [],
                    "unexpected": [],
                    "changed": [],
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    files["migration"] = directory / "0003_kiosk_pairing_and_session_integrity.sql"
    _write(files["migration"], "migration-0003-synthetic")

    prerequisite_paths = {}
    prerequisites = []
    for name in PREREQUISITE_NAMES:
        path = _write(directory / name, f"prerequisite-{name}")
        prerequisite_paths[name] = path
        prerequisites.append({"filename": name, "sha256": _sha256(path)})

    worker = {"name": "synthetic-worker", "binding": "VMS_DB"}
    evidence = {
        f"{key}_sha256": _sha256(files[key])
        for key in (
            "manifest",
            "preflight_tool",
            "schema_gate_tool",
            "preflight_report",
            "schema_gate_report",
        )
    }
    approved_at = NOW - timedelta(minutes=5)
    record = {
        "record_version": 2,
        "approval_id": approval_id,
        "target": target,
        "worker": worker,
        "config_sha256": _sha256(files["config"]),
        "database_fingerprint": database_fingerprint,
        "schema_fingerprint": schema_fingerprint,
        "migration_state_fingerprint": hashlib.sha256(
            b"synthetic-migration-state"
        ).hexdigest(),
        "migration": {
            "filename": files["migration"].name,
            "sha256": _sha256(files["migration"]),
        },
        "prerequisites": prerequisites,
        "evidence": evidence,
        "inspected_at": (NOW - timedelta(minutes=10)).isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z"),
        "approved_at": approved_at.isoformat(timespec="microseconds").replace(
            "+00:00", "Z"
        ),
        "expires_at": (
            expires_at or NOW + timedelta(minutes=30)
        ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "approver": {"identity": "synthetic-approver", "role": "synthetic-reviewer"},
        "scope": {
            "target_environment": target["environment"],
            "cloudflare_account_id": target["cloudflare_account_id"],
            "d1_database_id": target["d1_database_id"],
            "migration_filename": files["migration"].name,
            "migration_sha256": _sha256(files["migration"]),
        },
        "runner": {"version": "synthetic-runner-1", "wrangler_version": "synthetic-wrangler-1"},
        "approval_status": "APPROVED",
    }
    signer = SyntheticHmacSigner()
    envelope = sign_record(record, signer)
    context = ApprovalContext(
        target_environment=target["environment"],
        cloudflare_account_id=target["cloudflare_account_id"],
        d1_database_id=target["d1_database_id"],
        worker_name=worker["name"],
        worker_binding=worker["binding"],
        database_fingerprint=database_fingerprint,
        schema_fingerprint=record["schema_fingerprint"],
        migration_state_fingerprint=record["migration_state_fingerprint"],
        migration_path=files["migration"],
        prerequisite_paths=prerequisite_paths,
        applied_prerequisites={
            item["filename"]: item["sha256"] for item in prerequisites
        },
        artifact_paths={
            key: files[key]
            for key in (
                "config",
                "manifest",
                "preflight_tool",
                "schema_gate_tool",
                "preflight_report",
                "schema_gate_report",
            )
        },
        runner_version=record["runner"]["version"],
        wrangler_version=record["runner"]["wrangler_version"],
    )
    ledger = ApprovalLedger(directory / "synthetic-approval-ledger.sqlite")
    if register:
        record_digest = ledger.register_approved(
            envelope, signer, context, at=NOW
        )
    else:
        record_digest = envelope_sha256(envelope)
    return SyntheticApproval(
        signer=signer,
        record=record,
        envelope=envelope,
        context=context,
        ledger=ledger,
        record_digest=record_digest,
        files=files,
        prerequisite_paths=prerequisite_paths,
    )
