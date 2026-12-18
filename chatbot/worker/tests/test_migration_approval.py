"""Synthetic-only tests for migration approval verification and single use."""

import copy
import hashlib
import json
import pathlib
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from unittest.mock import patch


WORKER_ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS_ROOT = WORKER_ROOT / "tools"
sys.path.insert(0, str(TOOLS_ROOT))

from migration_approval.approval_record import (  # noqa: E402
    canonical_envelope_bytes,
    canonical_record_bytes,
)
from migration_approval.ledger import ApprovalExpired, ApprovalLedgerError  # noqa: E402
from migration_approval.verifier import (  # noqa: E402
    MAX_EVIDENCE_FILE_BYTES,
    ApprovalRejected,
    VerifiedApproval,
    validate_approval_evidence,
    verify_approval,
    verify_and_reserve,
)
from migration_approval import verifier as approval_verifier  # noqa: E402
from migration_approval_fixtures import (  # noqa: E402
    NOW,
    create_synthetic_approval,
    sign_record,
)


class MigrationApprovalTests(unittest.TestCase):
    def setUp(self):
        self.clock_patcher = patch("migration_approval.ledger.datetime")
        self.clock = self.clock_patcher.start()
        self.clock.now.return_value = NOW
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.approval = create_synthetic_approval(self.root)

    def tearDown(self):
        self.temp.cleanup()
        self.clock_patcher.stop()

    def verify(self, approval=None, context=None, ledger=None, now=NOW):
        approval = approval or self.approval
        return verify_approval(
            approval.envelope,
            context or approval.context,
            approval.ledger if ledger is None else ledger,
            approval.signer,
            now=now,
        )

    def verified_snapshot(self, approval=None, context=None, now=NOW):
        approval = approval or self.approval
        return validate_approval_evidence(
            approval.envelope,
            context or approval.context,
            approval.signer,
            now=now,
        )

    def test_valid_synthetic_approval_and_canonical_serialization(self):
        self.assertEqual(self.verify()["approval_id"], self.approval.record["approval_id"])
        reordered = dict(reversed(list(self.approval.record.items())))
        self.assertEqual(
            canonical_record_bytes(self.approval.record),
            canonical_record_bytes(reordered),
        )
        envelope_reordered = {
            "signature": self.approval.envelope["signature"],
            "record": reordered,
        }
        self.assertEqual(
            canonical_envelope_bytes(self.approval.envelope),
            canonical_envelope_bytes(envelope_reordered),
        )

    def test_invalid_signature_is_rejected(self):
        envelope = copy.deepcopy(self.approval.envelope)
        envelope["signature"]["value"] = "0" * 64
        with self.assertRaisesRegex(ApprovalRejected, "signature is invalid"):
            verify_approval(
                envelope, self.approval.context, self.approval.ledger,
                self.approval.signer, now=NOW
            )

    def test_verifier_requires_ledger_for_single_use_validation(self):
        with self.assertRaisesRegex(ApprovalRejected, "ledger is required"):
            verify_approval(
                self.approval.envelope,
                self.approval.context,
                None,
                self.approval.signer,
                now=NOW,
            )

    def test_modified_approval_record_is_rejected(self):
        envelope = copy.deepcopy(self.approval.envelope)
        envelope["record"]["schema_fingerprint"] = "f" * 64
        with self.assertRaisesRegex(ApprovalRejected, "signature is invalid"):
            verify_approval(
                envelope, self.approval.context, self.approval.ledger,
                self.approval.signer, now=NOW
            )

    def test_resigned_record_cannot_replace_the_registered_record(self):
        record = copy.deepcopy(self.approval.record)
        record["approver"]["role"] = "synthetic-altered-role"
        envelope = sign_record(record, self.approval.signer)
        with self.assertRaisesRegex(ApprovalRejected, "stored approval record"):
            verify_approval(
                envelope,
                self.approval.context,
                self.approval.ledger,
                self.approval.signer,
                now=NOW,
            )

    def test_private_seal_forgery_cannot_create_a_usable_capability(self):
        self.assertFalse(hasattr(approval_verifier, "_VERIFIED_APPROVAL_SEAL"))
        with self.assertRaises(AttributeError):
            getattr(approval_verifier, "_VERIFIED_APPROVAL_SEAL")
        with self.assertRaisesRegex(TypeError, "created by the verifier"):
            VerifiedApproval(
                canonical_record_bytes(self.approval.record),
                canonical_envelope_bytes(self.approval.envelope),
                self.approval.record["approval_id"],
                "d" * 64,
                {},
            )

        unissued = object.__new__(VerifiedApproval)
        for operation in (
            lambda: self.approval.ledger._require_verified(unissued),
            lambda: self.approval.ledger.reserve(unissued, at=NOW),
            lambda: self.approval.ledger.start_execution(unissued, at=NOW),
            lambda: self.approval.ledger.mark_succeeded(unissued, at=NOW),
        ):
            with self.subTest(operation=operation):
                with self.assertRaises(ApprovalLedgerError):
                    operation()

        self.assertEqual(
            self.approval.ledger.current_state(self.approval.record["approval_id"]),
            "APPROVED",
        )
        self.assertEqual(
            [event[0] for event in self.approval.ledger.events(self.approval.record["approval_id"])],
            ["DRAFT", "APPROVED"],
        )

    def test_wrong_target_identity_and_environment_are_rejected(self):
        mismatches = (
            ("D1 database UUID", replace(self.approval.context, d1_database_id="00000000-0000-4000-8000-000000000004")),
            ("Cloudflare account ID", replace(self.approval.context, cloudflare_account_id="synthetic-account-002")),
            ("target environment", replace(self.approval.context, target_environment="synthetic-production")),
        )
        for expected_message, context in mismatches:
            with self.subTest(target=expected_message):
                with self.assertRaisesRegex(ApprovalRejected, expected_message):
                    self.verify(context=context)

    def test_changed_migration_checksum_is_rejected(self):
        path = self.approval.files["migration"]
        path.write_bytes(path.read_bytes() + b"\n-- synthetic change")
        with self.assertRaisesRegex(ApprovalRejected, "migration checksum"):
            self.verify()

    def test_changed_prerequisite_checksum_is_rejected(self):
        name, path = next(iter(self.approval.prerequisite_paths.items()))
        path.write_bytes(path.read_bytes() + b"\n-- synthetic change")
        with self.assertRaisesRegex(ApprovalRejected, f"prerequisite checksum for {name}"):
            self.verify()

    def test_applied_prerequisite_state_mismatch_is_rejected(self):
        applied = dict(self.approval.context.applied_prerequisites)
        name = next(iter(applied))
        applied[name] = "0" * 64
        context = replace(self.approval.context, applied_prerequisites=applied)
        with self.assertRaisesRegex(ApprovalRejected, "applied prerequisite state"):
            self.verify(context=context)

    def test_changed_configuration_manifest_and_checker_checksums_are_rejected(self):
        for artifact in (
            "config",
            "manifest",
            "preflight_tool",
            "schema_gate_tool",
        ):
            with self.subTest(artifact=artifact):
                path = self.approval.files[artifact]
                original = path.read_bytes()
                path.write_bytes(original + b"\nsynthetic modification")
                with self.assertRaisesRegex(ApprovalRejected, f"{artifact} checksum"):
                    self.verify()
                path.write_bytes(original)

    def test_changed_preflight_and_schema_gate_reports_are_rejected(self):
        for artifact in ("preflight_report", "schema_gate_report"):
            with self.subTest(artifact=artifact):
                path = self.approval.files[artifact]
                original = path.read_bytes()
                path.write_bytes(original + b"\nsynthetic modification")
                with self.assertRaisesRegex(ApprovalRejected, f"{artifact} checksum"):
                    self.verify()
                path.write_bytes(original)

    def test_report_replacement_after_snapshot_cannot_change_parsed_bytes(self):
        report_path = self.approval.files["preflight_report"]
        original = report_path.read_bytes()
        original_reader = approval_verifier._read_report

        def replace_before_parse(contents, label):
            if label == "preflight":
                report_path.write_text('{"overall":"BLOCKED"}', encoding="utf-8")
            return original_reader(contents, label)

        with patch.object(
            approval_verifier, "_read_report", side_effect=replace_before_parse
        ):
            verified = self.verified_snapshot()

        self.assertEqual(
            verified.evidence_snapshot["preflight_report"],
            original,
        )
        self.assertEqual(
            verified.evidence_digests["preflight_report"],
            hashlib.sha256(original).hexdigest(),
        )
        self.assertNotEqual(report_path.read_bytes(), original)
        self.approval.ledger.reserve(verified, at=NOW)
        self.assertEqual(
            self.approval.ledger.current_state(verified.approval_id),
            "RESERVED",
        )

    def test_evidence_replacement_after_verification_uses_immutable_snapshot(self):
        verified = self.verified_snapshot()
        original = verified.evidence_snapshot["preflight_report"]
        report_path = self.approval.files["preflight_report"]
        report_path.write_text('{"overall":"BLOCKED"}', encoding="utf-8")

        self.approval.ledger.reserve(verified, at=NOW)

        self.assertEqual(
            verified.evidence_snapshot["preflight_report"],
            original,
        )
        self.assertEqual(
            self.approval.ledger.current_state(verified.approval_id),
            "RESERVED",
        )

    def test_symlink_and_path_traversal_evidence_are_rejected(self):
        symlink = self.root / "config-link.artifact"
        symlink.symlink_to(self.approval.files["config"])
        symlink_context = replace(
            self.approval.context,
            artifact_paths={
                **self.approval.context.artifact_paths,
                "config": symlink,
            },
        )
        with self.assertRaisesRegex(ApprovalRejected, "missing or unsafe"):
            self.verified_snapshot(context=symlink_context)

        traversal_path = (
            self.root / "unused" / ".." / self.approval.files["config"].name
        )
        traversal_context = replace(
            self.approval.context,
            artifact_paths={
                **self.approval.context.artifact_paths,
                "config": traversal_path,
            },
        )
        with self.assertRaisesRegex(ApprovalRejected, "contains traversal"):
            self.verified_snapshot(context=traversal_context)

    def test_missing_malformed_and_oversized_evidence_fail_closed(self):
        missing_context = replace(
            self.approval.context,
            artifact_paths={
                **self.approval.context.artifact_paths,
                "config": self.root / "missing-config.artifact",
            },
        )
        with self.assertRaisesRegex(ApprovalRejected, "missing or unsafe"):
            self.verified_snapshot(context=missing_context)

        malformed = create_synthetic_approval(
            self.root / "malformed-report",
            approval_id="a2345678-1234-4234-8234-123456789abc",
            register=False,
        )
        malformed_report = malformed.files["preflight_report"]
        malformed_report.write_bytes(b'{"checks":')
        malformed_record = copy.deepcopy(malformed.record)
        malformed_record["evidence"]["preflight_report_sha256"] = hashlib.sha256(
            malformed_report.read_bytes()
        ).hexdigest()
        malformed_envelope = sign_record(malformed_record, malformed.signer)
        with self.assertRaisesRegex(ApprovalRejected, "invalid JSON"):
            validate_approval_evidence(
                malformed_envelope, malformed.context, malformed.signer, now=NOW
            )

        oversized = create_synthetic_approval(
            self.root / "oversized-evidence",
            approval_id="b2345678-1234-4234-8234-123456789abc",
            register=False,
        )
        config_path = oversized.files["config"]
        config_path.write_bytes(b"x" * (MAX_EVIDENCE_FILE_BYTES + 1))
        oversized_record = copy.deepcopy(oversized.record)
        oversized_record["config_sha256"] = hashlib.sha256(
            config_path.read_bytes()
        ).hexdigest()
        oversized_envelope = sign_record(oversized_record, oversized.signer)
        with self.assertRaisesRegex(ApprovalRejected, "exceeds the size limit"):
            validate_approval_evidence(
                oversized_envelope, oversized.context, oversized.signer, now=NOW
            )

    def test_capability_is_independent_of_mutated_source_envelope(self):
        verified = self.verified_snapshot()
        original_envelope = verified.canonical_envelope
        original_role = verified["approver"]["role"]
        original_evidence = dict(verified.evidence_snapshot)

        other = create_synthetic_approval(
            self.root / "other-approval",
            approval_id="c2345678-1234-4234-8234-123456789abc",
        )
        with self.assertRaisesRegex(ApprovalLedgerError, "not in APPROVED"):
            other.ledger.reserve(verified, at=NOW)
        self.assertEqual(
            other.ledger.current_state(other.record["approval_id"]),
            "APPROVED",
        )

        self.approval.envelope["record"]["approver"]["role"] = "changed-after-verification"
        self.approval.envelope["signature"]["value"] = "0" * 64
        self.assertEqual(verified.canonical_envelope, original_envelope)
        self.assertEqual(verified["approver"]["role"], original_role)
        self.assertEqual(dict(verified.evidence_snapshot), original_evidence)
        verified._assert_valid()

        with self.assertRaisesRegex(ApprovalRejected, "signature is invalid"):
            validate_approval_evidence(
                self.approval.envelope,
                self.approval.context,
                self.approval.signer,
                now=NOW,
            )

        self.approval.ledger.reserve(verified, at=NOW)
        self.approval.ledger.start_execution(verified, at=NOW)
        self.approval.ledger.mark_succeeded(verified, at=NOW)
        self.assertEqual(
            self.approval.ledger.current_state(self.approval.record["approval_id"]),
            "SUCCEEDED",
        )

    def test_concurrent_source_envelope_mutation_cannot_change_reservation_record(self):
        verified = self.verified_snapshot()
        ledger = self.approval.ledger
        original_expiry_reader = ledger._record_expires_at
        entered = threading.Event()
        continue_reservation = threading.Event()

        def pause_before_append(connection, approval_id):
            entered.set()
            if not continue_reservation.wait(timeout=5):
                raise TimeoutError("test did not release paused reservation")
            return original_expiry_reader(connection, approval_id)

        with patch.object(
            ledger, "_record_expires_at", side_effect=pause_before_append
        ):
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(ledger.reserve, verified, at=NOW)
                self.assertTrue(entered.wait(timeout=5))
                self.approval.envelope["record"]["approver"]["role"] = (
                    "concurrent-source-mutation"
                )
                self.approval.envelope["signature"]["value"] = "0" * 64
                continue_reservation.set()
                future.result(timeout=10)

        self.assertEqual(ledger.current_state(verified.approval_id), "RESERVED")
        self.assertEqual(
            verified["approver"]["role"],
            "synthetic-reviewer",
        )
        self.assertEqual(
            json.loads(verified.canonical_envelope)["record"]["approval_id"],
            verified.approval_id,
        )

    def test_capability_rejects_internal_record_envelope_and_evidence_inconsistency(self):
        corruptions = (
            ("_record_bytes", b"{}"),
            ("_envelope_bytes", b"{}"),
            ("_evidence_snapshot", {}),
            ("_evidence_digests", {}),
        )
        for field, corrupt_value in corruptions:
            with self.subTest(field=field):
                verified = self.verified_snapshot()
                object.__setattr__(verified, field, corrupt_value)
                with self.assertRaisesRegex(
                    ApprovalRejected, "verified approval capability"
                ):
                    verified._assert_valid()

    def test_signed_report_context_must_match_target_and_database(self):
        mismatches = (
            ("database_unchanged", False, "does not prove database_unchanged"),
            ("target", {"environment": "synthetic-production"}, "report target"),
            ("database_fingerprint", "0" * 64, "database fingerprint"),
            ("schema_fingerprint", "0" * 64, "schema fingerprint"),
            ("inspection.timestamp", "2026-12-15T12:00:00Z", "newer than signed"),
        )
        for index, (field, value, message) in enumerate(mismatches):
            with self.subTest(field=field):
                approval = create_synthetic_approval(
                    self.root / f"report-context-{index}",
                    approval_id=f"92345678-1234-4234-8234-123456789ab{index}",
                    register=False,
                )
                report_path = approval.files["preflight_report"]
                report = json.loads(report_path.read_text())
                if field.startswith("inspection."):
                    report["inspection"][field.split(".", 1)[1]] = value
                else:
                    report[field] = value
                report_path.write_text(json.dumps(report, sort_keys=True))
                record = copy.deepcopy(approval.record)
                record["evidence"]["preflight_report_sha256"] = hashlib.sha256(
                    report_path.read_bytes()
                ).hexdigest()
                envelope = sign_record(record, approval.signer)
                with self.assertRaisesRegex(ApprovalRejected, message):
                    validate_approval_evidence(
                        envelope,
                        approval.context,
                        approval.signer,
                        now=NOW,
                    )

    def test_changed_schema_or_migration_state_fingerprint_is_rejected(self):
        contexts = (
            replace(self.approval.context, schema_fingerprint="a" * 64),
            replace(self.approval.context, migration_state_fingerprint="b" * 64),
        )
        for context in contexts:
            with self.subTest(context=context):
                with self.assertRaises(ApprovalRejected):
                    self.verify(context=context)

    def test_expired_approval_is_rejected(self):
        expires = NOW - timedelta(minutes=1)
        expired = create_synthetic_approval(
            self.root / "expired",
            approval_id="22345678-1234-4234-8234-123456789abc",
            expires_at=expires,
            register=False,
        )
        with self.assertRaisesRegex(ApprovalRejected, "expired"):
            self.verify(approval=expired)

    def test_revoked_approval_is_rejected(self):
        verified = self.verified_snapshot()
        self.approval.ledger.revoke(
            self.approval.record["approval_id"],
            self.approval.record_digest,
            at=NOW,
        )
        with self.assertRaisesRegex(ApprovalRejected, "REVOKED"):
            self.verify()
        with self.assertRaisesRegex(ApprovalLedgerError, "not in APPROVED"):
            self.approval.ledger.reserve(verified, at=NOW)

    def test_required_fields_approval_id_and_version_are_validated(self):
        missing = copy.deepcopy(self.approval.envelope)
        del missing["record"]["runner"]
        unsupported = copy.deepcopy(self.approval.envelope)
        unsupported["record"]["record_version"] = 3
        malformed_id = copy.deepcopy(self.approval.envelope)
        malformed_id["record"]["approval_id"] = "not-a-uuid"
        for envelope, message in (
            (missing, "missing fields"),
            (unsupported, "unsupported approval record version"),
            (malformed_id, "canonical UUID"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ApprovalRejected, message):
                    validate_approval_evidence(
                        envelope, self.approval.context,
                        self.approval.signer, now=NOW
                    )

    def test_invalid_timestamps_are_rejected(self):
        record = copy.deepcopy(self.approval.record)
        record["inspected_at"] = "2026-12-15T11:45:00+00:00"
        envelope = {
            "record": record,
            "signature": copy.deepcopy(self.approval.envelope["signature"]),
        }
        with self.assertRaisesRegex(ApprovalRejected, "ending in Z"):
            validate_approval_evidence(
                envelope, self.approval.context,
                self.approval.signer, now=NOW
            )

    def test_inconsistent_timestamps_are_rejected(self):
        record = copy.deepcopy(self.approval.record)
        record["approved_at"] = record["expires_at"]
        envelope = {
            "record": record,
            "signature": copy.deepcopy(self.approval.envelope["signature"]),
        }
        with self.assertRaisesRegex(ApprovalRejected, "timestamps are inconsistent"):
            validate_approval_evidence(
                envelope, self.approval.context,
                self.approval.signer, now=NOW
            )

    def test_wildcard_or_broader_scope_is_rejected(self):
        wildcard = copy.deepcopy(self.approval.record)
        wildcard["scope"]["target_environment"] = "*"
        broad_scope = copy.deepcopy(self.approval.record)
        broad_scope["scope"]["migration_filename"] = "0004_*.sql"
        mismatched_scope = copy.deepcopy(self.approval.record)
        mismatched_scope["scope"]["d1_database_id"] = "00000000-0000-4000-8000-000000000004"
        for record in (wildcard, broad_scope, mismatched_scope):
            envelope = {
                "record": record,
                "signature": copy.deepcopy(self.approval.envelope["signature"]),
            }
            with self.subTest(scope=record["scope"]):
                with self.assertRaises(ApprovalRejected):
                    validate_approval_evidence(
                        envelope, self.approval.context,
                        self.approval.signer, now=NOW
                    )

    def test_blocking_findings_prevent_approval_use(self):
        preflight = create_synthetic_approval(
            self.root / "blocking-preflight",
            approval_id="42345678-1234-4234-8234-123456789abc",
            preflight_status="BLOCKED",
            register=False,
        )
        with self.assertRaisesRegex(ApprovalRejected, "preflight report is not clear"):
            self.verify(approval=preflight)
        gate = create_synthetic_approval(
            self.root / "blocking-schema-gate",
            approval_id="52345678-1234-4234-8234-123456789abc",
            schema_gate_status="BLOCKED",
            register=False,
        )
        with self.assertRaisesRegex(ApprovalRejected, "schema-gate report is not clear"):
            self.verify(approval=gate)
        failed_preflight_check = create_synthetic_approval(
            self.root / "failed-preflight-check",
            approval_id="72345678-1234-4234-8234-123456789abc",
            preflight_failed_check=True,
            register=False,
        )
        with self.assertRaisesRegex(ApprovalRejected, "blocking or incomplete checks"):
            self.verify(approval=failed_preflight_check)
        failed_gate_check = create_synthetic_approval(
            self.root / "failed-schema-gate-check",
            approval_id="82345678-1234-4234-8234-123456789abc",
            schema_gate_failed_check=True,
            register=False,
        )
        with self.assertRaisesRegex(ApprovalRejected, "blocking or incomplete checks"):
            self.verify(approval=failed_gate_check)

    def test_successful_reservation_and_duplicate_reservation_rejection(self):
        verified = verify_and_reserve(
            self.approval.envelope,
            self.approval.context,
            self.approval.ledger,
            self.approval.signer,
            now=NOW,
        )
        self.assertEqual(
            self.approval.ledger.current_state(self.approval.record["approval_id"]),
            "RESERVED",
        )
        with self.assertRaisesRegex(ApprovalLedgerError, "not in APPROVED"):
            self.approval.ledger.reserve(verified, at=NOW)

    def test_direct_reservation_and_execution_calls_require_verified_capability(self):
        approval_id = self.approval.record["approval_id"]
        with self.assertRaises(TypeError):
            self.approval.ledger.reserve(
                approval_id, self.approval.record_digest, at=NOW
            )
        with self.assertRaisesRegex(
            ApprovalLedgerError, "verified reservation/execution APIs"
        ):
            self.approval.ledger.transition(
                approval_id, "RESERVED", self.approval.record_digest, at=NOW
            )

        verified = verify_and_reserve(
            self.approval.envelope,
            self.approval.context,
            self.approval.ledger,
            self.approval.signer,
            now=NOW,
        )
        different_capability = self.verified_snapshot()
        with self.assertRaises(TypeError):
            self.approval.ledger.start_execution(
                approval_id, self.approval.record_digest, at=NOW
            )
        with self.assertRaisesRegex(
            ApprovalLedgerError, "does not match this reservation"
        ):
            self.approval.ledger.start_execution(different_capability, at=NOW)
        self.assertEqual(self.approval.ledger.current_state(approval_id), "RESERVED")
        self.approval.ledger.start_execution(verified, at=NOW)
        with self.assertRaisesRegex(
            ApprovalLedgerError, "does not match this reservation"
        ):
            self.approval.ledger.mark_succeeded(different_capability, at=NOW)
        self.approval.ledger.mark_succeeded(verified, at=NOW)

    def test_verify_and_reserve_rechecks_evidence_before_reserving(self):
        self.verify()
        report = self.approval.files["preflight_report"]
        report.write_bytes(report.read_bytes() + b"\nchanged after verification")
        with self.assertRaisesRegex(ApprovalRejected, "preflight_report checksum"):
            verify_and_reserve(
                self.approval.envelope,
                self.approval.context,
                self.approval.ledger,
                self.approval.signer,
                now=NOW,
            )
        self.assertEqual(
            self.approval.ledger.current_state(self.approval.record["approval_id"]),
            "APPROVED",
        )

    def test_successful_lifecycle_consumes_approval(self):
        approval_id = self.approval.record["approval_id"]
        verified = verify_and_reserve(
            self.approval.envelope,
            self.approval.context,
            self.approval.ledger,
            self.approval.signer,
            now=NOW,
        )
        self.approval.ledger.start_execution(verified, at=NOW)
        self.approval.ledger.mark_succeeded(
            verified, at=NOW
        )
        self.assertEqual(self.approval.ledger.current_state(approval_id), "SUCCEEDED")
        with self.assertRaisesRegex(ApprovalRejected, "SUCCEEDED"):
            self.verify()
        with self.assertRaisesRegex(ApprovalLedgerError, "not in APPROVED"):
            self.approval.ledger.reserve(verified, at=NOW)

    def test_concurrent_reservation_attempts_have_one_winner(self):
        barrier = threading.Barrier(3)
        attempting = (threading.Event(), threading.Event())
        verified = self.verified_snapshot()
        blocker = self.approval.ledger._connect()
        blocker.execute("BEGIN IMMEDIATE")

        def reserve_once(index):
            barrier.wait(timeout=5)
            attempting[index].set()
            try:
                self.approval.ledger.reserve(
                    verified, at=NOW
                )
                return "reserved"
            except ApprovalLedgerError:
                return "rejected"

        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                futures = [executor.submit(reserve_once, index) for index in range(2)]
                barrier.wait(timeout=5)
                self.assertTrue(attempting[0].wait(timeout=5))
                self.assertTrue(attempting[1].wait(timeout=5))
                time.sleep(0.05)
                blocker.commit()
                results = [future.result(timeout=10) for future in futures]
        finally:
            if blocker.in_transaction:
                blocker.rollback()
            blocker.close()
        self.assertCountEqual(results, ["reserved", "rejected"])
        reserved_events = [
            event for event in self.approval.ledger.events(self.approval.record["approval_id"])
            if event[0] == "RESERVED"
        ]
        self.assertEqual(len(reserved_events), 1)

    def test_concurrent_verify_and_reserve_has_one_winner(self):
        barrier = threading.Barrier(2)

        def verify_and_reserve_once():
            barrier.wait(timeout=5)
            try:
                verify_and_reserve(
                    self.approval.envelope,
                    self.approval.context,
                    self.approval.ledger,
                    self.approval.signer,
                    now=NOW,
                )
                return "reserved"
            except ApprovalRejected:
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: verify_and_reserve_once(), range(2)))
        self.assertCountEqual(results, ["reserved", "rejected"])
        self.assertEqual(
            self.approval.ledger.current_state(self.approval.record["approval_id"]),
            "RESERVED",
        )

    def test_invalid_state_transitions_are_rejected(self):
        approval_id = self.approval.record["approval_id"]
        with self.assertRaises(TypeError):
            self.approval.ledger.mark_succeeded(
                approval_id, self.approval.record_digest, at=NOW
            )
        verified = verify_and_reserve(
            self.approval.envelope,
            self.approval.context,
            self.approval.ledger,
            self.approval.signer,
            now=NOW,
        )
        with self.assertRaisesRegex(ApprovalLedgerError, "invalid approval state transition"):
            self.approval.ledger.mark_succeeded(verified, at=NOW)
        with self.assertRaisesRegex(ApprovalLedgerError, "invalid approval state transition"):
            self.approval.ledger.transition(
                approval_id, "APPROVED", self.approval.record_digest, at=NOW
            )
        with self.assertRaisesRegex(
            ApprovalLedgerError, "verified reservation/execution APIs"
        ):
            self.approval.ledger.transition(
                approval_id, "EXECUTING", self.approval.record_digest, at=NOW
            )
        with self.assertRaisesRegex(
            ApprovalLedgerError, "verified reservation/execution APIs"
        ):
            self.approval.ledger.transition(
                approval_id, "SUCCEEDED", self.approval.record_digest, at=NOW
            )
        self.assertEqual(verified.approval_id, approval_id)

    def test_ledger_rejects_non_monotonic_event_timestamps(self):
        approval_id = self.approval.record["approval_id"]
        earlier = NOW - timedelta(seconds=1)
        connection = self.approval.ledger._connect()
        with self.assertRaisesRegex(ApprovalLedgerError, "moved backwards"):
            self.approval.ledger._append(
                connection,
                approval_id,
                "RESERVED",
                self.approval.ledger._timestamp(earlier),
            )
        connection.close()
        self.assertEqual(self.approval.ledger.current_state(approval_id), "APPROVED")

    def test_crash_after_reservation_cannot_be_retried(self):
        approval_id = self.approval.record["approval_id"]
        verified = verify_and_reserve(
            self.approval.envelope,
            self.approval.context,
            self.approval.ledger,
            self.approval.signer,
            now=NOW,
        )
        self.assertEqual(self.approval.ledger.current_state(approval_id), "RESERVED")
        with self.assertRaises(ApprovalRejected):
            self.verify()
        with self.assertRaises(ApprovalLedgerError):
            self.approval.ledger.reserve(verified, at=NOW)
        self.approval.ledger.mark_unknown(
            approval_id, self.approval.record_digest, at=NOW
        )
        self.assertEqual(self.approval.ledger.current_state(approval_id), "UNKNOWN")

    def test_uncertain_execution_outcome_is_terminal_and_not_retried(self):
        approval_id = self.approval.record["approval_id"]
        verified = verify_and_reserve(
            self.approval.envelope,
            self.approval.context,
            self.approval.ledger,
            self.approval.signer,
            now=NOW,
        )
        self.approval.ledger.start_execution(verified, at=NOW)
        self.approval.ledger.mark_unknown(
            approval_id, self.approval.record_digest, at=NOW
        )
        self.assertEqual(self.approval.ledger.current_state(approval_id), "UNKNOWN")
        with self.assertRaises(ApprovalLedgerError):
            self.approval.ledger.reserve(verified, at=NOW)
        with self.assertRaises(ApprovalLedgerError):
            self.approval.ledger.transition(
                approval_id, "APPROVED", self.approval.record_digest, at=NOW
            )

    def test_failed_approval_cannot_be_reused(self):
        approval_id = self.approval.record["approval_id"]
        verified = self.verified_snapshot()
        self.approval.ledger.reserve(verified, at=NOW)
        self.approval.ledger.mark_failed(
            approval_id, self.approval.record_digest, at=NOW
        )
        self.assertEqual(self.approval.ledger.current_state(approval_id), "FAILED")
        with self.assertRaisesRegex(ApprovalLedgerError, "not in APPROVED"):
            self.approval.ledger.reserve(verified, at=NOW)
        with self.assertRaises(ApprovalLedgerError):
            self.approval.ledger.transition(
                approval_id, "APPROVED", self.approval.record_digest, at=NOW
            )

    def test_expiry_during_reservation_is_rejected_without_state_change(self):
        expires = NOW + timedelta(minutes=1)
        approval = create_synthetic_approval(
            self.root / "expires-before-reservation",
            approval_id="32345678-1234-4234-8234-123456789abc",
            expires_at=expires,
        )
        with self.assertRaises(ApprovalExpired):
            verified = validate_approval_evidence(
                approval.envelope, approval.context, approval.signer, now=NOW
            )
            with patch("migration_approval.ledger.datetime") as clock:
                clock.now.return_value = expires
                approval.ledger.reserve(verified, at=NOW)
        self.assertEqual(
            approval.ledger.current_state(approval.record["approval_id"]),
            "APPROVED",
        )

    def test_expiry_after_reservation_stops_execution(self):
        expires = NOW + timedelta(minutes=1)
        approval = create_synthetic_approval(
            self.root / "expires-before-execution",
            approval_id="62345678-1234-4234-8234-123456789abc",
            expires_at=expires,
        )
        verified = validate_approval_evidence(
            approval.envelope, approval.context, approval.signer, now=NOW
        )
        approval.ledger.reserve(verified, at=NOW)
        with self.assertRaises(ApprovalExpired):
            with patch("migration_approval.ledger.datetime") as clock:
                clock.now.return_value = expires
                approval.ledger.start_execution(verified, at=NOW)
        self.assertEqual(
            approval.ledger.current_state(approval.record["approval_id"]),
            "RESERVED",
        )

    def test_ledger_events_are_append_only(self):
        connection = self.approval.ledger._connect()
        try:
            with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid approval event transition"):
                connection.execute(
                    "INSERT INTO approval_events"
                    "(approval_id,event_type,event_at,details_json) "
                    "VALUES(?,?,?,?)",
                    (
                        self.approval.record["approval_id"],
                        "SUCCEEDED",
                        self.approval.ledger._timestamp(NOW),
                        "{}",
                    ),
                )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "append-only"):
                connection.execute(
                    "UPDATE approval_events SET event_type='DRAFT' WHERE event_id=1"
                )
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
