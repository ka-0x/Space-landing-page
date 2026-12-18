"""Regression tests for expiry checks at reservation and execution time."""

import pathlib
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch


WORKER_ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOLS_ROOT = WORKER_ROOT / "tools"
sys.path.insert(0, str(TOOLS_ROOT))

from migration_approval.ledger import (  # noqa: E402
    ApprovalExpired,
    ApprovalLedgerError,
)
from migration_approval.verifier import (  # noqa: E402
    ApprovalRejected,
    validate_approval_evidence,
)
from migration_approval_fixtures import (  # noqa: E402
    NOW,
    create_synthetic_approval,
)


class ApprovalExpiryRegressionTests(unittest.TestCase):
    def setUp(self):
        self.clock_patcher = patch("migration_approval.ledger.datetime")
        self.clock = self.clock_patcher.start()
        self.clock.now.return_value = NOW

    def tearDown(self):
        self.clock_patcher.stop()

    def create_approval(self, directory):
        expires_at = NOW + timedelta(minutes=1)
        approval = create_synthetic_approval(
            directory,
            expires_at=expires_at,
        )
        verified = validate_approval_evidence(
            approval.envelope,
            approval.context,
            approval.signer,
            now=NOW,
        )
        return approval, verified, expires_at

    def test_expired_approval_cannot_be_reserved_with_stale_caller_time(self):
        with tempfile.TemporaryDirectory() as directory:
            approval, verified, expires_at = self.create_approval(directory)
            late = expires_at + timedelta(seconds=1)

            with patch("migration_approval.ledger.datetime") as clock:
                clock.now.return_value = late
                with self.assertRaises(ApprovalExpired):
                    approval.ledger.reserve(verified, at=NOW)

            self.assertEqual(
                approval.ledger.current_state(verified.approval_id),
                "APPROVED",
            )
            self.assertEqual(
                [event[0] for event in approval.ledger.events(verified.approval_id)],
                ["DRAFT", "APPROVED"],
            )

    def test_expired_approval_cannot_start_with_stale_caller_time(self):
        with tempfile.TemporaryDirectory() as directory:
            approval, verified, expires_at = self.create_approval(directory)
            approval.ledger.reserve(verified, at=NOW)
            late = expires_at + timedelta(seconds=1)

            with patch("migration_approval.ledger.datetime") as clock:
                clock.now.return_value = late
                with self.assertRaises(ApprovalExpired):
                    approval.ledger.start_execution(verified, at=NOW)

            self.assertEqual(
                approval.ledger.current_state(verified.approval_id),
                "RESERVED",
            )
            self.assertEqual(
                [event[0] for event in approval.ledger.events(verified.approval_id)],
                ["DRAFT", "APPROVED", "RESERVED"],
            )

    def test_expired_approval_cannot_be_reserved_by_alternate_verify_path(self):
        with tempfile.TemporaryDirectory() as directory:
            approval, _, expires_at = self.create_approval(directory)
            late = expires_at + timedelta(seconds=1)

            with patch("migration_approval.ledger.datetime") as clock:
                clock.now.return_value = late
                with self.assertRaises(ApprovalExpired):
                    approval.ledger.verify_and_reserve(
                        approval.envelope,
                        approval.context,
                        approval.signer,
                        at=NOW,
                    )

            self.assertEqual(
                approval.ledger.current_state(approval.record["approval_id"]),
                "APPROVED",
            )

    def test_expired_approval_cannot_be_registered_with_stale_caller_time(self):
        with tempfile.TemporaryDirectory() as directory:
            approval = create_synthetic_approval(directory, register=False)
            late = datetime.fromisoformat(
                approval.record["expires_at"].replace("Z", "+00:00")
            ) + timedelta(seconds=1)

            with patch("migration_approval.ledger.datetime") as clock:
                clock.now.return_value = late
                with self.assertRaises(ApprovalRejected):
                    approval.ledger.register_approved(
                        approval.envelope,
                        approval.signer,
                        approval.context,
                        at=NOW,
                    )

            self.assertIsNone(
                approval.ledger.current_state(approval.record["approval_id"])
            )

    def test_succeeded_transition_requires_verified_capability(self):
        with tempfile.TemporaryDirectory() as directory:
            approval = create_synthetic_approval(directory)
            verified = validate_approval_evidence(
                approval.envelope,
                approval.context,
                approval.signer,
                now=NOW,
            )
            approval.ledger.reserve(verified, at=NOW)
            approval.ledger.start_execution(verified, at=NOW)

            with self.assertRaises(ApprovalLedgerError):
                approval.ledger._transition_record(
                    verified.approval_id,
                    "SUCCEEDED",
                    verified.record_digest,
                    at=NOW,
                )

            self.assertEqual(
                approval.ledger.current_state(verified.approval_id),
                "EXECUTING",
            )
            self.assertEqual(
                [event[0] for event in approval.ledger.events(verified.approval_id)],
                ["DRAFT", "APPROVED", "RESERVED", "EXECUTING"],
            )


if __name__ == "__main__":
    unittest.main()
