"""Append-only SQLite event ledger for local synthetic approval testing."""

import hashlib
import json
import pathlib
import sqlite3
from datetime import datetime, timezone

from .approval_record import (
    ApprovalRecordError,
    canonical_envelope_bytes,
    format_utc_timestamp,
    parse_utc_timestamp,
)
from .signing import ApprovalSigner
from .verifier import (
    ApprovalContext,
    ApprovalRejected,
    VerifiedApproval,
    validate_approval_evidence,
)


class ApprovalLedgerError(RuntimeError):
    """Raised when an approval ledger operation is unsafe or invalid."""


class ApprovalExpired(ApprovalLedgerError):
    """Raised when an approval expires before reservation or execution."""


ALLOWED_TRANSITIONS = {
    "APPROVED": {"RESERVED", "REVOKED", "EXPIRED"},
    "RESERVED": {"REVOKED", "EXPIRED", "FAILED", "UNKNOWN"},
    "EXECUTING": {"SUCCEEDED", "FAILED", "UNKNOWN"},
}


class ApprovalLedger:
    """SQLite ledger intended only for synthetic local tests.

    Production must use a protected append-only service with atomic conditional
    updates; a local SQLite file is not a production trust boundary.
    """

    def __init__(self, path):
        self.path = pathlib.Path(path).expanduser()
        if self.path.is_symlink():
            raise ApprovalLedgerError("refusing a symlink approval ledger")
        self._initialize()

    def _connect(self):
        connection = sqlite3.connect(
            self.path,
            timeout=10,
            isolation_level=None,
        )
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        return connection

    def _initialize(self):
        connection = self._connect()
        try:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS approval_records (
                  approval_id TEXT PRIMARY KEY,
                  record_digest TEXT NOT NULL,
                  envelope_json TEXT NOT NULL,
                  expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approval_events (
                  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                  approval_id TEXT NOT NULL REFERENCES approval_records(approval_id),
                  event_type TEXT NOT NULL CHECK(event_type IN (
                    'DRAFT','APPROVED','RESERVED','EXECUTING','SUCCEEDED',
                    'REVOKED','EXPIRED','FAILED','UNKNOWN'
                  )),
                  event_at TEXT NOT NULL,
                  details_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_approval_events_latest
                  ON approval_events(approval_id, event_id DESC);
                CREATE TRIGGER IF NOT EXISTS approval_records_no_update
                BEFORE UPDATE ON approval_records
                BEGIN
                  SELECT RAISE(ABORT, 'approval records are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS approval_records_no_delete
                BEFORE DELETE ON approval_records
                BEGIN
                  SELECT RAISE(ABORT, 'approval records are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS approval_events_no_update
                BEFORE UPDATE ON approval_events
                BEGIN
                  SELECT RAISE(ABORT, 'approval events are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS approval_events_no_delete
                BEFORE DELETE ON approval_events
                BEGIN
                  SELECT RAISE(ABORT, 'approval events are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS approval_events_valid_transition
                BEFORE INSERT ON approval_events
                WHEN NOT (
                  (NEW.event_type='DRAFT' AND NOT EXISTS (
                    SELECT 1 FROM approval_events WHERE approval_id=NEW.approval_id
                  ))
                  OR (NEW.event_type='APPROVED' AND (
                    SELECT event_type FROM approval_events
                    WHERE approval_id=NEW.approval_id
                    ORDER BY event_id DESC LIMIT 1
                  )='DRAFT')
                  OR (NEW.event_type IN ('RESERVED','REVOKED','EXPIRED') AND (
                    SELECT event_type FROM approval_events
                    WHERE approval_id=NEW.approval_id
                    ORDER BY event_id DESC LIMIT 1
                  )='APPROVED')
                  OR (NEW.event_type IN ('EXECUTING','REVOKED','EXPIRED','FAILED','UNKNOWN') AND (
                    SELECT event_type FROM approval_events
                    WHERE approval_id=NEW.approval_id
                    ORDER BY event_id DESC LIMIT 1
                  )='RESERVED')
                  OR (NEW.event_type IN ('SUCCEEDED','FAILED','UNKNOWN') AND (
                    SELECT event_type FROM approval_events
                    WHERE approval_id=NEW.approval_id
                    ORDER BY event_id DESC LIMIT 1
                  )='EXECUTING')
                )
                BEGIN
                  SELECT RAISE(ABORT, 'invalid approval event transition');
                END;
                CREATE TRIGGER IF NOT EXISTS approval_events_monotonic_time
                BEFORE INSERT ON approval_events
                WHEN EXISTS (
                  SELECT 1 FROM approval_events
                  WHERE approval_id=NEW.approval_id AND event_at > NEW.event_at
                )
                BEGIN
                  SELECT RAISE(ABORT, 'approval event timestamp moved backwards');
                END;
                """
            )
        finally:
            connection.close()

    @staticmethod
    def _timestamp(value=None):
        value = value or datetime.now(timezone.utc)
        if value.tzinfo is None or value.utcoffset() != timezone.utc.utcoffset(value):
            raise ApprovalLedgerError("ledger timestamp must be timezone-aware UTC")
        return format_utc_timestamp(value)

    @staticmethod
    def _now():
        """Use the host clock for trust decisions; caller timestamps are never authoritative."""
        return datetime.now(timezone.utc)

    @staticmethod
    def _state(connection, approval_id):
        row = connection.execute(
            "SELECT event_type FROM approval_events "
            "WHERE approval_id=? ORDER BY event_id DESC LIMIT 1",
            (approval_id,),
        ).fetchone()
        return row[0] if row else None

    @staticmethod
    def _append(connection, approval_id, event_type, event_at, details=None):
        previous = connection.execute(
            "SELECT event_at FROM approval_events "
            "WHERE approval_id=? ORDER BY event_id DESC LIMIT 1",
            (approval_id,),
        ).fetchone()
        if previous and event_at < previous[0]:
            raise ApprovalLedgerError("approval event timestamp moved backwards")
        connection.execute(
            "INSERT INTO approval_events(approval_id,event_type,event_at,details_json) "
            "VALUES(?,?,?,?)",
            (
                approval_id,
                event_type,
                event_at,
                json.dumps(details or {}, sort_keys=True, separators=(",", ":")),
            ),
        )

    def register_approved(
        self,
        envelope,
        signer: ApprovalSigner,
        context: ApprovalContext,
        at=None,
    ):
        """Validate signed evidence, then register the immutable approval."""
        now = self._now()
        verified = validate_approval_evidence(
            envelope,
            context,
            signer,
            now=now,
        )
        self._require_verified(verified)
        envelope_bytes = verified.canonical_envelope

        approval_id = verified.approval_id
        event_at = self._timestamp(now)
        digest = verified.record_digest
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO approval_records"
                "(approval_id,record_digest,envelope_json,expires_at) VALUES(?,?,?,?)",
                (
                    approval_id,
                    digest,
                    envelope_bytes.decode("utf-8"),
                    verified["expires_at"],
                ),
            )
            self._append(connection, approval_id, "DRAFT", event_at, {"record_digest": digest})
            self._append(connection, approval_id, "APPROVED", event_at, {"record_digest": digest})
            verified._assert_valid()
            connection.commit()
        except sqlite3.IntegrityError as exc:
            raise ApprovalLedgerError("approval ID is already registered") from exc
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
        return digest

    def current_state(self, approval_id):
        connection = self._connect()
        try:
            return self._state(connection, approval_id)
        finally:
            connection.close()

    def record_digest(self, approval_id):
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT record_digest FROM approval_records WHERE approval_id=?",
                (approval_id,),
            ).fetchone()
            return row[0] if row else None
        finally:
            connection.close()

    def events(self, approval_id):
        connection = self._connect()
        try:
            return connection.execute(
                "SELECT event_type,event_at,details_json FROM approval_events "
                "WHERE approval_id=? ORDER BY event_id",
                (approval_id,),
            ).fetchall()
        finally:
            connection.close()

    def _record_expires_at(self, connection, approval_id):
        row = connection.execute(
            "SELECT expires_at FROM approval_records WHERE approval_id=?",
            (approval_id,),
        ).fetchone()
        if row is None:
            raise ApprovalLedgerError("approval is not registered")
        try:
            return parse_utc_timestamp(row[0], "expires_at")
        except ApprovalRecordError as exc:
            raise ApprovalLedgerError("stored approval expiry is invalid") from exc

    def reserve(self, verified, at=None):
        """Atomically reserve only a verifier-issued evidence capability."""
        verified = self._require_verified(verified)
        approval_id = verified.approval_id
        expected_record_digest = verified.record_digest
        now = self._now()
        event_at = self._timestamp(now)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            if self._state(connection, approval_id) != "APPROVED":
                raise ApprovalLedgerError("approval is not in APPROVED state")
            row = connection.execute(
                "SELECT record_digest FROM approval_records WHERE approval_id=?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise ApprovalLedgerError("approval is not registered")
            if row[0] != expected_record_digest:
                raise ApprovalLedgerError("approval record digest does not match")
            verified._assert_valid()
            if now >= self._record_expires_at(connection, approval_id):
                raise ApprovalExpired("approval expired before reservation")
            self._append(
                connection,
                approval_id,
                "RESERVED",
                event_at,
                {"capability_id": verified.capability_id},
            )
            verified._assert_valid()
            connection.commit()
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()

    def verify_and_reserve(
        self, envelope, context, signer, at=None, policy=None
    ):
        """Verify one evidence snapshot and atomically reserve its exact record."""
        now = self._now()
        event_at = self._timestamp(now)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            try:
                envelope_bytes = canonical_envelope_bytes(envelope)
                approval_id = envelope["record"]["approval_id"]
            except (ApprovalRecordError, KeyError, TypeError) as exc:
                raise ApprovalLedgerError("approval envelope is malformed") from exc
            if self._state(connection, approval_id) != "APPROVED":
                raise ApprovalLedgerError("approval is not in APPROVED state")
            expected_digest = hashlib.sha256(envelope_bytes).hexdigest()
            self._require_digest(connection, approval_id, expected_digest)
            if now >= self._record_expires_at(connection, approval_id):
                raise ApprovalExpired("approval expired before reservation")
            verified = validate_approval_evidence(
                envelope, context, signer, now=now, policy=policy
            )
            self._require_verified(verified)
            if (
                verified.approval_id != approval_id
                or verified.record_digest != expected_digest
            ):
                raise ApprovalLedgerError(
                    "verified evidence does not match the registered approval"
                )
            self._append(
                connection,
                approval_id,
                "RESERVED",
                event_at,
                {"capability_id": verified.capability_id},
            )
            verified._assert_valid()
            connection.commit()
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()
        verified._assert_valid()
        return verified

    def start_execution(self, verified, at=None):
        """Enter EXECUTING only for the exact verifier-issued approval capability."""
        verified = self._require_verified(verified)
        approval_id = verified.approval_id
        expected_record_digest = verified.record_digest
        now = self._now()
        event_at = self._timestamp(now)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._require_digest(connection, approval_id, expected_record_digest)
            state = self._state(connection, approval_id)
            if state != "RESERVED":
                raise ApprovalLedgerError("only a RESERVED approval can start execution")
            self._require_capability_event(
                connection, approval_id, "RESERVED", verified
            )
            if now >= self._record_expires_at(connection, approval_id):
                raise ApprovalExpired("approval expired before execution")
            verified._assert_valid()
            self._append(
                connection,
                approval_id,
                "EXECUTING",
                event_at,
                {"capability_id": verified.capability_id},
            )
            verified._assert_valid()
            connection.commit()
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()

    @staticmethod
    def _require_digest(connection, approval_id, expected_record_digest):
        row = connection.execute(
            "SELECT record_digest FROM approval_records WHERE approval_id=?",
            (approval_id,),
        ).fetchone()
        if row is None:
            raise ApprovalLedgerError("approval is not registered")
        if row[0] != expected_record_digest:
            raise ApprovalLedgerError("approval record digest does not match")

    @staticmethod
    def _require_capability_event(connection, approval_id, event_type, verified):
        row = connection.execute(
            "SELECT details_json FROM approval_events "
            "WHERE approval_id=? AND event_type=? ORDER BY event_id DESC LIMIT 1",
            (approval_id, event_type),
        ).fetchone()
        if row is None:
            raise ApprovalLedgerError("verified capability is not bound to this state")
        try:
            details = json.loads(row[0])
        except (TypeError, ValueError) as exc:
            raise ApprovalLedgerError("stored capability binding is invalid") from exc
        if (
            not isinstance(details, dict)
            or details.get("capability_id") != verified.capability_id
        ):
            raise ApprovalLedgerError("verified capability does not match this reservation")

    @staticmethod
    def _require_verified(verified):
        if type(verified) is not VerifiedApproval:
            raise ApprovalLedgerError("a verified evidence capability is required")
        try:
            verified._assert_valid()
        except ApprovalRejected as exc:
            raise ApprovalLedgerError(str(exc)) from exc
        return verified

    def transition(self, approval_id, target_state, expected_record_digest, at=None):
        """Append a safe terminal/revocation event, never an active/success state."""
        if target_state in {"RESERVED", "EXECUTING", "SUCCEEDED"}:
            raise ApprovalLedgerError(
                "use verified reservation/execution APIs for this transition"
            )
        self._transition_record(
            approval_id, target_state, expected_record_digest, at=at
        )

    def _transition_record(
        self, approval_id, target_state, expected_record_digest, at=None, verified=None
    ):
        event_at = self._timestamp(at)
        if target_state == "SUCCEEDED" and verified is None:
            raise ApprovalLedgerError(
                "a verified evidence capability is required for success"
            )
        if verified is not None:
            verified = self._require_verified(verified)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            self._require_digest(connection, approval_id, expected_record_digest)
            current_state = self._state(connection, approval_id)
            if target_state not in ALLOWED_TRANSITIONS.get(current_state, set()):
                raise ApprovalLedgerError(
                    f"invalid approval state transition: {current_state} -> {target_state}"
                )
            if target_state == "SUCCEEDED":
                if (
                    verified.approval_id != approval_id
                    or verified.record_digest != expected_record_digest
                ):
                    raise ApprovalLedgerError(
                        "verified capability does not match the approval"
                    )
                self._require_capability_event(
                    connection, approval_id, "EXECUTING", verified
                )
            self._append(
                connection,
                approval_id,
                target_state,
                event_at,
                {"capability_id": verified.capability_id}
                if verified is not None
                else None,
            )
            if verified is not None:
                verified._assert_valid()
            connection.commit()
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()

    def mark_unknown(self, approval_id, expected_record_digest, at=None):
        self.transition(approval_id, "UNKNOWN", expected_record_digest, at)

    def mark_failed(self, approval_id, expected_record_digest, at=None):
        self.transition(approval_id, "FAILED", expected_record_digest, at)

    def mark_succeeded(self, verified, at=None):
        verified = self._require_verified(verified)
        self._transition_record(
            verified.approval_id,
            "SUCCEEDED",
            verified.record_digest,
            at=at,
            verified=verified,
        )

    def revoke(self, approval_id, expected_record_digest, at=None):
        self.transition(approval_id, "REVOKED", expected_record_digest, at)
