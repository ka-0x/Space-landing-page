import pathlib
import sqlite3
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations"
EXPECTED_VISIT_COLUMNS = {
    "id",
    "visitor_id",
    "check_in_at",
    "check_out_at",
    "status",
    "source",
    "session_id",
    "idempotency_key",
    "created_by",
}
EXPECTED_VISIT_INDEXES = {
    "idx_visits_active_visitor",
    "idx_visits_idempotency",
    "idx_visits_check_in",
}
EXPECTED_VISIT_TRIGGERS = {"trg_visits_capacity"}


def new_database():
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA foreign_keys=ON")
    connection.executescript((MIGRATIONS / "0001_visitor_management.sql").read_text())
    connection.executescript((MIGRATIONS / "0002_security_remediation.sql").read_text())
    return connection


def apply_third_migration(connection):
    migration = (MIGRATIONS / "0003_kiosk_pairing_and_session_integrity.sql").read_text()
    try:
        connection.executescript(f"BEGIN;\n{migration}\nCOMMIT;")
    except sqlite3.Error:
        if connection.in_transaction:
            connection.rollback()
        raise


def apply_fourth_migration(connection):
    connection.executescript((MIGRATIONS / "0004_staff_ip_throttle.sql").read_text())


STAFF_THROTTLE_UPSERT = """
INSERT INTO staff_login_throttles
  (ip_hash, attempts, window_started_at, locked_until, updated_at)
VALUES (?, 1, ?, NULL, ?)
ON CONFLICT(ip_hash) DO UPDATE SET
  attempts=CASE
    WHEN staff_login_throttles.locked_until>? THEN staff_login_throttles.attempts
    WHEN staff_login_throttles.window_started_at<=? THEN 1
    WHEN staff_login_throttles.attempts>=? THEN ?
    ELSE staff_login_throttles.attempts+1
  END,
  window_started_at=CASE
    WHEN staff_login_throttles.locked_until>? THEN staff_login_throttles.window_started_at
    WHEN staff_login_throttles.window_started_at<=? THEN excluded.window_started_at
    ELSE staff_login_throttles.window_started_at
  END,
  locked_until=CASE
    WHEN staff_login_throttles.locked_until>? THEN staff_login_throttles.locked_until
    WHEN staff_login_throttles.window_started_at<=? THEN NULL
    WHEN staff_login_throttles.attempts+1>=? THEN ?
    ELSE NULL
  END,
  updated_at=excluded.updated_at
RETURNING locked_until
"""


def seed_visit(connection, session_id="session-open", status="INSIDE"):
    connection.execute(
        "INSERT INTO visitors (id,full_name,phone,created_at,updated_at) VALUES (?,?,?,?,?)",
        ("visitor-1", "Staging Test Visitor", "0000000000", "2026-12-15T10:00:00Z", "2026-12-15T10:00:00Z"),
    )
    connection.execute(
        """INSERT INTO checkin_sessions
           (id,state,capacity,opened_at)
           VALUES (?, 'OPEN', 100, '2026-12-15T09:00:00Z')""",
        (session_id,),
    )
    connection.execute(
        """INSERT INTO visits
           (id,visitor_id,check_in_at,status,source,session_id)
           VALUES ('visit-1','visitor-1','2026-12-15T10:00:00Z',?,'TEST',?)""",
        (status, session_id),
    )


def database_state(connection):
    schema = connection.execute(
        """SELECT type,name,tbl_name,sql FROM sqlite_master
           WHERE name NOT LIKE 'sqlite_%'
           ORDER BY type,name"""
    ).fetchall()
    tables = connection.execute(
        """SELECT name FROM sqlite_master
           WHERE type='table' AND name NOT LIKE 'sqlite_%'
           ORDER BY name"""
    ).fetchall()
    table_rows = []
    for (table,) in tables:
        quoted_table = table.replace('"', '""')
        rows = connection.execute(
            f'SELECT * FROM "{quoted_table}" ORDER BY rowid'
        ).fetchall()
        table_rows.append((table, rows))
    return schema, table_rows, connection.execute("PRAGMA foreign_keys").fetchone()[0]


def visit_schema_drift(connection):
    columns = {
        row[1] for row in connection.execute("PRAGMA table_info(visits)").fetchall()
    }
    indexes = {
        row[0]
        for row in connection.execute(
            """SELECT name FROM sqlite_master
               WHERE type='index' AND tbl_name='visits' AND sql IS NOT NULL"""
        ).fetchall()
    }
    triggers = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='visits'"
        ).fetchall()
    }
    return {
        "extra_columns": columns - EXPECTED_VISIT_COLUMNS,
        "missing_columns": EXPECTED_VISIT_COLUMNS - columns,
        "extra_indexes": indexes - EXPECTED_VISIT_INDEXES,
        "missing_indexes": EXPECTED_VISIT_INDEXES - indexes,
        "extra_triggers": triggers - EXPECTED_VISIT_TRIGGERS,
        "missing_triggers": EXPECTED_VISIT_TRIGGERS - triggers,
    }


def assert_migration_failure_preserves_state(test_case, connection):
    before = database_state(connection)
    with test_case.assertRaises(sqlite3.IntegrityError):
        apply_third_migration(connection)
    test_case.assertEqual(database_state(connection), before)


def seed_rebuild_fixture(connection):
    connection.executemany(
        """INSERT INTO visitors
           (id,full_name,phone,email,age_group,visit_purpose,media_release,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        [
            ("visitor-1", "Staging Visitor One", "0000000001", None, "18-24", "Learning", 0,
             "2026-12-15T08:00:00Z", "2026-12-15T08:00:00Z"),
            ("visitor-2", "Staging Visitor Two", "0000000002", "two@example.test", "25-34",
             "Workshop", 1, "2026-12-15T08:05:00Z", "2026-12-15T08:05:00Z"),
        ],
    )
    connection.executemany(
        """INSERT INTO checkin_sessions
           (id,state,capacity,full_message,paused_message,reopen_at,opened_at,closed_at,opened_by)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        [
            ("session-open", "OPEN", 100, "Full", "Paused", None,
             "2026-12-15T09:00:00Z", None, "staff-1"),
            ("session-closed", "CLOSED", 100, "Full", "Paused", None,
             "2026-12-14T09:00:00Z", "2026-12-14T17:00:00Z", "staff-1"),
        ],
    )
    connection.executemany(
        """INSERT INTO visits
           (id,visitor_id,check_in_at,check_out_at,status,source,session_id,idempotency_key,created_by)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        [
            ("visit-active", "visitor-1", "2026-12-15T10:00:00Z", None,
             "INSIDE", "KIOSK", "session-open", "idem-active", "staff-1"),
            ("visit-history", "visitor-2", "2026-12-14T10:00:00Z", "2026-12-14T11:00:00Z",
             "CHECKED_OUT", "MANUAL", "session-closed", "idem-history", "staff-2"),
        ],
    )
    connection.executemany(
        """INSERT INTO audit_logs
           (id,actor_type,actor_id,action,entity_type,entity_id,reason,metadata,created_at)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        [
            ("audit-1", "staff", "staff-1", "visit.manual_checkin", "visit", "visit-active",
             "Arrival recorded", '{"source":"test"}', "2026-12-15T10:00:00Z"),
            ("audit-2", "staff", "staff-2", "visit.manual_checkout", "visit", "visit-history",
             "Departure confirmed", '{"source":"test"}', "2026-12-14T11:00:00Z"),
        ],
    )
    connection.execute(
        """INSERT INTO kiosk_devices
           (id,name,secret_hash,active,created_at,updated_at,created_by)
           VALUES ('kiosk-1','Staging Kiosk','test-hash',1,?,?,?)""",
        ("2026-12-14T08:00:00Z", "2026-12-14T08:00:00Z", "staff-1"),
    )


class MigrationIntegrityTests(unittest.TestCase):
    def test_staff_ip_throttle_upsert_locks_atomically(self):
        connection = new_database()
        try:
            apply_fourth_migration(connection)
            now = "2026-12-15T12:00:00Z"
            cutoff = "2026-12-15T11:45:00Z"
            lock_until = "2026-12-15T12:15:00Z"
            for attempt in range(1, 31):
                result = connection.execute(
                    STAFF_THROTTLE_UPSERT,
                    (
                        "staging-test-ip-hash",
                        now,
                        now,
                        now,
                        cutoff,
                        30,
                        30,
                        now,
                        cutoff,
                        now,
                        cutoff,
                        30,
                        lock_until,
                    ),
                ).fetchone()
                if attempt < 30:
                    self.assertIsNone(result[0])
                else:
                    self.assertEqual(result[0], lock_until)

            attempts, locked_until = connection.execute(
                "SELECT attempts,locked_until FROM staff_login_throttles WHERE ip_hash=?",
                ("staging-test-ip-hash",),
            ).fetchone()
            self.assertEqual(attempts, 30)
            self.assertEqual(locked_until, lock_until)
        finally:
            connection.close()

    def test_complete_sequence_preserves_relationships_and_enforces_constraints(self):
        connection = new_database()
        try:
            seed_visit(connection)
            apply_third_migration(connection)
            apply_fourth_migration(connection)

            self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(
                connection.execute("SELECT id, session_id FROM visits").fetchall(),
                [("visit-1", "session-open")],
            )
            visit_columns = {
                row[1]: row[3]
                for row in connection.execute("PRAGMA table_info(visits)").fetchall()
            }
            self.assertEqual(visit_columns["session_id"], 1)
            visit_foreign_keys = connection.execute("PRAGMA foreign_key_list(visits)").fetchall()
            self.assertTrue(
                any(row[2] == "checkin_sessions" and row[3] == "session_id" for row in visit_foreign_keys)
            )
            throttle_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(staff_login_throttles)").fetchall()
            }
            self.assertEqual(
                throttle_columns,
                {"ip_hash", "attempts", "window_started_at", "locked_until", "updated_at"},
            )
            connection.execute(
                """INSERT INTO staff_login_throttles
                   (ip_hash,attempts,window_started_at,updated_at)
                   VALUES ('staging-test-ip-hash',1,'2026-12-15T11:00:00Z',
                           '2026-12-15T11:00:00Z')"""
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO staff_login_throttles
                       (ip_hash,attempts,window_started_at,updated_at)
                       VALUES ('bad-attempt-count',-1,'2026-12-15T11:00:00Z',
                               '2026-12-15T11:00:00Z')"""
                )

            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO visits
                       (id,visitor_id,check_in_at,status,source,session_id)
                       VALUES ('bad-session','visitor-1','2026-12-15T11:00:00Z',
                               'CHECKED_OUT','TEST','missing-session')"""
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO visits
                       (id,visitor_id,check_in_at,status,source,session_id)
                       VALUES ('no-session','visitor-1','2026-12-15T11:00:00Z',
                               'CHECKED_OUT','TEST',NULL)"""
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO checkin_sessions
                       (id,state,capacity,opened_at)
                       VALUES ('second-open','OPEN',100,'2026-12-15T11:00:00Z')"""
                )

            connection.execute(
                """INSERT INTO checkin_sessions
                   (id,state,capacity,opened_at)
                   VALUES ('session-paused','PAUSED',100,'2026-12-15T11:00:00Z')"""
            )
            connection.execute(
                """INSERT INTO checkin_sessions
                   (id,state,capacity,opened_at,closed_at)
                   VALUES ('session-closed','CLOSED',100,'2026-12-15T11:00:00Z',
                           '2026-12-15T11:30:00Z')"""
            )
            for visitor_id, phone in (
                ("visitor-paused", "0000000001"),
                ("visitor-closed", "0000000002"),
            ):
                connection.execute(
                    """INSERT INTO visitors
                       (id,full_name,phone,created_at,updated_at)
                       VALUES (?, 'Staging Test Visitor', ?, '2026-12-15T11:00:00Z',
                               '2026-12-15T11:00:00Z')""",
                    (visitor_id, phone),
                )
            for session_id in ("session-paused", "session-closed"):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "checkin_unavailable"):
                    connection.execute(
                        """INSERT INTO visits
                           (id,visitor_id,check_in_at,status,source,session_id)
                           VALUES (?,?,?,'INSIDE','TEST',?)""",
                        (
                            f"blocked-{session_id}",
                            "visitor-paused" if session_id == "session-paused" else "visitor-closed",
                            "2026-12-15T11:00:00Z",
                            session_id,
                        ),
                    )

            with self.assertRaisesRegex(sqlite3.IntegrityError, "UNIQUE"):
                connection.execute(
                    """INSERT INTO visits
                       (id,visitor_id,check_in_at,status,source,session_id)
                       VALUES ('duplicate-active','visitor-1','2026-12-15T11:00:00Z',
                               'INSIDE','TEST','session-open')"""
                )

            connection.execute("UPDATE checkin_sessions SET capacity=1 WHERE id='session-open'")
            connection.execute(
                """INSERT INTO visitors (id,full_name,phone,created_at,updated_at)
                   VALUES ('visitor-2','Staging Test Visitor 2','0000000003',
                           '2026-12-15T11:00:00Z','2026-12-15T11:00:00Z')"""
            )
            with self.assertRaisesRegex(sqlite3.IntegrityError, "capacity_full"):
                connection.execute(
                    """INSERT INTO visits
                       (id,visitor_id,check_in_at,status,source,session_id)
                       VALUES ('over-capacity','visitor-2','2026-12-15T11:00:00Z',
                               'INSIDE','TEST','session-open')"""
                )
        finally:
            connection.close()

    def test_null_session_aborts_migration_and_rolls_back_every_change(self):
        connection = new_database()
        try:
            connection.execute(
                """INSERT INTO visitors (id,full_name,phone,created_at,updated_at)
                   VALUES ('visitor-1','Staging Test Visitor','0000000000',
                           '2026-12-15T10:00:00Z','2026-12-15T10:00:00Z')"""
            )
            connection.execute(
                """INSERT INTO visits
                   (id,visitor_id,check_in_at,status,source,session_id)
                   VALUES ('orphan','visitor-1','2026-12-15T10:00:00Z',
                           'CHECKED_OUT','TEST',NULL)"""
            )
            connection.execute(
                """INSERT INTO audit_logs
                   (id,actor_type,action,entity_type,entity_id,created_at)
                   VALUES ('audit-orphan','system','legacy_visit','visit','orphan',
                           '2026-12-15T10:01:00Z')"""
            )
            assert_migration_failure_preserves_state(self, connection)
        finally:
            connection.close()

    def test_dangling_session_aborts_migration_and_rolls_back_every_change(self):
        connection = new_database()
        try:
            connection.execute(
                """INSERT INTO visitors (id,full_name,phone,created_at,updated_at)
                   VALUES ('visitor-1','Staging Test Visitor','0000000000',
                           '2026-12-15T10:00:00Z','2026-12-15T10:00:00Z')"""
            )
            connection.execute(
                """INSERT INTO checkin_sessions (id,state,capacity,opened_at)
                   VALUES ('session-existing','CLOSED',100,'2026-12-15T09:00:00Z')"""
            )
            connection.execute(
                """INSERT INTO visits
                   (id,visitor_id,check_in_at,check_out_at,status,source,session_id,created_by)
                   VALUES ('dangling-session','visitor-1','2026-12-15T10:00:00Z',
                           '2026-12-15T11:00:00Z','CHECKED_OUT','TEST','missing-session','staff-1')"""
            )
            assert_migration_failure_preserves_state(self, connection)
        finally:
            connection.close()

    def test_missing_visitor_aborts_migration_and_rolls_back_every_change(self):
        connection = new_database()
        try:
            connection.execute(
                """INSERT INTO checkin_sessions (id,state,capacity,opened_at)
                   VALUES ('session-open','OPEN',100,'2026-12-15T09:00:00Z')"""
            )
            connection.commit()
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.execute(
                """INSERT INTO visits
                   (id,visitor_id,check_in_at,check_out_at,status,source,session_id)
                   VALUES ('missing-visitor','visitor-does-not-exist','2026-12-15T10:00:00Z',
                           '2026-12-15T11:00:00Z','CHECKED_OUT','TEST','session-open')"""
            )
            connection.commit()
            connection.execute("PRAGMA foreign_keys=ON")
            self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            assert_migration_failure_preserves_state(self, connection)
        finally:
            connection.close()

    def test_multiple_open_sessions_abort_and_roll_back(self):
        connection = new_database()
        try:
            connection.execute(
                """INSERT INTO checkin_sessions (id,state,capacity,opened_at)
                   VALUES ('open-1','OPEN',100,'2026-12-15T09:00:00Z')"""
            )
            connection.execute(
                """INSERT INTO checkin_sessions (id,state,capacity,opened_at)
                   VALUES ('open-2','OPEN',100,'2026-12-15T10:00:00Z')"""
            )
            assert_migration_failure_preserves_state(self, connection)
        finally:
            connection.close()

    def test_open_session_with_closed_at_still_conflicts_with_unique_index(self):
        connection = new_database()
        try:
            connection.execute(
                """INSERT INTO checkin_sessions
                   (id,state,capacity,opened_at,closed_at)
                   VALUES ('stale-open','OPEN',100,'2026-12-15T08:00:00Z',
                           '2026-12-15T09:00:00Z')"""
            )
            connection.execute(
                """INSERT INTO checkin_sessions (id,state,capacity,opened_at)
                   VALUES ('current-open','OPEN',100,'2026-12-15T10:00:00Z')"""
            )
            assert_migration_failure_preserves_state(self, connection)
        finally:
            connection.close()

    def test_recreated_unique_indexes_reject_legacy_duplicates_with_rollback(self):
        for duplicate_kind in ("active_visitor", "idempotency_key"):
            with self.subTest(duplicate_kind=duplicate_kind):
                connection = new_database()
                try:
                    seed_visit(connection)
                    if duplicate_kind == "active_visitor":
                        connection.execute("DROP INDEX idx_visits_active_visitor")
                        connection.execute(
                            """INSERT INTO visits
                               (id,visitor_id,check_in_at,status,source,session_id)
                               VALUES ('duplicate-active','visitor-1','2026-12-15T11:00:00Z',
                                       'INSIDE','TEST','session-open')"""
                        )
                    else:
                        connection.execute("DROP INDEX idx_visits_idempotency")
                        connection.executemany(
                            """INSERT INTO visits
                               (id,visitor_id,check_in_at,check_out_at,status,source,session_id,
                                idempotency_key)
                               VALUES (?, 'visitor-1', '2026-12-15T11:00:00Z',
                                       '2026-12-15T11:30:00Z','CHECKED_OUT','TEST',
                                       'session-open','duplicate-key')""",
                            [("duplicate-key-1",), ("duplicate-key-2",)],
                        )
                    assert_migration_failure_preserves_state(self, connection)
                finally:
                    connection.close()

    def test_successful_rebuild_preserves_visits_sessions_visitors_and_audit(self):
        connection = new_database()
        try:
            seed_rebuild_fixture(connection)
            tables_to_preserve = ("visits", "checkin_sessions", "visitors", "audit_logs")
            before = {
                table: connection.execute(
                    f'SELECT * FROM "{table}" ORDER BY rowid'
                ).fetchall()
                for table in tables_to_preserve
            }
            kiosk_fields_before = connection.execute(
                """SELECT id,name,secret_hash,active,created_at,updated_at,created_by
                   FROM kiosk_devices"""
            ).fetchall()

            apply_third_migration(connection)

            for table, rows in before.items():
                self.assertEqual(
                    connection.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall(),
                    rows,
                    table,
                )
            self.assertEqual(
                connection.execute(
                    """SELECT id,name,secret_hash,active,created_at,updated_at,created_by,
                              paired_at,revoked_at
                       FROM kiosk_devices"""
                ).fetchall(),
                [(*kiosk_fields_before[0], None, None)],
            )
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(visit_schema_drift(connection)["extra_columns"], set())
        finally:
            connection.close()

    def test_schema_drift_inspection_detects_extra_visit_column_index_and_trigger(self):
        connection = new_database()
        try:
            self.assertEqual(
                visit_schema_drift(connection),
                {
                    "extra_columns": set(),
                    "missing_columns": set(),
                    "extra_indexes": set(),
                    "missing_indexes": set(),
                    "extra_triggers": set(),
                    "missing_triggers": set(),
                },
            )
            connection.execute("ALTER TABLE visits ADD COLUMN legacy_reference TEXT")
            connection.execute(
                "CREATE INDEX custom_visits_legacy_reference ON visits(legacy_reference)"
            )
            connection.executescript(
                """CREATE TRIGGER custom_visits_audit
                   AFTER UPDATE ON visits
                   BEGIN
                     SELECT 1;
                   END;"""
            )
            drift = visit_schema_drift(connection)
            self.assertEqual(drift["extra_columns"], {"legacy_reference"})
            self.assertEqual(drift["extra_indexes"], {"custom_visits_legacy_reference"})
            self.assertEqual(drift["extra_triggers"], {"custom_visits_audit"})
            self.assertEqual(drift["missing_columns"], set())
            self.assertEqual(drift["missing_indexes"], set())
            self.assertEqual(drift["missing_triggers"], set())
        finally:
            connection.close()


class PhoneVerificationMigrationTests(unittest.TestCase):
    def test_phone_verification_migration_preserves_rows_and_uniqueness_applies_only_when_verified(self):
        connection = new_database()
        try:
            connection.execute(
                """INSERT INTO visitors
                   (id,full_name,phone,created_at,updated_at)
                   VALUES ('legacy-visitor','Legacy Visitor','0000000000','2026-12-15','2026-12-15')"""
            )
            connection.executescript(
                (MIGRATIONS / "0012_visitor_phone_verification.sql").read_text()
            )

            self.assertEqual(
                connection.execute(
                    """SELECT id,full_name,phone,phone_verified_at,phone_verified_by,
                              auth_setup_required FROM visitors"""
                ).fetchall(),
                [("legacy-visitor", "Legacy Visitor", "0000000000", None, None, 1)],
            )
            self.assertIsNotNone(connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='visitor_pin_setup_tokens'"
            ).fetchone())
            connection.execute(
                """INSERT INTO visitors (id,full_name,phone,created_at,updated_at)
                   VALUES ('pending-visitor','Pending Visitor','0000000000','2026-12-16','2026-12-16')"""
            )
            connection.execute(
                """UPDATE visitors
                   SET phone_verified_at='2026-12-17T10:00:00Z',phone_verified_by='staff-1'
                   WHERE id='legacy-visitor'"""
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """UPDATE visitors
                       SET phone_verified_at='2026-12-17T11:00:00Z',phone_verified_by='staff-2'
                       WHERE id='pending-visitor'"""
                )
            self.assertEqual(
                connection.execute(
                    "SELECT id,phone_verified_at FROM visitors ORDER BY id"
                ).fetchall(),
                [
                    ("legacy-visitor", "2026-12-17T10:00:00Z"),
                    ("pending-visitor", None),
                ],
            )
        finally:
            connection.close()


class VisitorRegistrationThrottleMigrationTests(unittest.TestCase):
    def test_registration_throttle_schema_enforces_scopes_and_capacity_guard(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.executescript(
                (MIGRATIONS / "0013_visitor_registration_throttles.sql").read_text()
            )
            connection.execute(
                """INSERT INTO visitor_registration_throttles
                   (scope,key_hash,attempts,window_started_at,updated_at)
                   VALUES ('ip','key-1',1,'2026-12-17T10:00:00Z','2026-12-17T10:00:00Z')"""
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO visitor_registration_throttles
                       (scope,key_hash,attempts,window_started_at,updated_at)
                       VALUES ('other','key-2',1,'2026-12-17T10:00:00Z','2026-12-17T10:00:00Z')"""
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO visitor_registration_throttles
                       (scope,key_hash,attempts,window_started_at,updated_at)
                       VALUES ('ip','key-1',1,'2026-12-17T10:00:00Z','2026-12-17T10:00:00Z')"""
                )
            trigger = connection.execute(
                """SELECT name FROM sqlite_master
                   WHERE type='trigger' AND name='limit_visitor_registration_throttle_rows'"""
            ).fetchone()
            self.assertEqual(trigger, ("limit_visitor_registration_throttle_rows",))
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
