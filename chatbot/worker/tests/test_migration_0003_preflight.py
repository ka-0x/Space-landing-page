import hashlib
import importlib.util
import json
import pathlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations"
TOOL_PATH = ROOT / "tools" / "migration_0003_preflight.py"
spec = importlib.util.spec_from_file_location("migration_0003_preflight", TOOL_PATH)
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


def file_fingerprint(path):
    digest = hashlib.sha256()
    for candidate in (
        pathlib.Path(path),
        pathlib.Path(str(path) + "-wal"),
        pathlib.Path(str(path) + "-shm"),
        pathlib.Path(str(path) + "-journal"),
    ):
        if candidate.is_file():
            digest.update(candidate.name.encode("utf-8"))
            digest.update(candidate.read_bytes())
    return digest.hexdigest()


def create_clean_database(path):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys=ON")
    for migration in (
        "0001_visitor_management.sql",
        "0002_security_remediation.sql",
    ):
        connection.executescript((MIGRATIONS / migration).read_text())
    return connection


class Migration0003PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.directory = pathlib.Path(self.temporary_directory.name)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def run_checker(self, database_path):
        markdown = self.directory / "report.md"
        json_report = self.directory / "report.json"
        before = file_fingerprint(database_path) if database_path.is_file() else None
        result = preflight.main(
            [
                "--database",
                str(database_path),
                "--markdown-report",
                str(markdown),
                "--json-report",
                str(json_report),
            ]
        )
        after = file_fingerprint(database_path) if database_path.is_file() else None
        if json_report.exists():
            payload = json.loads(json_report.read_text())
        else:
            payload = None
        return result, before, after, markdown, json_report, payload

    def clean_database(self, name="clean.sqlite"):
        path = self.directory / name
        connection = create_clean_database(path)
        connection.execute(
            """INSERT INTO visitors
               (id,full_name,phone,email,created_at,updated_at)
               VALUES ('visitor-1','Synthetic PII Name','555-SYNTHETIC',
                       'synthetic@example.invalid','2026-12-15T09:00:00Z',
                       '2026-12-15T09:00:00Z')"""
        )
        connection.execute(
            """INSERT INTO checkin_sessions
               (id,state,capacity,opened_at)
               VALUES ('session-1','OPEN',100,'2026-12-15T09:00:00Z')"""
        )
        connection.execute(
            """INSERT INTO visits
               (id,visitor_id,check_in_at,status,source,session_id)
               VALUES ('visit-1','visitor-1','2026-12-15T10:00:00Z',
                       'INSIDE','TEST','session-1')"""
        )
        connection.execute(
            """INSERT INTO visitor_pins
               (visitor_id,salt,pin_hash,iterations,updated_at)
               VALUES ('visitor-1','SYNTHETIC-SALT','SYNTHETIC-PIN-HASH',
                       120000,'2026-12-15T09:00:00Z')"""
        )
        connection.execute(
            """INSERT INTO visitor_credentials
               (id,visitor_id,public_key,counter,created_at)
               VALUES ('SYNTHETIC-CREDENTIAL','visitor-1',
                       'SYNTHETIC-PUBLIC-KEY',0,'2026-12-15T09:00:00Z')"""
        )
        connection.commit()
        connection.close()
        return path

    def assert_readonly_and_unmodified(self, database_path, before, after, markdown, json_report, payload):
        self.assertEqual(before, after)
        self.assertIsNotNone(payload)
        self.assertTrue(json_report.is_file())
        self.assertTrue(markdown.is_file())
        for pii in (
            "Synthetic PII Name",
            "555-SYNTHETIC",
            "synthetic@example.invalid",
            "SYNTHETIC-SALT",
            "SYNTHETIC-PIN-HASH",
            "SYNTHETIC-PUBLIC-KEY",
            "SYNTHETIC-CREDENTIAL",
        ):
            self.assertNotIn(pii, markdown.read_text())
            self.assertNotIn(pii, json_report.read_text())
        self.assertTrue(payload["database_unchanged"])

    def test_clean_database_is_ready(self):
        path = self.clean_database()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        self.assertEqual(payload["overall"], "READY FOR HUMAN APPROVAL")
        self.assertEqual(result, 0)
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_database_change_or_unknown_final_fingerprint_blocks_readiness(self):
        for index, final_fingerprint in enumerate(("f" * 64, None)):
            with self.subTest(final_fingerprint=final_fingerprint):
                path = self.clean_database(f"changed-during-inspection-{index}.sqlite")
                for report_path in (
                    self.directory / "report.md",
                    self.directory / "report.json",
                ):
                    report_path.unlink(missing_ok=True)
                with patch.object(
                    preflight,
                    "database_fingerprint",
                    side_effect=("a" * 64, final_fingerprint),
                ):
                    result, _, _, _, _, payload = self.run_checker(path)
                self.assertEqual(result, 1)
                self.assertEqual(payload["overall"], "BLOCKED")
                self.assertIs(payload["database_unchanged"], False)
                unchanged_check = next(
                    check for check in payload["checks"]
                    if check["id"] == "database_unchanged"
                )
                self.assertEqual(unchanged_check["status"], "fail")

    def test_null_session_reference_is_not_ready(self):
        path = self.clean_database("null.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("UPDATE visits SET session_id=NULL WHERE id='visit-1'")
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "null_session_ids")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["affected_records"], 1)
        self.assertEqual(payload["overall"], "BLOCKED")
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_dangling_session_reference_is_not_ready(self):
        path = self.clean_database("dangling.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("UPDATE visits SET session_id='missing-session' WHERE id='visit-1'")
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "dangling_session_references")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["affected_records"], 1)
        self.assertEqual(payload["overall"], "BLOCKED")
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_missing_visitor_reference_is_not_ready(self):
        path = self.clean_database("missing-visitor.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("UPDATE visits SET visitor_id='missing-visitor' WHERE id='visit-1'")
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "dangling_visitor_references")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["affected_records"], 1)
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_multiple_open_sessions_and_closed_at_are_reported(self):
        path = self.clean_database("multiple-open.sqlite")
        connection = sqlite3.connect(path)
        connection.execute(
            """INSERT INTO checkin_sessions
               (id,state,capacity,opened_at,closed_at)
               VALUES ('session-2','OPEN',100,'2026-12-15T11:00:00Z',
                       '2026-12-15T11:30:00Z')"""
        )
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "multiple_open_sessions")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["affected_records"], 2)
        stale_check = next(item for item in payload["checks"] if item["id"] == "open_session_closed_at")
        self.assertEqual(stale_check["affected_records"], 1)
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_duplicate_active_visits_are_not_ready(self):
        path = self.clean_database("duplicate-active.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("DROP INDEX idx_visits_active_visitor")
        connection.execute(
            """INSERT INTO visits
               (id,visitor_id,check_in_at,status,source,session_id)
               VALUES ('visit-2','visitor-1','2026-12-15T11:00:00Z',
                       'INSIDE','TEST','session-1')"""
        )
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "duplicate_active_visits")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["affected_records"], 1)
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_duplicate_idempotency_keys_are_not_ready(self):
        path = self.clean_database("duplicate-idempotency.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("DROP INDEX idx_visits_idempotency")
        connection.execute("UPDATE visits SET idempotency_key='same-key' WHERE id='visit-1'")
        connection.execute(
            """INSERT INTO visits
               (id,visitor_id,check_in_at,status,source,session_id,idempotency_key)
               VALUES ('visit-2','visitor-1','2026-12-15T11:00:00Z',
                       'CHECKED_OUT','TEST','session-1','same-key')"""
        )
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "duplicate_idempotency_keys")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["affected_records"], 1)
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_foreign_key_violations_are_aggregated_without_rows(self):
        path = self.clean_database("foreign-key.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA foreign_keys=OFF")
        connection.execute("UPDATE visits SET visitor_id='missing-visitor' WHERE id='visit-1'")
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "foreign_key_check")
        self.assertEqual(check["status"], "fail")
        self.assertEqual(check["counts_by_table"], {"visits": 1})
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_unexpected_visit_column_index_and_trigger(self):
        path = self.clean_database("visit-drift.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("ALTER TABLE visits ADD COLUMN legacy_reference TEXT")
        connection.execute("CREATE INDEX idx_visits_legacy_reference ON visits(legacy_reference)")
        connection.executescript(
            """CREATE TRIGGER trg_visits_legacy
               AFTER UPDATE ON visits
               BEGIN
                 SELECT 1;
               END;"""
        )
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        by_id = {item["id"]: item for item in payload["checks"]}
        self.assertEqual(by_id["unexpected_visit_columns"]["status"], "inconclusive")
        self.assertEqual(by_id["unexpected_visit_indexes"]["status"], "inconclusive")
        self.assertEqual(by_id["unexpected_visit_triggers"]["status"], "inconclusive")
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_missing_expected_table_is_not_ready(self):
        path = self.clean_database("missing-table.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("DROP TABLE kiosk_sessions")
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(item for item in payload["checks"] if item["id"] == "required_tables")
        self.assertEqual(check["status"], "fail")
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_unexpected_schema_version_is_inconclusive(self):
        path = self.clean_database("unexpected-version.sqlite")
        connection = sqlite3.connect(path)
        connection.execute(
            """CREATE TABLE operational_metadata
               (id TEXT PRIMARY KEY, description TEXT NOT NULL)"""
        )
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        self.assertEqual(payload["overall"], "REVIEW REQUIRED")
        self.assertEqual(
            payload["migration_state_assessment"]["state"],
            "unknown",
        )
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_partially_migrated_database_is_inconclusive(self):
        path = self.clean_database("partial.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("ALTER TABLE kiosk_devices ADD COLUMN paired_at TEXT")
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        self.assertEqual(payload["overall"], "REVIEW REQUIRED")
        self.assertEqual(
            payload["migration_state_assessment"]["state"],
            "partially_modified",
        )
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_already_migrated_database_is_inconclusive(self):
        path = self.clean_database("already-migrated.sqlite")
        connection = sqlite3.connect(path)
        migration = (MIGRATIONS / "0003_kiosk_pairing_and_session_integrity.sql").read_text()
        connection.executescript(migration)
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        self.assertEqual(payload["overall"], "REVIEW REQUIRED")
        self.assertEqual(
            payload["migration_state_assessment"]["state"],
            "already_migrated_through_0003",
        )
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_missing_visit_column_is_not_ready(self):
        path = self.clean_database("missing-visit-column.sqlite")
        connection = sqlite3.connect(path)
        connection.execute("ALTER TABLE visits DROP COLUMN source")
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(
            item for item in payload["checks"]
            if item["id"] == "expected_schema_match"
        )
        self.assertEqual(check["status"], "fail")
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_unexpected_visit_index_alone_is_reported(self):
        path = self.clean_database("visit-index.sqlite")
        connection = sqlite3.connect(path)
        connection.execute(
            "CREATE INDEX idx_visits_custom ON visits(check_out_at)"
        )
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        check = next(
            item for item in payload["checks"]
            if item["id"] == "unexpected_visit_indexes"
        )
        self.assertEqual(check["status"], "inconclusive")
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_nonexistent_database_path_is_inconclusive(self):
        path = self.directory / "does-not-exist.sqlite"
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        self.assertEqual(result, 2)
        self.assertEqual(payload["overall"], "REVIEW REQUIRED")
        self.assertIsNone(payload["database_unchanged"])
        self.assertIsNone(payload["inspection"]["fingerprint_after"])
        self.assertFalse(path.exists())
        self.assertTrue(markdown.is_file())
        self.assertTrue(json_report.is_file())

    def test_directory_cannot_be_opened_readonly(self):
        result, before, after, markdown, json_report, payload = self.run_checker(self.directory)
        self.assertEqual(result, 2)
        self.assertEqual(payload["overall"], "REVIEW REQUIRED")
        self.assertTrue(markdown.is_file())
        self.assertTrue(json_report.is_file())

    def test_synthetic_pii_is_not_exported(self):
        path = self.clean_database("pii.sqlite")
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

    def test_read_only_connection_rejects_write_attempt(self):
        path = self.clean_database("write-attempt.sqlite")
        connection = preflight.open_database_read_only(path)
        try:
            with self.assertRaises(sqlite3.Error):
                connection.execute(
                    "UPDATE visits SET status='CHECKED_OUT' WHERE id='visit-1'"
                )
        finally:
            connection.close()
        before = file_fingerprint(path)
        result, before_report, after, markdown, json_report, payload = self.run_checker(path)
        self.assertEqual(before, after)
        self.assert_readonly_and_unmodified(path, before_report, after, markdown, json_report, payload)

    def test_missing_path_does_not_create_database(self):
        path = self.directory / "missing.sqlite"
        markdown = self.directory / "missing.md"
        json_report = self.directory / "missing.json"
        result = preflight.main(
            [
                "--database",
                str(path),
                "--markdown-report",
                str(markdown),
                "--json-report",
                str(json_report),
            ]
        )
        self.assertEqual(result, 2)
        self.assertFalse(path.exists())
        self.assertTrue(markdown.exists())
        self.assertTrue(json_report.exists())

    def test_existing_reports_are_not_silently_overwritten(self):
        path = self.clean_database("no-overwrite.sqlite")
        output = self.directory / "protected-reports"
        first = preflight.main(
            ["--database", str(path), "--output", str(output)]
        )
        self.assertIn(first, (0, 1))
        md = output / "migration-0003-preflight.md"
        js = output / "migration-0003-preflight.json"
        self.assertTrue(md.exists())
        md_before = md.read_bytes()
        js_before = js.read_bytes()
        second = preflight.main(
            ["--database", str(path), "--output", str(output)]
        )
        self.assertIn(second, (0, 1))
        self.assertEqual(md.read_bytes(), md_before)
        self.assertEqual(js.read_bytes(), js_before)
        alternates = list(output.glob("migration-0003-preflight-1.md"))
        self.assertEqual(len(alternates), 1)

    def test_symlink_database_is_rejected(self):
        path = self.clean_database("symlink-target.sqlite")
        link = self.directory / "database-link.sqlite"
        link.symlink_to(path)
        markdown = self.directory / "symlink.md"
        json_report = self.directory / "symlink.json"
        result = preflight.main(
            [
                "--database",
                str(link),
                "--markdown-report",
                str(markdown),
                "--json-report",
                str(json_report),
            ]
        )
        self.assertEqual(result, 2)
        self.assertTrue(markdown.exists())
        self.assertTrue(json_report.exists())

    def test_unknown_migration_history_is_inconclusive(self):
        path = self.clean_database("unknown-history.sqlite")
        connection = sqlite3.connect(path)
        connection.execute(
            "CREATE TABLE unknown_application_metadata (id TEXT PRIMARY KEY)"
        )
        connection.commit()
        connection.close()
        result, before, after, markdown, json_report, payload = self.run_checker(path)
        self.assertEqual(payload["overall"], "REVIEW REQUIRED")
        self.assertEqual(
            payload["migration_state_assessment"]["state"],
            "unknown",
        )
        self.assert_readonly_and_unmodified(path, before, after, markdown, json_report, payload)

if __name__ == "__main__":
    unittest.main()
