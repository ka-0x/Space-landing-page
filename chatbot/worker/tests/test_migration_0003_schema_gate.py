import hashlib
import importlib.util
import json
import pathlib
import sqlite3
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations"
GATE_PATH = ROOT / "tools" / "migration_0003_schema_gate.py"
spec = importlib.util.spec_from_file_location("migration_0003_schema_gate", GATE_PATH)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def fingerprint(path):
    digest = hashlib.sha256()
    for candidate in (
        pathlib.Path(path),
        pathlib.Path(str(path) + "-wal"),
        pathlib.Path(str(path) + "-shm"),
        pathlib.Path(str(path) + "-journal"),
    ):
        if candidate.is_file():
            digest.update(candidate.name.encode())
            digest.update(candidate.read_bytes())
    return digest.hexdigest()


def create_baseline(path):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys=ON")
    for name in (
        "0001_visitor_management.sql",
        "0002_security_remediation.sql",
    ):
        connection.executescript((MIGRATIONS / name).read_text())
    connection.commit()
    connection.close()


def run_gate(test_case, database, output):
    before = fingerprint(database) if pathlib.Path(database).is_file() else None
    old_json = set(output.glob("migration-0003-schema-gate*.json")) if output.exists() else set()
    old_markdown = set(output.glob("migration-0003-schema-gate*.md")) if output.exists() else set()
    result = gate.main(
        ["--database", str(database), "--output", str(output)]
    )
    after = fingerprint(database) if pathlib.Path(database).is_file() else None
    if before is not None:
        test_case.assertEqual(before, after, "schema gate modified the synthetic database")
    reports = sorted(set(output.glob("migration-0003-schema-gate*.json")) - old_json)
    markdown_reports = sorted(set(output.glob("migration-0003-schema-gate*.md")) - old_markdown)
    test_case.assertTrue(reports)
    test_case.assertTrue(markdown_reports)
    payload = json.loads(reports[-1].read_text())
    return result, before, after, payload, reports[-1], markdown_reports[-1]


def replace_visits_ddl(path, transform):
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA foreign_keys=ON")
    old_sql = connection.execute(
        "SELECT sql FROM sqlite_schema WHERE type='table' AND name='visits'"
    ).fetchone()[0]
    index_sql = [
        row[0]
        for row in connection.execute(
            "SELECT sql FROM sqlite_schema WHERE type='index' "
            "AND tbl_name='visits' AND sql IS NOT NULL ORDER BY name"
        )
    ]
    trigger_sql = [
        row[0]
        for row in connection.execute(
            "SELECT sql FROM sqlite_schema WHERE type='trigger' "
            "AND tbl_name='visits' ORDER BY name"
        )
    ]
    connection.execute("ALTER TABLE visits RENAME TO visits_before_test")
    connection.execute(transform(old_sql))
    connection.execute("DROP TABLE visits_before_test")
    for sql in index_sql:
        connection.execute(sql)
    for sql in trigger_sql:
        connection.execute(sql)
    connection.commit()
    connection.close()


class Migration0003SchemaGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = pathlib.Path(self.temp.name)
        self.database = self.directory / "synthetic-vms.sqlite"
        create_baseline(self.database)
        self.output = self.directory / "reports"

    def tearDown(self):
        self.temp.cleanup()

    def assert_not_ready(self, result, payload):
        self.assertNotEqual(result, 0)
        self.assertNotEqual(payload["outcome"], "READY FOR HUMAN APPROVAL")

    def test_exact_manifest_schema_is_ready_for_human_approval(self):
        result, before, after, payload, _, markdown = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "READY FOR HUMAN APPROVAL")
        self.assertEqual(result, 0)
        self.assertEqual(before, after)
        self.assertTrue(payload["database_unchanged"])
        self.assertTrue(payload["schema_fingerprint"])
        self.assertIn("does not authorise", markdown.read_text())

    def test_additional_column_is_blocked(self):
        connection = sqlite3.connect(self.database)
        connection.execute("ALTER TABLE visits ADD COLUMN custom_note TEXT")
        connection.commit()
        connection.close()
        result, _, after, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn("table:visits", payload["schema_comparison"]["changed"][0]["object"])
        self.assertTrue(payload["database_unchanged"])
        self.assertIsNotNone(after)

    def test_additional_index_is_review_required(self):
        connection = sqlite3.connect(self.database)
        connection.execute("CREATE INDEX custom_visits_index ON visits(source)")
        connection.commit()
        connection.close()
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "REVIEW REQUIRED")
        self.assertIn(
            "index:custom_visits_index",
            payload["schema_comparison"]["unexpected"],
        )

    def test_additional_trigger_is_review_required(self):
        connection = sqlite3.connect(self.database)
        connection.executescript(
            """CREATE TRIGGER custom_visits_trigger
               AFTER UPDATE ON visits
               BEGIN SELECT 1; END;"""
        )
        connection.commit()
        connection.close()
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "REVIEW REQUIRED")
        self.assertIn(
            "trigger:custom_visits_trigger",
            payload["schema_comparison"]["unexpected"],
        )

    def test_additional_view_is_review_required(self):
        connection = sqlite3.connect(self.database)
        connection.execute(
            "CREATE VIEW custom_visit_view AS SELECT id FROM visits"
        )
        connection.commit()
        connection.close()
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "REVIEW REQUIRED")
        self.assertIn(
            "view:custom_visit_view",
            payload["schema_comparison"]["unexpected"],
        )

    def test_missing_expected_index_is_blocked(self):
        connection = sqlite3.connect(self.database)
        connection.execute("DROP INDEX idx_visits_idempotency")
        connection.commit()
        connection.close()
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "index:idx_visits_idempotency",
            payload["schema_comparison"]["missing"],
        )

    def test_changed_index_definition_is_blocked(self):
        connection = sqlite3.connect(self.database)
        connection.execute("DROP INDEX idx_visits_check_in")
        connection.execute(
            "CREATE INDEX idx_visits_check_in ON visits(check_out_at)"
        )
        connection.commit()
        connection.close()
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "index:idx_visits_check_in",
            [item["object"] for item in payload["schema_comparison"]["changed"]],
        )

    def test_missing_expected_trigger_is_blocked(self):
        connection = sqlite3.connect(self.database)
        connection.execute("DROP TRIGGER trg_visits_capacity")
        connection.commit()
        connection.close()
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "trigger:trg_visits_capacity",
            payload["schema_comparison"]["missing"],
        )

    def test_changed_column_definition_is_blocked(self):
        replace_visits_ddl(
            self.database,
            lambda sql: sql.replace("session_id TEXT,", "session_id BLOB,"),
        )
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "table:visits",
            [item["object"] for item in payload["schema_comparison"]["changed"]],
        )

    def test_changed_foreign_key_is_blocked(self):
        replace_visits_ddl(
            self.database,
            lambda sql: sql.replace(
                "ON DELETE CASCADE", "ON DELETE RESTRICT"
            ),
        )
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "table:visits",
            [item["object"] for item in payload["schema_comparison"]["changed"]],
        )

    def test_changed_table_constraint_is_blocked(self):
        replace_visits_ddl(
            self.database,
            lambda sql: sql.replace(
                "('INSIDE','CHECKED_OUT')",
                "('INSIDE','CHECKED_OUT','PENDING')",
            ),
        )
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "table:visits",
            [item["object"] for item in payload["schema_comparison"]["changed"]],
        )

    def test_changed_trigger_definition_is_blocked(self):
        connection = sqlite3.connect(self.database)
        connection.execute("DROP TRIGGER trg_visits_capacity")
        connection.executescript(
            """CREATE TRIGGER trg_visits_capacity
               BEFORE INSERT ON visits
               WHEN NEW.status='INSIDE'
               BEGIN SELECT RAISE(ABORT, 'changed'); END;"""
        )
        connection.commit()
        connection.close()
        result, _, _, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "trigger:trg_visits_capacity",
            [item["object"] for item in payload["schema_comparison"]["changed"]],
        )

    def test_changed_view_definition_is_review_required(self):
        custom_manifest = json.loads(gate.MANIFEST_PATH.read_text())
        expected_view_sql = "CREATE VIEW reviewed_test_view AS SELECT id FROM visits"
        custom_manifest["objects"]["view:reviewed_test_view"] = {
            "table": "reviewed_test_view",
            "sha256": hashlib.sha256(expected_view_sql.encode()).hexdigest(),
        }
        manifest_path = self.directory / "test-manifest.json"
        manifest_path.write_text(json.dumps(custom_manifest))
        original_path = gate.MANIFEST_PATH
        gate.MANIFEST_PATH = manifest_path
        try:
            connection = sqlite3.connect(self.database)
            connection.executescript(
                "CREATE VIEW reviewed_test_view AS SELECT visitor_id FROM visits"
            )
            connection.commit()
            connection.close()
            result, _, _, payload, _, _ = run_gate(
                self, self.database, self.output
            )
        finally:
            gate.MANIFEST_PATH = original_path
        self.assertEqual(payload["outcome"], "BLOCKED")
        self.assertIn(
            "view:reviewed_test_view",
            [item["object"] for item in payload["schema_comparison"]["changed"]],
        )

    def test_unreadable_database_is_review_required(self):
        bad_database = self.directory / "not-sqlite.sqlite"
        bad_database.write_text("synthetic-not-a-database")
        result, _, _, payload, _, _ = run_gate(
            self, bad_database, self.output
        )
        self.assertEqual(payload["outcome"], "REVIEW REQUIRED")
        self.assertTrue(payload["errors"])

    def test_missing_database_is_review_required_without_creation(self):
        missing = self.directory / "missing.sqlite"
        result, _, _, payload, _, _ = run_gate(
            self, missing, self.output
        )
        self.assertEqual(payload["outcome"], "REVIEW REQUIRED")
        self.assertFalse(missing.exists())

    def test_symlink_is_rejected(self):
        link = self.directory / "linked.sqlite"
        link.symlink_to(self.database)
        result, _, _, payload, _, _ = run_gate(
            self, link, self.output
        )
        self.assertEqual(payload["outcome"], "REVIEW REQUIRED")
        self.assertTrue(any("symlink" in item.lower() for item in payload["errors"]))

    def test_read_only_write_rejection_and_fingerprint_stability(self):
        before = fingerprint(self.database)
        connection = gate.open_read_only(self.database.resolve())
        try:
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone()[0], 1)
            with self.assertRaises(sqlite3.Error):
                connection.execute("CREATE TABLE forbidden_write(id INTEGER)")
        finally:
            connection.close()
        result, _, after, payload, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(before, after)
        self.assertTrue(payload["database_unchanged"])
        self.assertEqual(result, 0)

    def test_schema_fingerprint_is_deterministic(self):
        result, _, _, first, _, _ = run_gate(
            self, self.database, self.output
        )
        result, _, _, second, _, _ = run_gate(
            self, self.database, self.output
        )
        self.assertEqual(
            first["schema_fingerprint"],
            second["schema_fingerprint"],
        )

    def test_manifest_checksum_mismatch_fails_closed(self):
        manifest = json.loads(gate.MANIFEST_PATH.read_text())
        manifest["source_migrations"]["0001_visitor_management.sql"] = "0" * 64
        path = self.directory / "mismatched-manifest.json"
        path.write_text(json.dumps(manifest))
        original_path = gate.MANIFEST_PATH
        gate.MANIFEST_PATH = path
        try:
            result, _, _, payload, _, _ = run_gate(
                self, self.database, self.output
            )
        finally:
            gate.MANIFEST_PATH = original_path
        self.assertEqual(payload["outcome"], "REVIEW REQUIRED")
        self.assertTrue(any("checksum differs" in e for e in payload["errors"]))

    def test_reports_use_unique_paths_and_do_not_overwrite(self):
        first_result, _, _, _, first_json, first_markdown = run_gate(
            self, self.database, self.output
        )
        original_json = first_json.read_bytes()
        original_markdown = first_markdown.read_bytes()
        second_result, _, _, _, second_json, second_markdown = run_gate(
            self, self.database, self.output
        )
        self.assertNotEqual(first_json, second_json)
        self.assertNotEqual(first_markdown, second_markdown)
        self.assertEqual(first_json.read_bytes(), original_json)
        self.assertEqual(first_markdown.read_bytes(), original_markdown)
        self.assertEqual(first_result, 0)
        self.assertEqual(second_result, 0)


if __name__ == "__main__":
    unittest.main()
