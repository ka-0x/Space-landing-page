import pathlib
import sqlite3
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations"


def apply_all_through_0016(connection):
    for path in sorted(MIGRATIONS.glob("*.sql")):
        if path.name <= "0016_onsite_checkin_link.sql":
            connection.executescript(path.read_text())
    connection.commit()


def apply_0017(connection):
    connection.executescript((MIGRATIONS / "0017_onsite_checkin_token_unique.sql").read_text())
    connection.commit()


class Migration0017Tests(unittest.TestCase):
    def test_fresh_database_creates_index(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            apply_all_through_0016(connection)
            apply_0017(connection)
            indexes = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='qr_tokens'"
                ).fetchall()
            }
            self.assertIn("idx_qr_tokens_one_active_onsite_per_session", indexes)
            # Index definition check
            sql = connection.execute(
                "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_qr_tokens_one_active_onsite_per_session'"
            ).fetchone()[0]
            self.assertIn("token_kind = 'onsite'", sql)
            self.assertIn("revoked_at IS NULL", sql)
        finally:
            connection.close()

    def test_existing_database_preserves_qr_and_onsite_tokens(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            apply_all_through_0016(connection)
            # seed session + tokens
            connection.execute(
                "INSERT INTO checkin_sessions (id,state,capacity,opened_at) VALUES ('s1','OPEN',100,'2026-12-15T09:00:00Z')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('qr1','s1','2026-12-16T00:00:00Z','qr')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind,revoked_at) VALUES ('os1','s1','2026-12-16T00:00:00Z','onsite',NULL)"
            )
            connection.commit()
            apply_0017(connection)
            rows = connection.execute("SELECT token_hash,token_kind,revoked_at FROM qr_tokens ORDER BY token_hash").fetchall()
            self.assertEqual(rows, [("os1", "onsite", None), ("qr1", "qr", None)])
        finally:
            connection.close()

    def test_rejects_two_non_revoked_onsite_same_session(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            apply_all_through_0016(connection)
            connection.execute(
                "INSERT INTO checkin_sessions (id,state,capacity,opened_at) VALUES ('s1','OPEN',100,'2026-12-15T09:00:00Z')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('os1','s1','2026-12-16T00:00:00Z','onsite')"
            )
            connection.commit()
            apply_0017(connection)
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('os2','s1','2026-12-16T00:00:00Z','onsite')"
                )
        finally:
            connection.close()

    def test_allows_separate_sessions_separate_onsite(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            apply_all_through_0016(connection)
            connection.execute(
                "INSERT INTO checkin_sessions (id,state,capacity,opened_at) VALUES ('s1','OPEN',100,'2026-12-15T09:00:00Z')"
            )
            connection.execute(
                "INSERT INTO checkin_sessions (id,state,capacity,opened_at) VALUES ('s2','PAUSED',100,'2026-12-15T09:00:00Z')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('os1','s1','2026-12-16T00:00:00Z','onsite')"
            )
            connection.commit()
            apply_0017(connection)
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('os2','s2','2026-12-16T00:00:00Z','onsite')"
            )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM qr_tokens WHERE token_kind='onsite'").fetchone()[0], 2)
        finally:
            connection.close()

    def test_allows_multiple_qr_tokens(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            apply_all_through_0016(connection)
            connection.execute(
                "INSERT INTO checkin_sessions (id,state,capacity,opened_at) VALUES ('s1','OPEN',100,'2026-12-15T09:00:00Z')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('qr1','s1','2026-12-16T00:00:00Z','qr')"
            )
            connection.commit()
            apply_0017(connection)
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('qr2','s1','2026-12-16T00:00:00Z','qr')"
            )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM qr_tokens WHERE token_kind='qr'").fetchone()[0], 2)
        finally:
            connection.close()

    def test_preflight_duplicate_active_onsite_tokens_block_migration(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            apply_all_through_0016(connection)
            connection.execute(
                "INSERT INTO checkin_sessions (id,state,capacity,opened_at) VALUES ('s1','OPEN',100,'2026-12-15T09:00:00Z')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('os1','s1','2026-12-16T00:00:00Z','onsite')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('os2','s1','2026-12-16T00:00:00Z','onsite')"
            )
            connection.commit()
            with self.assertRaises(sqlite3.IntegrityError):
                apply_0017(connection)
        finally:
            connection.close()

    def test_revoked_token_allows_replacement(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            apply_all_through_0016(connection)
            connection.execute(
                "INSERT INTO checkin_sessions (id,state,capacity,opened_at) VALUES ('s1','OPEN',100,'2026-12-15T09:00:00Z')"
            )
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind,revoked_at) VALUES ('os1','s1','2026-12-16T00:00:00Z','onsite','2026-12-15T10:00:00Z')"
            )
            connection.commit()
            apply_0017(connection)
            connection.execute(
                "INSERT INTO qr_tokens (token_hash,session_id,expires_at,token_kind) VALUES ('os2','s1','2026-12-16T00:00:00Z','onsite')"
            )
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM qr_tokens WHERE token_kind='onsite' AND revoked_at IS NULL").fetchone()[0], 1)
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
