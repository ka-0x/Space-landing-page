#!/usr/bin/env python3
"""Read-only Migration 0003 preflight checker for an explicitly supplied SQLite file."""

import argparse
import hashlib
import json
import os
import pathlib
import sqlite3
import stat
import sys
from datetime import datetime, timezone


ROOT = pathlib.Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "migrations"
TOOL_VERSION = "1.1.0"
EXPECTED_MIGRATIONS = (
    "0001_visitor_management.sql",
    "0002_security_remediation.sql",
)
ACTIVE_VISIT_STATUS = "INSIDE"
APPROVAL_WARNING = (
    "This preflight result is not permission to apply Migration 0003. "
    "It is a read-only assessment based on the database state and checks available "
    "at inspection time. A verified backup, restore test, migration review, and "
    "explicit human approval are still required before applying any migration."
)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def database_fingerprint(path):
    if path.is_symlink() or not path.is_file():
        raise OSError("database file is missing or is not a regular file")
    digest = hashlib.sha256()
    candidates = (
        path,
        pathlib.Path(str(path) + "-wal"),
        pathlib.Path(str(path) + "-shm"),
        pathlib.Path(str(path) + "-journal"),
    )
    for candidate in candidates:
        if candidate.is_file():
            digest.update(candidate.name.encode("utf-8"))
            digest.update(candidate.read_bytes())
    return digest.hexdigest()


def schema_fingerprint(connection):
    objects = {}
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema "
        "WHERE name NOT LIKE 'sqlite_%' "
        "AND type IN ('table','index','trigger','view') "
        "ORDER BY type,name"
    ).fetchall()
    for object_type, name, table_name, sql in rows:
        if sql is None:
            continue
        objects[f"{object_type}:{name}"] = {
            "type": object_type,
            "name": name,
            "table": table_name,
            "sha256": hashlib.sha256(sql.encode("utf-8")).hexdigest(),
        }
    canonical = json.dumps(
        objects, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_database_path(raw_path):
    supplied = pathlib.Path(raw_path).expanduser()
    if not supplied.exists():
        raise sqlite3.OperationalError(f"database path does not exist: {supplied}")
    if supplied.is_symlink():
        raise sqlite3.OperationalError(
            f"refusing unexpected symlink database path: {supplied}"
        )
    resolved = supplied.resolve(strict=True)
    if not resolved.is_file():
        raise sqlite3.OperationalError(
            f"database path is not a regular file: {resolved}"
        )
    if resolved.suffix.lower() not in ("", ".sqlite", ".sqlite3", ".db"):
        raise sqlite3.OperationalError(
            f"unsupported database file extension: {resolved.suffix}"
        )
    return resolved


def open_database_read_only(path):
    uri = path.as_uri() + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=2, isolation_level=None)
    connection.execute("PRAGMA query_only=ON")
    row = connection.execute("PRAGMA query_only").fetchone()
    if not row or row[0] != 1:
        connection.close()
        raise sqlite3.OperationalError("SQLite query-only mode was not enabled")
    return connection


def table_names(connection):
    return {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_schema "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }


def inspect_schema(connection):
    tables = {}
    for table_name in sorted(table_names(connection)):
        quoted = table_name.replace('"', '""')
        master = connection.execute(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name=?",
            (table_name,),
        ).fetchone()
        columns = [
            {
                "name": row[1],
                "type": str(row[2]).upper(),
                "notnull": bool(row[3]),
                "default": row[4],
                "primary_key": bool(row[5]),
            }
            for row in connection.execute(
                f'PRAGMA table_info("{quoted}")'
            ).fetchall()
        ]
        foreign_keys = [
            {
                "id": row[0],
                "sequence": row[1],
                "table": row[2],
                "from": row[3],
                "to": row[4],
                "on_update": row[5],
                "on_delete": row[6],
                "match": row[7],
            }
            for row in connection.execute(
                f'PRAGMA foreign_key_list("{quoted}")'
            ).fetchall()
        ]
        indexes = {}
        for row in connection.execute(
            f'PRAGMA index_list("{quoted}")'
        ).fetchall():
            index_name = row[1]
            master_index = connection.execute(
                "SELECT sql FROM sqlite_schema WHERE type='index' AND name=?",
                (index_name,),
            ).fetchone()
            escaped_index = index_name.replace('"', '""')
            index_columns = [
                index_row[2]
                for index_row in connection.execute(
                    f'PRAGMA index_xinfo("{escaped_index}")'
                ).fetchall()
                if index_row[5] == 1
            ]
            indexes[index_name] = {
                "unique": bool(row[2]),
                "origin": row[3],
                "partial": bool(row[4]),
                "columns": index_columns,
                "sql": master_index[0] if master_index else None,
            }
        tables[table_name] = {
            "sql": master[0] if master else None,
            "columns": columns,
            "foreign_keys": foreign_keys,
            "indexes": indexes,
        }

    triggers = {}
    for name, table_name, sql in connection.execute(
        "SELECT name,tbl_name,sql FROM sqlite_schema WHERE type='trigger'"
    ).fetchall():
        triggers[name] = {"table": table_name, "sql": sql}
    views = {
        name: sql
        for name, sql in connection.execute(
            "SELECT name,sql FROM sqlite_schema WHERE type='view'"
        ).fetchall()
    }
    return {"tables": tables, "triggers": triggers, "views": views}


def expected_starting_schema():
    connection = sqlite3.connect(":memory:")
    connection.execute("PRAGMA foreign_keys=ON")
    try:
        for migration_name in EXPECTED_MIGRATIONS:
            connection.executescript((MIGRATIONS / migration_name).read_text())
        return inspect_schema(connection)
    finally:
        connection.close()


def add_check(report, identifier, status, severity, affected, explanation, **details):
    check = {
        "id": identifier,
        "status": status,
        "severity": severity,
        "affected_records": affected,
        "explanation": explanation,
    }
    check.update(details)
    report["checks"].append(check)


def safe_count(connection, sql, parameters=()):
    row = connection.execute(sql, parameters).fetchone()
    return int(row[0]) if row else 0


def inspect_database(connection):
    report = {
        "tool_version": TOOL_VERSION,
        "inspection": {},
        "overall": "REVIEW REQUIRED",
        "checks": [],
        "schema_assessment": {},
        "migration_state_assessment": {},
        "human_review_required": False,
        "limitations": [],
        "errors": [],
        "database_unchanged": None,
    }

    report["inspection"]["sqlite_version"] = connection.execute(
        "SELECT sqlite_version()"
    ).fetchone()[0]
    report["schema_fingerprint"] = schema_fingerprint(connection)

    integrity = connection.execute("PRAGMA integrity_check").fetchall()
    integrity_ok = len(integrity) == 1 and integrity[0][0] == "ok"
    add_check(
        report,
        "sqlite_integrity",
        "pass" if integrity_ok else "inconclusive",
        "CRITICAL",
        len(integrity) if not integrity_ok else 0,
        "SQLite integrity_check returned ok."
        if integrity_ok
        else "SQLite integrity_check reported a problem requiring investigation.",
    )

    actual_tables = table_names(connection)
    required_tables = {
        "visitors",
        "visitor_pins",
        "visitor_credentials",
        "visits",
        "checkin_sessions",
        "qr_tokens",
        "staff",
        "staff_sessions",
        "visitor_sessions",
        "webauthn_challenges",
        "audit_logs",
        "system_settings",
        "kiosk_devices",
        "kiosk_sessions",
    }
    missing_tables = sorted(required_tables - actual_tables)
    add_check(
        report,
        "required_tables",
        "fail" if missing_tables else "pass",
        "CRITICAL",
        len(missing_tables),
        "One or more tables expected before Migration 0003 are missing.",
        missing_table_names=missing_tables,
    )

    can_check_visits = {"visits", "checkin_sessions", "visitors"} <= actual_tables
    if can_check_visits:
        null_count = safe_count(
            connection,
            "SELECT COUNT(*) FROM visits "
            "WHERE session_id IS NULL OR TRIM(session_id)=''",
        )
        add_check(
            report,
            "null_session_ids",
            "fail" if null_count else "pass",
            "CRITICAL",
            null_count,
            "NULL or empty session_id values cannot satisfy Migration 0003 requirements.",
        )

        dangling_sessions = safe_count(
            connection,
            "SELECT COUNT(*) FROM visits v "
            "LEFT JOIN checkin_sessions s ON s.id=v.session_id "
            "WHERE v.session_id IS NOT NULL "
            "AND TRIM(v.session_id)<>'' AND s.id IS NULL",
        )
        add_check(
            report,
            "dangling_session_references",
            "fail" if dangling_sessions else "pass",
            "CRITICAL",
            dangling_sessions,
            "Dangling session references violate the Migration 0003 session foreign key.",
        )

        dangling_visitors = safe_count(
            connection,
            "SELECT COUNT(*) FROM visits v "
            "LEFT JOIN visitors p ON p.id=v.visitor_id "
            "WHERE p.id IS NULL",
        )
        add_check(
            report,
            "dangling_visitor_references",
            "fail" if dangling_visitors else "pass",
            "CRITICAL",
            dangling_visitors,
            "Dangling visitor references violate the Migration 0003 visitor foreign key.",
        )

        open_row = connection.execute(
            "SELECT COUNT(*),"
            " SUM(CASE WHEN closed_at IS NOT NULL THEN 1 ELSE 0 END) "
            "FROM checkin_sessions WHERE state='OPEN'"
        ).fetchone()
        open_count = int(open_row[0] or 0)
        stale_open_count = int(open_row[1] or 0)
        add_check(
            report,
            "multiple_open_sessions",
            "fail" if open_count > 1 else "pass",
            "CRITICAL",
            open_count,
            "More than one OPEN session conflicts with the Migration 0003 partial unique index.",
        )
        add_check(
            report,
            "open_session_closed_at",
            "inconclusive" if stale_open_count else "pass",
            "HIGH",
            stale_open_count,
            "OPEN sessions with closed_at populated require authorised operational interpretation.",
        )

        active_groups = safe_count(
            connection,
            "SELECT COUNT(*) FROM ("
            "SELECT visitor_id FROM visits WHERE status=? "
            "GROUP BY visitor_id HAVING COUNT(*)>1"
            ")",
            (ACTIVE_VISIT_STATUS,),
        )
        active_rows = safe_count(
            connection,
            "SELECT COALESCE(SUM(row_count),0) FROM ("
            "SELECT COUNT(*) row_count FROM visits WHERE status=? "
            "GROUP BY visitor_id HAVING COUNT(*)>1"
            ")",
            (ACTIVE_VISIT_STATUS,),
        )
        add_check(
            report,
            "duplicate_active_visits",
            "fail" if active_groups else "pass",
            "CRITICAL",
            active_groups,
            "Duplicate INSIDE visits conflict with the recreated active-visitor unique index.",
            affected_visitors=active_groups,
            affected_visits=active_rows,
        )

        duplicate_groups = safe_count(
            connection,
            "SELECT COUNT(*) FROM ("
            "SELECT idempotency_key FROM visits "
            "WHERE idempotency_key IS NOT NULL "
            "GROUP BY idempotency_key HAVING COUNT(*)>1"
            ")",
        )
        duplicate_rows = safe_count(
            connection,
            "SELECT COALESCE(SUM(row_count),0) FROM ("
            "SELECT COUNT(*) row_count FROM visits "
            "WHERE idempotency_key IS NOT NULL "
            "GROUP BY idempotency_key HAVING COUNT(*)>1"
            ")",
        )
        add_check(
            report,
            "duplicate_idempotency_keys",
            "fail" if duplicate_groups else "pass",
            "CRITICAL",
            duplicate_groups,
            "Duplicate non-NULL idempotency keys conflict with the recreated unique index.",
            duplicate_key_groups=duplicate_groups,
            affected_rows=duplicate_rows,
        )
    else:
        for identifier in (
            "null_session_ids",
            "dangling_session_references",
            "dangling_visitor_references",
            "multiple_open_sessions",
            "open_session_closed_at",
            "duplicate_active_visits",
            "duplicate_idempotency_keys",
        ):
            add_check(
                report,
                identifier,
                "inconclusive",
                "CRITICAL",
                None,
                "Required visit, visitor, or session tables are missing.",
            )

    try:
        fk_rows = connection.execute("PRAGMA foreign_key_check").fetchall()
        counts = {}
        relevant = set()
        for row in fk_rows:
            table = str(row[0])
            counts[table] = counts.get(table, 0) + 1
            if table in {"visits", "checkin_sessions", "visitors"}:
                relevant.add(table)
        add_check(
            report,
            "foreign_key_check",
            "fail" if fk_rows else "pass",
            "CRITICAL",
            len(fk_rows),
            "PRAGMA foreign_key_check found violations relevant to Migration 0003."
            if relevant else "PRAGMA foreign_key_check found violations outside the primary migration tables.",
            counts_by_table=counts,
            migration_relevant_tables=sorted(relevant),
        )
    except sqlite3.Error as exc:
        add_check(
            report,
            "foreign_key_check",
            "inconclusive",
            "CRITICAL",
            None,
            "Foreign-key inspection could not be completed safely.",
        )
        report["errors"].append(str(exc))

    actual_schema = inspect_schema(connection)
    expected_schema = expected_starting_schema()
    expected_tables = expected_schema["tables"]
    actual_tables_schema = actual_schema["tables"]
    missing_columns = {}
    unexpected_columns = {}
    missing_indexes = {}
    unexpected_indexes = {}
    column_differences = {}
    foreign_key_differences = {}

    for table_name in sorted(set(expected_tables) | set(actual_tables_schema)):
        expected = expected_tables.get(table_name)
        actual = actual_tables_schema.get(table_name)
        if actual is None or expected is None:
            continue

        expected_columns = {row["name"]: row for row in expected["columns"]}
        actual_columns = {row["name"]: row for row in actual["columns"]}
        missing = sorted(set(expected_columns) - set(actual_columns))
        unexpected = sorted(set(actual_columns) - set(expected_columns))
        if missing:
            missing_columns[table_name] = missing
        if unexpected:
            unexpected_columns[table_name] = unexpected

        for name in sorted(set(expected_columns) & set(actual_columns)):
            if expected_columns[name] != actual_columns[name]:
                column_differences.setdefault(table_name, {})[name] = {
                    "expected": expected_columns[name],
                    "actual": actual_columns[name],
                }
        if expected["foreign_keys"] != actual["foreign_keys"]:
            foreign_key_differences[table_name] = {
                "expected": expected["foreign_keys"],
                "actual": actual["foreign_keys"],
            }

        expected_index_names = set(expected["indexes"])
        actual_index_names = set(actual["indexes"])
        missing_names = sorted(expected_index_names - actual_index_names)
        unexpected_names = sorted(actual_index_names - expected_index_names)
        if missing_names:
            missing_indexes[table_name] = missing_names
        if unexpected_names:
            unexpected_indexes[table_name] = unexpected_names

    extra_tables = sorted(set(actual_tables_schema) - set(expected_tables))
    missing_tables_from_schema = sorted(set(expected_tables) - set(actual_tables_schema))
    extra_visit_columns = unexpected_columns.get("visits", [])
    extra_visit_indexes = unexpected_indexes.get("visits", [])
    extra_visit_triggers = sorted(
        name
        for name, details in actual_schema["triggers"].items()
        if details["table"] == "visits"
        and name not in {
            trigger_name
            for trigger_name, trigger_details in expected_schema["triggers"].items()
            if trigger_details["table"] == "visits"
        }
    )
    extra_visit_views = sorted(
        name
        for name in actual_schema["views"]
        if name.lower().startswith("visits")
    )

    add_check(
        report,
        "unexpected_visit_columns",
        "inconclusive" if extra_visit_columns else "pass",
        "MEDIUM",
        len(extra_visit_columns),
        "Unexpected visits columns may be lost during the table rebuild.",
        object_names=extra_visit_columns,
    )
    add_check(
        report,
        "unexpected_visit_indexes",
        "inconclusive" if extra_visit_indexes else "pass",
        "MEDIUM",
        len(extra_visit_indexes),
        "Unexpected visits indexes may be lost or invalidated by the rebuild.",
        object_names=extra_visit_indexes,
    )
    add_check(
        report,
        "unexpected_visit_triggers",
        "inconclusive" if extra_visit_triggers else "pass",
        "MEDIUM",
        len(extra_visit_triggers),
        "Unexpected visits triggers may be lost or invalidated by the rebuild.",
        object_names=extra_visit_triggers,
    )
    add_check(
        report,
        "unexpected_visit_views",
        "inconclusive" if extra_visit_views else "pass",
        "MEDIUM",
        len(extra_visit_views),
        "Objects named similarly to visits may depend on the rebuilt table.",
        object_names=extra_visit_views,
    )

    missing_schema = (
        missing_tables_from_schema
        or missing_columns
        or missing_indexes
        or column_differences
        or foreign_key_differences
    )
    add_check(
        report,
        "expected_schema_match",
        "fail" if missing_schema else "pass",
        "CRITICAL",
        None,
        "Actual schema matches the post-0001/post-0002 starting schema."
        if not missing_schema
        else "One or more expected schema elements or constraints are missing/different.",
        missing_tables=missing_tables_from_schema,
        missing_columns=missing_columns,
        missing_indexes=missing_indexes,
        column_differences=column_differences,
        foreign_key_differences=foreign_key_differences,
    )

    unexpected_schema = bool(extra_tables or unexpected_columns or unexpected_indexes)
    add_check(
        report,
        "unexpected_schema_objects",
        "inconclusive" if unexpected_schema else "pass",
        "MEDIUM",
        len(extra_tables)
        + sum(len(names) for names in unexpected_columns.values())
        + sum(len(names) for names in unexpected_indexes.values()),
        "Unexpected tables or objects may indicate schema drift or a partial migration.",
        extra_tables=extra_tables,
        unexpected_columns=unexpected_columns,
        unexpected_indexes=unexpected_indexes,
    )

    migration_markers = {
        "kiosk_pairing_table": "kiosk_pairing_codes" in actual_tables_schema,
        "open_session_index": "idx_one_open_checkin_session"
        in actual_tables_schema.get("checkin_sessions", {}).get("indexes", {}),
        "visits_new_table": "visits_new" in actual_tables_schema,
        "visits_session_not_null": bool(
            actual_tables_schema.get("visits", {})
            and actual_tables_schema["visits"]["columns"]
            and actual_tables_schema["visits"]["columns"][6]["notnull"]
        ),
        "kiosk_paired_at_column": "paired_at" in {
            column["name"]
            for column in actual_tables_schema.get("kiosk_devices", {}).get("columns", [])
        },
    }

    migration_history = []
    known_history_tables = (
        "_migrations",
        "_cf_migrations",
        "d1_migrations",
        "schema_migrations",
        "migrations",
        "alembic_version",
    )
    for history_table in known_history_tables:
        if history_table in actual_tables_schema:
            migration_history.append(history_table)

    exact_expected = (
        not missing_schema
        and not extra_tables
        and not unexpected_columns
        and not unexpected_indexes
    )
    marker_count = sum(bool(value) for value in migration_markers.values())
    if exact_expected and marker_count == 0:
        migration_state = "expected_pre_0003_schema"
    elif marker_count >= 2 or (
        "kiosk_pairing_table" in migration_history
    ):
        migration_state = "already_migrated_through_0003"
    elif marker_count > 0:
        migration_state = "partially_modified"
    else:
        migration_state = "unknown"

    migration_status = "pass" if migration_state == "expected_pre_0003_schema" else "inconclusive"
    add_check(
        report,
        "migration_history_and_state",
        migration_status,
        "CRITICAL",
        None,
        "Schema state is absent or unknown."
        if migration_state == "unknown"
        else f"Detected migration state: {migration_state}.",
        migration_state=migration_state,
        migration_history_tables=migration_history,
        history_evidence="Migration state is inferred from actual schema markers, not from filenames or an assumed migration table.",
    )

    if migration_state in {"already_migrated_through_0003", "partially_modified"}:
        for check in report["checks"]:
            if check["id"] == "expected_schema_match" and check["status"] == "fail":
                check["status"] = "inconclusive"
                check["severity"] = "MEDIUM"
                check["explanation"] = (
                    "Schema differs from the expected pre-Migration 0003 schema "
                    "because migration markers indicate a migrated or partially modified database."
                )

    report["schema_assessment"] = {
        "missing_tables": missing_tables_from_schema,
        "extra_tables": extra_tables,
        "missing_columns": missing_columns,
        "unexpected_columns": unexpected_columns,
        "column_differences": column_differences,
        "missing_indexes": missing_indexes,
        "unexpected_indexes": unexpected_indexes,
        "foreign_key_differences": foreign_key_differences,
        "unexpected_visit_triggers": extra_visit_triggers,
        "unexpected_visit_views": extra_visit_views,
    }
    report["migration_state_assessment"] = {
        "state": migration_state,
        "known_history_tables": migration_history,
        "markers": migration_markers,
    }

    if any(check["status"] == "fail" for check in report["checks"]):
        report["overall"] = "BLOCKED"
    elif any(check["status"] == "inconclusive" for check in report["checks"]):
        report["overall"] = "REVIEW REQUIRED"
        report["human_review_required"] = True
    else:
        report["overall"] = "READY FOR HUMAN APPROVAL"

    if report["overall"] != "READY FOR HUMAN APPROVAL":
        report["human_review_required"] = True
    report["limitations"] = [
        "The tool inspects the supplied local SQLite copy only.",
        "Cloudflare D1 migration-runner transaction behavior is not verified.",
        "The tool does not repair ambiguous historical records.",
        "READY FOR HUMAN APPROVAL is not migration approval or a success guarantee.",
    ]
    return report


def unique_report_paths(output_dir, overwrite):
    output_dir.mkdir(parents=True, exist_ok=True)
    base_md = output_dir / "migration-0003-preflight.md"
    base_json = output_dir / "migration-0003-preflight.json"
    if overwrite:
        return base_md, base_json
    if not base_md.exists() and not base_json.exists():
        return base_md, base_json
    suffix = 1
    while True:
        md = output_dir / f"migration-0003-preflight-{suffix}.md"
        js = output_dir / f"migration-0003-preflight-{suffix}.json"
        if not md.exists() and not js.exists():
            return md, js
        suffix += 1


def build_markdown(report, database_path, fingerprint, before, after, metadata):
    lines = [
        "# Migration 0003 Preflight Report",
        "",
        f"- **Inspection timestamp:** {report['inspection']['timestamp']}",
        f"- **Resolved database path:** `{database_path}`",
        "- **Read-only confirmation:** Yes; SQLite URI mode `mode=ro` and `PRAGMA query_only=ON`.",
        f"- **Database size:** {metadata['size']} bytes",
        f"- **Database modified timestamp:** {metadata['mtime']}",
        f"- **Database SHA-256:** `{fingerprint}`",
        f"- **File unchanged:** {'Yes' if report['database_unchanged'] else 'No or unverified'}",
        f"- **SQLite version:** {report['inspection'].get('sqlite_version', 'unavailable')}",
        f"- **Tool version:** {report['tool_version']}",
        f"- **Overall readiness:** **{report['overall']}**",
        "",
        "No visitor names, phone numbers, emails, PIN values, passkey data, authentication "
        "tokens, or raw record rows are included in this report.",
        "",
        "## Summary",
        "",
        "| Check | Result | Affected records | Severity | Explanation |",
        "|---|---|---:|---|---|",
    ]
    for check in report["checks"]:
        affected = "N/A" if check["affected_records"] is None else str(check["affected_records"])
        explanation = str(check["explanation"]).replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {check['id']} | {check['status'].upper()} | {affected} | "
            f"{check['severity']} | {explanation} |"
        )
    lines.extend(
        [
            "",
            "## Detailed findings",
            "",
            f"- Schema/migration state: `{report['migration_state_assessment']['state']}`",
        ]
    )
    for check in report["checks"]:
        if check["status"] != "pass":
            lines.append(f"- **{check['id']}** ({check['severity']}): {check['explanation']}")
    if not report["errors"]:
        lines.append("- No inspection errors were reported.")
    else:
        lines.extend(f"- Error: {error}" for error in report["errors"])

    lines.extend(
        [
            "",
            "## Checks that could not be completed",
            "",
        ]
    )
    inconclusive = [check["id"] for check in report["checks"] if check["status"] == "inconclusive"]
    lines.extend(
        [f"- {check_id}" for check_id in inconclusive]
        or ["- None."]
    )
    lines.extend(
        [
            "",
            "## Recommended human actions",
            "",
            "- Investigate all BLOCKED findings and all unexpected or missing schema objects.",
            "- Do not assign session or visitor relationships from timestamps.",
            "- Preserve original records and obtain authorisation before changing duplicates or session states.",
            "- Verify a restorable backup and restore test before migration rehearsal.",
            "",
            "## Limitations",
            "",
        ]
    )
    lines.extend(f"- {item}" for item in report["limitations"])
    lines.extend(
        [
            "",
            "## Final approval warning",
            "",
            APPROVAL_WARNING,
            "",
        ]
    )
    return "\n".join(lines)


def build_error_report(database_path, error, fingerprint_before):
    return {
        "tool_version": TOOL_VERSION,
        "inspection": {
            "timestamp": utc_now(),
            "sqlite_version": None,
            "database_path": str(database_path),
            "fingerprint_before": fingerprint_before,
            "fingerprint_after": None,
        },
        "overall": "REVIEW REQUIRED",
        "target": None,
        "database_fingerprint": None,
        "schema_fingerprint": None,
        "checks": [
            {
                "id": "read_only_open",
                "status": "inconclusive",
                "severity": "CRITICAL",
                "affected_records": None,
                "explanation": "The database could not be opened or fully inspected safely.",
            }
        ],
        "schema_assessment": {},
        "migration_state_assessment": {"state": "unknown"},
        "human_review_required": True,
        "limitations": [
            "The database could not be inspected read-only.",
            "No compatibility claim can be made.",
        ],
        "errors": [str(error)],
        "database_unchanged": None,
    }


def choose_report_paths(args):
    if args.markdown_report or args.json_report:
        md_path = (
            pathlib.Path(args.markdown_report).expanduser()
            if args.markdown_report
            else pathlib.Path("migration-0003-preflight.md")
        )
        json_path = (
            pathlib.Path(args.json_report).expanduser()
            if args.json_report
            else pathlib.Path("migration-0003-preflight.json")
        )
        md_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        if not args.overwrite and (md_path.exists() or json_path.exists()):
            raise FileExistsError(
                "existing report path detected; use --overwrite or a missing --output directory"
            )
        return md_path, json_path
    return unique_report_paths(pathlib.Path(args.output).expanduser(), args.overwrite)


def write_error_reports(args, report, database_path, fingerprint):
    md_path, json_path = choose_report_paths(args)
    metadata = {
        "size": database_path.stat().st_size if database_path.is_file() else 0,
        "mtime": (
            datetime.fromtimestamp(database_path.stat().st_mtime, timezone.utc).isoformat()
            if database_path.is_file()
            else "unavailable"
        ),
    }
    md_path.write_text(
        build_markdown(
            report,
            database_path,
            fingerprint,
            fingerprint,
            fingerprint,
            metadata,
        ),
        encoding="utf-8",
    )
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"Markdown report: {md_path}")
    print(f"JSON report: {json_path}")


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Read-only Migration 0003 SQLite preflight checker"
    )
    parser.add_argument("--database", required=True, help="Explicit local SQLite database file")
    parser.add_argument(
        "--output",
        default="preflight-report",
        help="Directory for generated Markdown and JSON reports",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Explicitly allow overwriting migration-0003-preflight.md/json",
    )
    parser.add_argument("--markdown-report", help=argparse.SUPPRESS)
    parser.add_argument("--json-report", help=argparse.SUPPRESS)
    parser.add_argument("--target-environment")
    parser.add_argument("--cloudflare-account-id")
    parser.add_argument("--d1-database-id")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    target_values = (
        args.target_environment,
        args.cloudflare_account_id,
        args.d1_database_id,
    )
    if any(target_values) and not all(target_values):
        print("REVIEW REQUIRED: all target identity arguments must be supplied together")
        return 2
    target = (
        {
            "environment": args.target_environment,
            "cloudflare_account_id": args.cloudflare_account_id,
            "d1_database_id": args.d1_database_id,
        }
        if all(target_values)
        else None
    )
    try:
        database_path = validate_database_path(args.database)
    except (sqlite3.Error, OSError) as exc:
        print(f"REVIEW REQUIRED: database path rejected: {exc}")
        print("READ-ONLY mode: not entered.")
        report = build_error_report(pathlib.Path(args.database).expanduser(), exc, None)
        try:
            write_error_reports(args, report, pathlib.Path(args.database).expanduser(), None)
        except (OSError, FileExistsError) as report_exc:
            print(f"Could not write report: {report_exc}")
        return 2

    print(f"Resolved database path: {database_path}")
    print("READ-ONLY mode: mode=ro; query_only=ON")

    fingerprint_before = database_fingerprint(database_path)
    try:
        connection = open_database_read_only(database_path)
    except (sqlite3.Error, OSError) as exc:
        report = build_error_report(database_path, exc, fingerprint_before)
        print(f"REVIEW REQUIRED: could not open read-only: {exc}")
        try:
            write_error_reports(args, report, database_path, fingerprint_before)
        except (OSError, FileExistsError) as report_exc:
            print(f"Could not write report: {report_exc}")
        return 2

    try:
        report = inspect_database(connection)
    except (sqlite3.Error, RuntimeError) as exc:
        report = build_error_report(database_path, exc, fingerprint_before)
    finally:
        connection.close()

    try:
        fingerprint_after = database_fingerprint(database_path)
    except OSError:
        fingerprint_after = None
    database_unchanged = (
        fingerprint_before is not None
        and fingerprint_after is not None
        and fingerprint_before == fingerprint_after
    )
    report["database_unchanged"] = database_unchanged
    report["database_fingerprint"] = fingerprint_after
    report["target"] = target
    report["checks"].append(
        {
            "id": "database_unchanged",
            "status": "pass" if database_unchanged else "fail",
            "severity": "CRITICAL",
            "affected_records": 0 if database_unchanged else None,
            "explanation": (
                "Database fingerprint remained unchanged during inspection."
                if database_unchanged
                else "Database fingerprint changed or could not be established."
            ),
        }
    )
    if not database_unchanged:
        report["overall"] = "BLOCKED"
        report["human_review_required"] = True
    report["inspection"]["timestamp"] = utc_now()
    report["inspection"]["database_path"] = str(database_path)
    report["inspection"]["fingerprint_before"] = fingerprint_before
    report["inspection"]["fingerprint_after"] = fingerprint_after
    try:
        metadata = {
            "size": database_path.stat().st_size,
            "mtime": datetime.fromtimestamp(
                database_path.stat().st_mtime, timezone.utc
            ).isoformat(),
        }
    except OSError:
        metadata = {"size": None, "mtime": "unavailable"}
    report["inspection"]["database_metadata"] = metadata
    report["inspection"]["read_only"] = True

    try:
        md_path, json_path = choose_report_paths(args)
    except (OSError, FileExistsError) as exc:
        print(f"Report not written: {exc}")
        return 2

    md_path.write_text(
        build_markdown(
            report,
            database_path,
            fingerprint_after,
            fingerprint_before,
            fingerprint_after,
            metadata,
        ),
        encoding="utf-8",
    )
    json_path.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"{report['overall']}: inspection completed")
    print(f"Database unchanged: {'yes' if report['database_unchanged'] else 'no or unverified'}")
    print(f"Markdown report: {md_path}")
    print(f"JSON report: {json_path}")
    return 0 if report["overall"] == "READY FOR HUMAN APPROVAL" else 1


if __name__ == "__main__":
    sys.exit(main())
