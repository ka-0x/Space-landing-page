#!/usr/bin/env python3
"""Read-only, manifest-backed schema approval gate for Migration 0003."""

import argparse
import hashlib
import json
import pathlib
import sqlite3
import sys
from datetime import datetime, timezone


ROOT = pathlib.Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "tools" / "migration_0003_pre0003_schema_manifest.json"
MIGRATIONS_PATH = ROOT / "migrations"
EXPECTED_MIGRATIONS = (
    "0001_visitor_management.sql",
    "0002_security_remediation.sql",
)
TOOL_VERSION = "1.1.0"
APPROVAL_WARNING = (
    "This gate does not authorise or execute Migration 0003. A human must review "
    "and approve the report. Direct Wrangler/D1 migration commands can bypass this "
    "standalone tool."
)


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def fingerprint_files(path):
    if path.is_symlink() or not path.is_file():
        raise OSError("database file is missing or is not a regular file")
    digest = hashlib.sha256()
    for candidate in (
        path,
        pathlib.Path(str(path) + "-wal"),
        pathlib.Path(str(path) + "-shm"),
        pathlib.Path(str(path) + "-journal"),
    ):
        if candidate.is_file():
            digest.update(candidate.name.encode("utf-8"))
            with candidate.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
    return digest.hexdigest()


def validate_path(value):
    path = pathlib.Path(value).expanduser()
    if path.is_symlink():
        raise ValueError(f"database path is a symlink: {path}")
    if not path.exists():
        raise ValueError(f"database does not exist: {path}")
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"database is not a regular file: {resolved}")
    return resolved


def open_read_only(path):
    connection = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        isolation_level=None,
        timeout=2,
    )
    connection.execute("PRAGMA query_only=ON")
    if connection.execute("PRAGMA query_only").fetchone()[0] != 1:
        connection.close()
        raise sqlite3.OperationalError("query_only could not be enabled")
    return connection


def load_manifest():
    with MANIFEST_PATH.open("r", encoding="utf-8") as handle:
        manifest = json.load(handle)
    if manifest.get("manifest_version") != 1:
        raise ValueError("unsupported schema manifest version")
    if manifest.get("baseline") != "post-0001-and-0002/pre-0003":
        raise ValueError("schema manifest baseline is not the expected pre-0003 state")

    source_hashes = manifest.get("source_migrations")
    if not isinstance(source_hashes, dict):
        raise ValueError("manifest is missing migration source checksums")
    for filename in EXPECTED_MIGRATIONS:
        expected_hash = source_hashes.get(filename)
        migration_path = MIGRATIONS_PATH / filename
        if not expected_hash or not migration_path.is_file():
            raise ValueError(f"manifest source migration unavailable: {filename}")
        actual_hash = sha256_bytes(migration_path.read_bytes())
        if actual_hash != expected_hash:
            raise ValueError(
                f"approved migration checksum differs from manifest: {filename}"
            )
    return manifest


def actual_schema(connection):
    result = {}
    rows = connection.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema "
        "WHERE name NOT LIKE 'sqlite_%' "
        "AND type IN ('table','index','trigger','view') "
        "ORDER BY type,name"
    ).fetchall()
    for object_type, name, table_name, sql in rows:
        if sql is None:
            continue
        key = f"{object_type}:{name}"
        result[key] = {
            "type": object_type,
            "name": name,
            "table": table_name,
            "sha256": sha256_bytes(sql.encode("utf-8")),
        }
    return result


def object_fingerprint(objects):
    canonical = json.dumps(
        objects,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return sha256_bytes(canonical)


def compare_schema(expected_objects, actual_objects):
    expected_names = set(expected_objects)
    actual_names = set(actual_objects)
    missing = sorted(expected_names - actual_names)
    unexpected = sorted(actual_names - expected_names)
    changed = []
    for key in sorted(expected_names & actual_names):
        if expected_objects[key]["sha256"] != actual_objects[key]["sha256"]:
            changed.append(
                {
                    "object": key,
                    "table": expected_objects[key]["table"],
                    "expected_sha256": expected_objects[key]["sha256"],
                    "actual_sha256": actual_objects[key]["sha256"],
                }
            )
    return {
        "missing": missing,
        "unexpected": unexpected,
        "changed": changed,
        "matches": not missing and not unexpected and not changed,
    }


def run_integrity_checks(connection):
    checks = []
    integrity_rows = connection.execute("PRAGMA integrity_check").fetchall()
    integrity_ok = len(integrity_rows) == 1 and integrity_rows[0][0] == "ok"
    checks.append(
        {
            "id": "sqlite_integrity_check",
            "status": "PASS" if integrity_ok else "BLOCKED",
            "count": 0 if integrity_ok else len(integrity_rows),
        }
    )
    table_set = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }

    fk_rows = connection.execute("PRAGMA foreign_key_check").fetchall()
    fk_counts = {}
    for row in fk_rows:
        table_name = str(row[0])
        fk_counts[table_name] = fk_counts.get(table_name, 0) + 1
    checks.append(
        {
            "id": "foreign_key_check",
            "status": "BLOCKED" if fk_rows else "PASS",
            "count": len(fk_rows),
            "tables": dict(sorted(fk_counts.items())),
        }
    )

    needed = {"visits", "visitors", "checkin_sessions"}
    if not needed <= table_set:
        checks.append(
            {
                "id": "migration_0003_data_integrity",
                "status": "REVIEW REQUIRED",
                "reason": "Required VMS tables are missing; migration-specific data checks cannot run.",
            }
        )
        return checks

    visit_columns = {
        row[1]
        for row in connection.execute("PRAGMA table_info(visits)").fetchall()
    }
    required_visit_columns = {
        "visitor_id",
        "session_id",
        "status",
        "idempotency_key",
    }
    if not required_visit_columns <= visit_columns:
        checks.append(
            {
                "id": "migration_0003_data_integrity",
                "status": "REVIEW REQUIRED",
                "reason": "Required visits columns are missing; migration-specific data checks cannot run.",
            }
        )
        return checks

    queries = (
        (
            "null_or_empty_session_ids",
            "SELECT COUNT(*) FROM visits WHERE session_id IS NULL OR TRIM(session_id)=''",
            "BLOCKED",
        ),
        (
            "dangling_session_references",
            "SELECT COUNT(*) FROM visits v LEFT JOIN checkin_sessions s "
            "ON s.id=v.session_id WHERE v.session_id IS NOT NULL "
            "AND TRIM(v.session_id)<>'' AND s.id IS NULL",
            "BLOCKED",
        ),
        (
            "dangling_visitor_references",
            "SELECT COUNT(*) FROM visits v LEFT JOIN visitors p "
            "ON p.id=v.visitor_id WHERE p.id IS NULL",
            "BLOCKED",
        ),
        (
            "duplicate_active_visit_groups",
            "SELECT COUNT(*) FROM (SELECT visitor_id FROM visits "
            "WHERE status='INSIDE' GROUP BY visitor_id HAVING COUNT(*)>1)",
            "BLOCKED",
        ),
        (
            "duplicate_non_null_idempotency_groups",
            "SELECT COUNT(*) FROM (SELECT idempotency_key FROM visits "
            "WHERE idempotency_key IS NOT NULL "
            "GROUP BY idempotency_key HAVING COUNT(*)>1)",
            "BLOCKED",
        ),
        (
            "multiple_open_sessions",
            "SELECT CASE WHEN COUNT(*)>1 THEN COUNT(*) ELSE 0 END "
            "FROM checkin_sessions WHERE state='OPEN'",
            "BLOCKED",
        ),
        (
            "open_sessions_with_closed_at",
            "SELECT COUNT(*) FROM checkin_sessions "
            "WHERE state='OPEN' AND closed_at IS NOT NULL",
            "REVIEW REQUIRED",
        ),
    )
    failures = []
    for check_id, sql, nonzero_status in queries:
        count = int(connection.execute(sql).fetchone()[0] or 0)
        status = nonzero_status if count else "PASS"
        checks.append({"id": check_id, "status": status, "count": count})
        if count and status == "BLOCKED":
            failures.append(check_id)
    checks.append(
        {
            "id": "migration_0003_data_integrity",
            "status": "BLOCKED" if failures else "PASS",
            "failed_checks": failures,
        }
    )
    return checks


def assess(manifest, actual_objects, integrity_checks):
    expected = manifest.get("objects")
    if not isinstance(expected, dict) or not expected:
        raise ValueError("schema manifest has no reviewed object inventory")
    comparison = compare_schema(expected, actual_objects)
    blocked_checks = [
        check["id"]
        for check in integrity_checks
        if check["status"] == "BLOCKED"
    ]
    review_checks = [
        check["id"]
        for check in integrity_checks
        if check["status"] == "REVIEW REQUIRED"
    ]
    if blocked_checks or comparison["missing"] or comparison["changed"]:
        outcome = "BLOCKED"
    elif comparison["unexpected"] or review_checks:
        outcome = "REVIEW REQUIRED"
    else:
        outcome = "READY FOR HUMAN APPROVAL"
    return outcome, comparison


def allocate_report_paths(output_dir):
    output_dir.mkdir(parents=True, exist_ok=True)
    number = 0
    while True:
        suffix = "" if number == 0 else f"-{number}"
        markdown = output_dir / f"migration-0003-schema-gate{suffix}.md"
        json_path = output_dir / f"migration-0003-schema-gate{suffix}.json"
        if (
            not markdown.exists()
            and not markdown.is_symlink()
            and not json_path.exists()
            and not json_path.is_symlink()
        ):
            return markdown, json_path
        number += 1


def render_markdown(report):
    lines = [
        "# Migration 0003 Schema Approval Gate",
        "",
        f"- **Outcome:** {report['outcome']}",
        f"- **Inspection time (UTC):** {report['inspection_time']}",
        f"- **Database:** `{report['database_path']}`",
        "- **Access mode:** SQLite `mode=ro`; `PRAGMA query_only=ON`",
        f"- **Schema fingerprint (SHA-256):** `{report.get('schema_fingerprint', 'unavailable')}`",
        f"- **Database unchanged:** {'Yes' if report.get('database_unchanged') else 'No or unverified'}",
        "",
        "This report contains schema object names and aggregate integrity counts only; it does not contain database rows.",
        "",
        "## Schema differences",
        "",
    ]
    comparison = report.get("schema_comparison", {})
    for kind in ("missing", "unexpected"):
        entries = comparison.get(kind, [])
        lines.append(f"### {kind.title()} objects")
        lines.extend(f"- `{name}`" for name in entries) if entries else lines.append("- None.")
        lines.append("")
    lines.append("### Changed definitions")
    changed = comparison.get("changed", [])
    if changed:
        for item in changed:
            lines.append(
                f"- `{item['object']}` (table `{item['table']}`): expected "
                f"`{item['expected_sha256']}`, found `{item['actual_sha256']}`"
            )
    else:
        lines.append("- None.")
    lines.extend(["", "## Integrity checks", ""])
    for check in report.get("integrity_checks", []):
        lines.append(
            f"- **{check['id']}**: {check['status']}"
            + (f" (count: {check['count']})" if "count" in check else "")
            + (f" — {check['reason']}" if "reason" in check else "")
        )
    if report.get("errors"):
        lines.extend(["", "## Errors", ""])
        lines.extend(f"- {error}" for error in report["errors"])
    lines.extend(
        [
            "",
            "## Approval limitation",
            "",
            APPROVAL_WARNING,
            "",
            "A READY result is only a comparison result. It is not approval, not a guarantee of migration success, and is not automatically enforced by Wrangler or Cloudflare D1.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Read-only schema approval gate for Migration 0003"
    )
    parser.add_argument("--database", required=True, help="Explicit SQLite database path")
    parser.add_argument(
        "--output",
        required=True,
        help="Directory for uniquely named Markdown and JSON reports",
    )
    parser.add_argument("--target-environment")
    parser.add_argument("--cloudflare-account-id")
    parser.add_argument("--d1-database-id")
    args = parser.parse_args(argv)
    target_values = (
        args.target_environment,
        args.cloudflare_account_id,
        args.d1_database_id,
    )
    if any(target_values) and not all(target_values):
        parser.error("all target identity arguments must be supplied together")
    report = {
        "tool_version": TOOL_VERSION,
        "inspection_time": utc_now(),
        "outcome": "REVIEW REQUIRED",
        "database_path": str(args.database),
        "schema_fingerprint": None,
        "schema_comparison": {},
        "integrity_checks": [],
        "errors": [],
        "human_approval_required": True,
        "migration_execution_enforced": False,
        "target": (
            {
                "environment": args.target_environment,
                "cloudflare_account_id": args.cloudflare_account_id,
                "d1_database_id": args.d1_database_id,
            }
            if all(target_values)
            else None
        ),
    }

    database_path = None
    before = None
    connection = None
    try:
        database_path = validate_path(args.database)
        report["database_path"] = str(database_path)
        before = fingerprint_files(database_path)
        manifest = load_manifest()
        connection = open_read_only(database_path)
        connection.execute("BEGIN")
        actual_objects = actual_schema(connection)
        report["schema_fingerprint"] = object_fingerprint(actual_objects)
        report["integrity_checks"] = run_integrity_checks(connection)
        if sqlite3.sqlite_version != manifest.get("reference_sqlite_version"):
            report["integrity_checks"].append(
                {
                    "id": "sqlite_version_match",
                    "status": "REVIEW REQUIRED",
                    "reference": manifest.get("reference_sqlite_version"),
                    "actual": sqlite3.sqlite_version,
                }
            )
        outcome, comparison = assess(manifest, actual_objects, report["integrity_checks"])
        report["outcome"] = outcome
        report["schema_comparison"] = comparison
        report["inspection_metadata"] = {
            "sqlite_version": sqlite3.sqlite_version,
            "manifest_baseline": manifest["baseline"],
            "manifest_sqlite_version": manifest.get("reference_sqlite_version"),
            "manifest_source_migrations": sorted(manifest["source_migrations"]),
            "query_only": connection.execute("PRAGMA query_only").fetchone()[0] == 1,
        }
    except (OSError, sqlite3.Error, ValueError, json.JSONDecodeError) as exc:
        report["errors"].append(f"{type(exc).__name__}: {exc}")
        report["outcome"] = "REVIEW REQUIRED"
    finally:
        if connection is not None:
            connection.close()

    if database_path is not None:
        try:
            after = fingerprint_files(database_path)
        except OSError:
            after = None
        report["database_fingerprint"] = after
        report["database_unchanged"] = (
            before is not None and after is not None and before == after
        )
        if not report["database_unchanged"]:
            report["outcome"] = "BLOCKED"
            report["errors"].append(
                "Database file or SQLite sidecar fingerprint changed or could not be established."
            )
    else:
        report["database_unchanged"] = None
        report["database_fingerprint"] = None

    try:
        markdown_path, json_path = allocate_report_paths(pathlib.Path(args.output).expanduser())
        with markdown_path.open("x", encoding="utf-8") as handle:
            handle.write(render_markdown(report))
        with json_path.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    except OSError as exc:
        print(f"REVIEW REQUIRED: could not write report: {exc}", file=sys.stderr)
        return 2

    print(f"{report['outcome']}")
    print(f"Markdown report: {markdown_path}")
    print(f"JSON report: {json_path}")
    print(f"Database unchanged: {report['database_unchanged']}")
    if report["outcome"] == "READY FOR HUMAN APPROVAL":
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
