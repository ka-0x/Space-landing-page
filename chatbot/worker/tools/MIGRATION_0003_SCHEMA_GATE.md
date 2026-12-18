# Migration 0003 Schema Approval Gate

## Purpose and limits

`migration_0003_schema_gate.py` is a standalone, read-only gate that compares an explicitly selected local SQLite database schema with the checked-in manifest `migration_0003_pre0003_schema_manifest.json`. The manifest describes the expected post-migration-0001-and-0002, pre-migration-0003 schema.

The gate never reads table rows to create the schema baseline and never executes migration SQL. It checks the SHA-256 checksums of migrations 0001 and 0002 against the manifest; a changed migration source makes the gate fail closed. It inspects only SQLite schema metadata and aggregate counts for the constraints Migration 0003 will introduce or recreate.

The gate does not run, authorise, or make Migration 0003 safe. It is not integrated into Wrangler or Cloudflare D1 migration execution. A developer can bypass it by directly invoking a migration command. A `READY FOR HUMAN APPROVAL` result requires a separate human review and is not approval.

## How the manifest was established

The manifest is a checked-in, explicit snapshot derived from the reviewed SQL definitions in migrations 0001 and 0002. Its schema object hashes were generated from a fresh in-memory SQLite schema created from those migration files and then recorded in the manifest. The database being inspected is never used to generate or update the baseline. The manifest also stores source migration checksums, and the gate verifies them before comparison.

The reference SQLite version is recorded in the manifest. A different SQLite version produces `REVIEW REQUIRED`; it must not be “fixed” by regenerating the manifest from an unverified target database.

## Use

Run against an explicitly supplied authorised local copy:

```bash
python3 chatbot/worker/tools/migration_0003_schema_gate.py \
  --database /absolute/path/to/authorised-copy.sqlite \
  --output /absolute/path/to/private-report-directory \
  --target-environment declared-environment \
  --cloudflare-account-id declared-account-id \
  --d1-database-id declared-d1-uuid
```

The three `--target-*` values are optional report annotations and must be supplied together. They are caller assertions, not authenticated Cloudflare identity. Approval evidence checks require the declarations to match the signed record but cannot establish that the local file belongs to that D1 database.

The gate opens the database with SQLite URI `mode=ro`, enables and verifies `PRAGMA query_only=ON`, and prints no table rows. It writes uniquely named Markdown and JSON reports in the requested output directory. Existing report files are not overwritten. The report directory is separate from the database.

Exit codes:

- `0`: `READY FOR HUMAN APPROVAL`.
- `1`: `BLOCKED` or `REVIEW REQUIRED`.
- `2`: report output could not be written.

## What is compared

- Expected tables, explicit indexes, triggers, and views.
- A SHA-256 digest of each object's `sqlite_schema.sql` definition.
- Missing, extra, or changed definitions.
- The source checksums of migrations 0001 and 0002.
- Aggregate `foreign_key_check`, invalid visit/session/visitor references, duplicate active visit groups, duplicate non-NULL idempotency groups, and multiple OPEN sessions.

The schema fingerprint is computed deterministically from the sorted object inventory and its definition hashes. Reports also include a database-file-and-sidecar fingerprint, inspection timestamp, and `database_unchanged` result; an unavailable or changed final fingerprint blocks readiness. Reports include object names and hashes, not database row contents or visitor/staff information.

## Outcomes

- `BLOCKED`: required schema objects are missing/changed, known data-integrity checks fail, or the database changes during inspection.
- `REVIEW REQUIRED`: extra/unexpected schema objects or an inspection uncertainty exists.
- `READY FOR HUMAN APPROVAL`: the schema matches the manifest and the implemented integrity checks pass.

Every non-ready outcome exits nonzero. Any unexpected object prevents READY. Review every listed mismatch; the tool does not copy, recreate, delete, or repair objects.

## Enforcement limitation and next step

This Python tool is not an enforcement mechanism for Cloudflare D1. Wrangler/D1 migration commands do not automatically consult this manifest, and a direct migration invocation can bypass the gate. This task intentionally does not build a migration wrapper.

Before any real migration is considered, the next engineering task should design and review a controlled migration process that requires an approval record tied to the exact database identity, schema fingerprint, migration checksum, and inspection time. That process must re-check the fingerprint immediately before execution and refuse unknown differences. It must also be tested with the actual approved D1 migration runner, including transaction failure and recovery behavior. Until such enforcement and D1 behavior are verified, use this gate as advisory evidence only and do not claim the migration is safe.

## Safety and limitations

- Use only an authorised local copy. Do not copy production personal data into ordinary development environments.
- The gate does not connect to Cloudflare, call Wrangler, execute migrations, repair rows, or alter the database.
- Hash equality does not prove data correctness, database ownership, or human approval.
- The database-file fingerprint identifies inspected local bytes; it is not an authenticated or live D1 identity.
- The gate is not proof of Cloudflare D1 compatibility or migration-runner atomicity.
- A concurrent database change or SQLite sidecar behavior can invalidate inspection; `database_unchanged` is checked using file and sidecar fingerprints.
- A ready result is not migration approval, a success guarantee, or a substitute for backup, restore testing, migration review, and explicit sign-off.
