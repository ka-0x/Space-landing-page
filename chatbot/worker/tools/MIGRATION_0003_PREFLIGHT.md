# Migration 0003 Read-Only Preflight Checker

## Purpose

`migration_0003_preflight.py` determines whether an explicitly supplied, authorised local SQLite database copy appears ready for migration `0003_kiosk_pairing_and_session_integrity.sql`.

The checker is diagnostic only. It does not apply migrations or repair records.

## Safety model

The supplied database must exist and be a regular file. The checker opens it through a SQLite read-only URI, enables `PRAGMA query_only=ON`, and verifies that query-only mode is active. It fingerprints the database file and SQLite sidecar files before and after inspection and records the schema fingerprint. A changed or unavailable final fingerprint adds a failing critical check, sets `database_unchanged` to false, and blocks readiness.

The tool never:

- applies migrations;
- inserts, updates, deletes, or restores data;
- closes sessions or changes visit states;
- deletes duplicate records;
- creates or alters indexes, triggers, or tables;
- connects to Cloudflare or performs network requests;
- executes `wrangler`;
- searches for a database or chooses a default database;
- or writes a backup.

No database row contents are exported. Reports contain aggregate counts and structural names, not visitor names, phone numbers, email addresses, PIN values, passkey data, authentication tokens, or staff credentials.

## Authorised database copy

Obtain a local copy only through an approved process. The copy must be consistent and must not contain write activity that can race with the inspection. Keep the production or staging database unchanged. Do not point this tool at a production or staging database unless that access is separately authorised.

The supplied path must be explicit:

```bash
python3 chatbot/worker/tools/migration_0003_preflight.py \
  --database /absolute/path/to/authorised-copy.sqlite \
  --markdown-report migration-0003-preflight-report.md \
  --json-report migration-0003-preflight-report.json \
  --target-environment declared-environment \
  --cloudflare-account-id declared-account-id \
  --d1-database-id declared-d1-uuid
```

The three `--target-*` values are optional report annotations and must be supplied together. They are caller assertions only: the checker does not authenticate a Cloudflare account or establish that a local SQLite copy belongs to the declared D1 database. Approval-evidence verification requires these declarations to match the signed record, but this does not provide live target authentication or production enforcement.

If report arguments are omitted, the tool uses `migration-0003-preflight-report.md` and `migration-0003-preflight-report.json` in the current directory.

## Readiness classifications

- `READY`: every required check passed and the actual schema matches the expected post-`0001`/post-`0002` starting schema. This is not a guarantee that migration `0003` or later migration steps will succeed.
- `NOT READY`: one or more confirmed integrity or schema blockers could prevent migration or cause data loss.
- `INCONCLUSIVE`: the tool cannot classify the database confidently, such as when the schema is unexpected or partially migrated.

The tool fails closed: an unsupported structure, unreadable integrity state, missing migration prerequisites, or unknown migration state does not become `READY`.

## Checks

The checker reports:

- NULL or empty visit session references;
- dangling visit session references;
- missing visitor references;
- multiple OPEN sessions, including OPEN sessions with `closed_at`;
- duplicate active visits using the application's `status='INSIDE'` rule;
- duplicate non-NULL idempotency keys;
- `PRAGMA foreign_key_check` violations, aggregated by table;
- unexpected visit columns, indexes, and triggers;
- missing expected tables, columns, indexes, or constraints;
- unexpected tables and schema drift;
- SQLite integrity and the apparent migration state.

The checker verifies that its own read-only operation does not change the database fingerprint. Missing/unknown final fingerprints are not treated as unchanged.

## Backup and migration rehearsal

An authorised database copy is not a substitute for a restorable backup or a migration rehearsal. Before applying `0003` to any real environment:

1. take a consistent, supported backup;
2. test restoration on a disposable database;
3. review all NOT READY or INCONCLUSIVE findings;
4. keep a reviewed record of any approved legacy-data decision;
5. rehearse the migration in an approved staging environment;
6. verify actual Cloudflare D1 transaction and migration-runner behavior.

Do not infer visitor/session associations from timestamps or from whichever session happens to be open.
