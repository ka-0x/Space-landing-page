# Migration 0003 Approval Record — Synthetic Phase

## Status and safety boundary

This is the first local development phase of the controlled approval design. It implements a strict approval-record format, evidence checksum verification, a signer interface, and a SQLite event ledger for synthetic tests. It does **not** connect to Cloudflare, identify or inspect a real D1 database, run Wrangler, execute migrations, or authorize a migration.

All records, artifact bytes, and ledger rows created by the test suite are fictional and live in temporary directories. The fixed HMAC key exists only in `tests/migration_approval_fixtures.py`; it is not a real secret and must never be used for an operational approval.

## Architecture

The code is under `tools/migration_approval/`:

- `approval_record.py` validates the versioned record and produces deterministic canonical bytes.
- `signing.py` defines only the `ApprovalSigner` interface. It contains no production key, KMS client, or signer implementation.
- `verifier.py` validates the signature, target and migration scope, timestamps, current checksums, prerequisite state, and the clear statuses in both JSON reports.
- `ledger.py` stores immutable records and append-only state events in a local SQLite database. This ledger is for synthetic local tests only.

The test-only HMAC implementation is isolated in `tests/migration_approval_fixtures.py`. The tests use fake artifact contents even where the filenames resemble real migration or tool files.

## Approval envelope and canonical serialization

An approval envelope has two parts:

```json
{
  "record": {
    "record_version": 2,
    "approval_id": "UUID",
    "target": {
      "environment": "one-exact-environment",
      "cloudflare_account_id": "one-exact-account",
      "d1_database_id": "one-exact-d1-uuid"
    },
    "worker": {"name": "one-exact-worker", "binding": "VMS_DB"},
    "config_sha256": "64-lowercase-hex-characters",
    "database_fingerprint": "64-lowercase-hex-characters",
    "schema_fingerprint": "64-lowercase-hex-characters",
    "migration_state_fingerprint": "64-lowercase-hex-characters",
    "migration": {
      "filename": "0003_kiosk_pairing_and_session_integrity.sql",
      "sha256": "64-lowercase-hex-characters"
    },
    "prerequisites": [
      {"filename": "0001_visitor_management.sql", "sha256": "64-lowercase-hex-characters"},
      {"filename": "0002_security_remediation.sql", "sha256": "64-lowercase-hex-characters"}
    ],
    "evidence": {
      "manifest_sha256": "64-lowercase-hex-characters",
      "preflight_tool_sha256": "64-lowercase-hex-characters",
      "schema_gate_tool_sha256": "64-lowercase-hex-characters",
      "preflight_report_sha256": "64-lowercase-hex-characters",
      "schema_gate_report_sha256": "64-lowercase-hex-characters"
    },
    "inspected_at": "UTC timestamp",
    "approved_at": "UTC timestamp",
    "expires_at": "UTC timestamp",
    "approver": {"identity": "reviewer identity", "role": "reviewer role"},
    "scope": {
      "target_environment": "same exact environment",
      "cloudflare_account_id": "same exact account",
      "d1_database_id": "same exact D1 UUID",
      "migration_filename": "same exact migration",
      "migration_sha256": "same exact migration checksum"
    },
    "runner": {"version": "pinned runner", "wrangler_version": "pinned Wrangler"},
    "approval_status": "APPROVED"
  },
  "signature": {
    "algorithm": "signer-defined identifier",
    "key_id": "non-secret key identifier",
    "value": "signature bytes encoded as text"
  }
}
```

The implementation rejects missing or additional record fields, malformed UUIDs and hashes, unsupported versions, non-UTC or inconsistent times, duplicate/unsorted prerequisite names, and any wildcard or scope that is not exactly one target and one migration. Version 2 adds the inspected local database file fingerprint; version 1 records are not accepted. The verifier also requires the Migration 0003 filename and the exact prerequisite filenames 0001 and 0002.

The signature covers the record bytes, excluding the signature metadata to avoid a self-referential signature. `canonical_record_bytes()` serializes JSON with sorted keys, compact separators, UTF-8, and non-finite numbers disabled. `canonical_envelope_bytes()` uses the same canonical JSON rules for storing and hashing the complete record plus signature. Object key insertion order therefore does not change canonical bytes.

There is no raw approval-JSON ingestion API in this prototype; records enter as already-materialized Python mappings. Do not treat canonicalization as duplicate-key detection. If raw JSON import is added, parse it with duplicate-key and non-finite-value rejection before validation. The existing report JSON parser already rejects both.

Timestamps must be UTC strings with fixed six-digit fractional seconds and a trailing `Z`. The verifier accepts an injectable timezone-aware clock and defaults to a maximum inspection age of four hours and an approval lifetime of one hour. These are local policy defaults, not an organizationally approved production policy.

The intended local flow is: call `validate_approval_evidence()` before registration, call `ApprovalLedger.register_approved()` only after that succeeds (the ledger also revalidates the signed evidence), then call `verify_and_reserve()` to create a fresh verified snapshot and atomically append `RESERVED`. Validation returns a `VerifiedApproval` capability built from verifier-created canonical record/envelope bytes and bound to the exact approval ID. It does not retain or consult the caller-owned input dictionary after snapshot creation. The capability includes immutable byte snapshots and digests for every required evidence file. `verify_approval()` is read-only and advisory.

`reserve()` accepts only a `VerifiedApproval`, never an approval ID plus caller-provided digest. Each capability has a verifier-generated identifier. The reservation event records that identifier; `start_execution()` requires the same capability identifier from the reservation event, and `mark_succeeded()` requires that same identifier from the execution event. Each operation independently compares its approval ID and canonical envelope digest with the exact approval registered in the ledger, and checks transactional state. The generic `transition()` API rejects `RESERVED`, `EXECUTING`, and `SUCCEEDED`, so it cannot bypass those checks. `mark_unknown()`, `mark_failed()`, and revocation remain terminal/recovery operations; none can make an approval available again. State and digest checks are committed in SQLite transactions with `BEGIN IMMEDIATE`, and database triggers reject invalid transitions.

`VerifiedApproval`'s public constructor always rejects, and there is no module-level seal to import. `validate_approval_evidence()` allocates the capability internally and attaches a per-instance issuance check bound to a token that is not exposed as a module constant; an uninitialized object created outside that path fails validation. Capability integrity checks also revalidate envelope/signature-metadata structure, canonical record equality, the stored envelope digest, and each snapshot digest against both the capability digest map and signed record fields. The original mutable input mapping is never retained. If the caller later mutates that mapping, the existing capability still represents only the original signed snapshot; attempting a fresh verification of changed approval data must still pass the signature and registered-digest checks.

## Signature limitations

`ApprovalSigner` is the future adapter boundary for a protected KMS or signing service. The test HMAC implementation is intentionally outside the production package. Its key is a public synthetic fixture constant, and the algorithm label includes `TEST-ONLY`.

The current interface demonstrates signature verification, but it does not authenticate a real person, protect a key, enforce MFA, or prove that a role is authorized. A production signer must use a managed key/service, verify trusted identities and roles, and produce auditable signatures. Never copy the test key or test signatures into a real approval workflow.

## Evidence verification

The verifier requires absolute evidence paths without `..` components. It opens each path component relative to a directory descriptor with no-follow flags, opens the file with no-follow/nonblocking flags, checks that the opened object is a regular file, and reads it once into a bounded byte snapshot. Per-file size is capped at 8 MiB and the combined evidence snapshot at 32 MiB. The SHA-256 digest is computed from those in-memory bytes. Both JSON reports are decoded, parsed, and validated from the same byte snapshots; no report path is reopened after hashing. Duplicate JSON keys and non-finite constants are rejected.

The verifier hashes the exact snapshot bytes of the synthetic migration file, each prerequisite file, manifest, preflight and schema-gate tools, both JSON reports, and reviewed configuration artifact. It compares all digests to the signed record and refuses missing/unreadable files, symlinks, non-regular files, traversal paths, filename changes, oversized files, or byte-level changes. The immutable `VerifiedApproval.evidence_snapshot` is retained only for the lifetime of the verification result; an execution integration must consume the migration bytes from this snapshot rather than reopening the path. Capability integrity validation does not reopen paths or refer back to the original caller-owned envelope.

If evidence changes before a new verification, its computed digest will not match the signed record and verification fails. If a file is replaced after bytes have been snapshotted, the parsed report and reservation still use the already-verified snapshot; a pathname replacement cannot change those immutable bytes. If a file changes while being read, before/after descriptor metadata checks reject ordinary concurrent writes. The implementation cannot freeze arbitrary filesystem state, guarantee behavior against a hostile kernel/filesystem or privileged local writer, or atomically lock files with the SQLite transaction. A privileged actor could also modify a file in ways that evade metadata-based change detection. Production execution must use an immutable content-addressed bundle or equivalent protected storage and consume those exact verified bytes.

It also compares the requested target environment, account ID, D1 UUID, Worker and binding, database/schema/migration-state fingerprints, runner versions, and applied prerequisite checksums against the signed record. Each report must bind its declared target, database fingerprint, schema fingerprint, inspection timestamp, and `database_unchanged: true` to the signed record/context and be fresh. The reports must declare `READY FOR HUMAN APPROVAL`; the preflight database-unchanged check and all other preflight checks must pass, and schema-gate integrity checks and object comparison must be clear.

A local SQLite file digest is not a D1 identity. The report tools accept optional target flags to carry the intended environment/account/D1 UUID into the reports, but those values are caller-supplied assertions, not authenticated Cloudflare identity. The local verifier has no authenticated live D1 resolver and must not be used to claim production target enforcement. The schema fingerprint is not a complete database-state digest, and no local fingerprint can establish database ownership or current live D1 state.

## State machine and atomic reservation

The local ledger records an initial `DRAFT` event followed by `APPROVED`, then permits only these forward transitions:

```text
DRAFT -> APPROVED -> RESERVED -> EXECUTING -> SUCCEEDED
                  \-> REVOKED
                  \-> EXPIRED
                         RESERVED -> FAILED or UNKNOWN
                         EXECUTING -> FAILED or UNKNOWN
```

`FAILED`, `UNKNOWN`, `EXPIRED`, `REVOKED`, and `SUCCEEDED` are terminal. There is no transition back to `APPROVED`. If expiry is reached during reservation or immediately before execution, an `EXPIRED` event is appended and the operation stops. A crash after `RESERVED` must be classified by an operator; it is not automatically retried. A lost or ambiguous execution result should be recorded as `UNKNOWN`.

`verify_and_reserve()` uses `BEGIN IMMEDIATE`, revalidates the signed evidence into one bounded immutable snapshot, checks the latest ledger event and immutable record digest inside that write transaction, then appends one `RESERVED` event bound to that capability's random identifier. `reserve(verified)` is also an evidence-checked API: a caller cannot pass an approval ID/digest pair, and an unverified or internally inconsistent capability is rejected. `start_execution(verified)` requires the same capability identifier recorded by `RESERVED`, an exact registered-record digest, an unexpired approval, and `RESERVED` state. `mark_succeeded(verified)` requires that identifier to match the `EXECUTING` event. The generic transition interface cannot enter active states or `SUCCEEDED`. SQLite triggers also reject event inserts that do not follow the allowed transition graph and reject backwards timestamps. Concurrent tests exercise the capability-based reservation and verify-and-reserve paths; one wins and the other observes that the approval is no longer `APPROVED`.

SQLite triggers reject invalid transitions, updates, and deletes to the local record and event tables. This is an application-level test aid, not tamper-proof storage: someone with control of the local database file can replace it, alter its schema, or remove triggers. The Python capability's constructor restriction and issuance check are likewise in-process API guards, not a boundary against a privileged or malicious process that can introspect or modify runtime state or bypass the API. Filesystem snapshots prevent pathname changes from altering already-verified bytes, but do not protect against privileged filesystem/kernel actors. Production requires protected evidence storage and an access-controlled append-only service with atomic conditional reservation.

## Failure behavior

Verification raises `ApprovalRejected` for invalid signatures, unsupported records, target or checksum mismatches, expired approvals, unsafe/missing/oversized evidence, non-clear reports, and approvals that are absent, revoked, reserved, or consumed in the ledger. Once created, a capability is independent of later mutations to the caller's original envelope mapping and continues to represent only its immutable canonical bytes. Such mapping mutations cannot alter the capability; a fresh verification of changed approval bytes fails signature or registered-digest validation. Evidence-file replacement after snapshotting does not change the snapshot passed to reservation; a fresh verification detects evidence that no longer matches the signed hashes. Ledger transition errors roll back the current SQLite transaction without creating a successful state. No code invokes a migration or attempts repair or retry.

`FAILED` and `UNKNOWN` approvals cannot be reserved again. An uncertain result requires human reconciliation against authoritative target state and a fresh approval if another attempt is subsequently authorized. The local ledger does not resolve D1 migration status or recovery.

## Running tests

From the repository root, run:

```bash
python3 -B chatbot/worker/tests/test_migration_approval.py
python3 -B chatbot/worker/tests/test_migration_0003_preflight.py
python3 -B chatbot/worker/tests/test_migration_0003_schema_gate.py
python3 -B chatbot/worker/tests/migration_integrity_test.py
```

The approval suite covers canonical serialization, valid and invalid signatures, modified records/reports, report target/database/schema/freshness binding, target and checksum mismatches, timestamp and scope validation, expiry/revocation, snapshot substitution, symlink/traversal/missing/malformed/oversized evidence, capability binding, rejected low-level state-transition calls, duplicate and concurrent attempts, invalid direct SQLite event inserts, a simulated crash after reservation, and terminal failed/unknown states.

## Not implemented and staging prerequisites

This phase does not implement approval authoring UX, identity-provider/MFA integration, a protected production signer, immutable remote ledger storage, an approval CLI, authenticated remote D1 inspection/identity resolution, consistent D1 backup/restore, migration-ledger checksum verification, a controlled Wrangler wrapper, CI/CD approvals, production credential controls, or post-migration validation. It does not prevent direct Wrangler commands. Evidence snapshots solve path replacement between hashing and report parsing within this process, but filesystem reads and the local ledger are not one atomic transaction. Local SQLite is replaceable by its owner, no production signer is present, and no execution wrapper enforces consumption of the snapshot. Do not describe this implementation as production-ready.

Before any authorized staging integration, the organization must:

1. Establish the authoritative Cloudflare account and D1 UUID inventory; the current Wrangler IDs are placeholders.
2. Verify an approved D1 read-only inspection, backup/restore, and migration-history evidence path for the pinned Wrangler/D1 versions.
3. Decide how to freeze application writes and restrict all other D1 migration credentials during execution.
4. Implement a protected signer and append-only approval service with independent approver/executor identities.
5. Implement a controlled wrapper that revalidates the target and evidence, reserves approval once, and invokes only pinned Wrangler tooling.
6. Test D1 concurrency, migration-runner failure/partial-apply behavior, recovery, and bypass controls in an explicitly authorized disposable staging environment.

Passing these synthetic tests only shows that the local record and state-machine code behaves as tested. It does **not** establish production safety, D1 compatibility, D1 atomicity, database identity, or approval enforcement. Do not proceed to staging or production on the basis of this implementation alone.
