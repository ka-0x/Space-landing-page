# Migration 0003 Approval System — Security and Correctness Audit

**Audit date:** 2026-12-15  
**Scope:** Synthetic local approval implementation and its tests.  
**Verdict:** **FAIL** for use as a security-enforcing migration approval gate. The local prototype has useful canonicalization, evidence hashing, and SQLite serialization controls, but the readiness/report checks and verify-to-reserve boundary permit stale or inconsistent evidence. This verdict does not mean the requested tests failed; all requested suites passed.

## Findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟠 HIGH | `chatbot/worker/tools/migration_0003_preflight.py` (`main`); `chatbot/worker/tools/migration_approval/verifier.py` (preflight report validation) | 933; 138-150 | A preflight report can remain approval-ready when the database changed during inspection; the verifier accepts readiness without requiring `database_unchanged` to be true. | 9/10 |
| 2 | 🟡 MEDIUM | `chatbot/worker/tools/migration_approval/verifier.py` (`verify_approval`); `chatbot/worker/tools/migration_approval/ledger.py` (`reserve`) | 298-317; 224-250 | Evidence verification and reservation are separate operations. Evidence can change after verification, and `reserve()` does not revalidate it. | 9/10 |
| 3 | 🟡 MEDIUM | `chatbot/worker/tools/migration_approval/verifier.py` (`verify_approval` and report validation) | 138-184, 187-296 | The verifier checks report status/check fields and signed report bytes, but does not bind report target/database identity, inspection timestamp, or unchanged-database result to the signed approval context. Caller-supplied context is not independently authenticated against D1. | 9/10 |
| 4 | 🟡 MEDIUM | `chatbot/worker/tools/migration_approval/ledger.py` (`_state`, `_append`, `reserve`, schema/triggers) | 26-31, 47-96, 119-169, 224-250 | State-transition enforcement is in Python, not SQLite constraints/triggers; append-only triggers block ordinary UPDATE/DELETE but do not prevent arbitrary event INSERTs or database-file replacement by an owner. | 8/10 |
| 5 | ⚪ LOW | `chatbot/worker/tools/migration_approval/approval_record.py` (`canonical_record_bytes`, `canonical_envelope_bytes`) | 237-267 | Approval canonicalization accepts Python dictionaries rather than parsing raw JSON, so it cannot itself reject duplicate JSON keys at the input boundary. No signature-bypass from duplicate keys was demonstrated; reports do reject duplicate keys. | 7/10 |

### 1. Preflight readiness can survive a changed database — High

`main()` in `migration_0003_preflight.py` compares before/after fingerprints and records `database_unchanged` at line 933, but does not downgrade or reject an otherwise ready report when the value is false (or unavailable). The preflight report validation in `verifier.py` (lines 138-150) accepts a report based on its overall ready status and check results without requiring `database_unchanged is True`. Thus, a changed-during-inspection database can still be represented by an approval-ready report.

**Required fix:** Recompute readiness after final fingerprinting and fail closed for false or missing/unknown `database_unchanged`; require the verifier to validate that result rather than trusting the report’s overall status.

### 2. Verification and reservation are not atomic — Medium

`verify_approval()` checks approval/evidence and reads ledger state/digest in separate operations (`verifier.py:298-317`). A later call to `reserve()` starts its own `BEGIN IMMEDIATE` transaction (`ledger.py:224-250`) and checks state/expiry/digest, but does not re-hash evidence or repeat signature and report validation. Artifact bytes can change between verification and reservation. A concurrent caller can also reserve after a verifier observed the approval as available.

**Required fix:** Provide a single verify-and-reserve flow that revalidates the signed record and evidence as close as possible to execution and atomically checks/updates ledger state. Do not treat a prior successful verification as a reservation.

### 3. Report and target context are incompletely bound — Medium

Report bytes are hashed and compared with signed digests, but the verifier’s report checks (`verifier.py:138-184`) validate selected statuses/check structures rather than binding the report’s target/database identity, inspection timestamp, schema fingerprint, or `database_unchanged` value to the signed record. A byte-for-byte signed report can still describe another target or stale inspection if it was included when the record was approved. The record’s own freshness checks (`verifier.py:187-213`) do not establish that the reports’ inspection timestamps are equally fresh.

`ApprovalContext` values are supplied to the verifier (`verifier.py:187-296`); the implementation does not independently resolve/authenticate a Cloudflare account or D1 UUID. Target scope is therefore restricted to equality with the supplied context, not independently verified live D1 identity.

**Required fix:** Validate all security-relevant report fields against the signed record and a trusted target identity; reject stale reports and missing/contradictory status fields. A future production gate must obtain target identity from an authenticated control plane rather than caller-supplied strings.

### 4. SQLite ledger controls are application-level, not a tamper-resistant append-only log — Medium

The ledger uses an event table, foreign keys, event-type checks, and triggers that reject ordinary event/record UPDATE and DELETE (`ledger.py:47-96`). Python transition rules are defined in `ALLOWED_TRANSITIONS` (`ledger.py:26-31`) and applied by `_append()`/state logic (`ledger.py:119-138`). SQLite does not enforce valid event sequences on INSERT; a writer with direct database access can append an invalid sequence. Triggers also do not protect against a database owner replacing the file or changing the schema.

For normal application calls, registration and reservation use SQLite transactions (`ledger.py:140-169`, `224-250`), and `BEGIN IMMEDIATE` serializes concurrent writers. `_state()` deterministically reconstructs the current state from the greatest `event_id` (`ledger.py:119-126`). These protections make normal transitions locally atomic, not an independently protected or immutable audit ledger.

**Required fix:** Enforce transition invariants at the storage boundary where feasible, and use a protected, separately controlled, tamper-evident ledger for production. Treat the current SQLite file as local prototype state, not an authoritative single-use trust boundary.

### 5. Duplicate-key handling at the approval-record input boundary — Low

`approval_record.py` canonicalizes already-materialized Python dictionaries (`canonical_record_bytes()` / `canonical_envelope_bytes()`, lines 237-267); it does not parse approval JSON and therefore cannot detect duplicate keys before parsing. The verifier’s report JSON parser rejects duplicate keys and non-finite values (`verifier.py:101-134`). No raw approval JSON ingestion path or duplicate-key signature bypass was demonstrated in this audit; the system should nevertheless define and test a strict parser if approvals are imported as JSON.

## Audit results

### Audit 1 — Canonical approval records

- **Security-relevant record fields:** The record and nested structures use exact allowlists (`approval_record.py:9-53`), and the record’s canonical bytes include the record fields. Signature metadata is outside the signed record representation; it is separately included in the canonical envelope used for ledger digesting (`approval_record.py:237-267`).
- **Determinism:** Sorted keys, compact JSON, UTF-8, and rejection of non-finite values make canonical serialization deterministic (`approval_record.py:237-246`).
- **Field validation:** Missing and unexpected fields are rejected (`_require_exact_fields`, lines 45-53). Hashes, file names, UUIDs, version, prerequisites, and signature metadata are type/format checked (lines 55-74, 129-178, 218-229). Record version is exactly `1`; unsupported versions are rejected.
- **Timestamps:** UTC `Z` timestamps are parsed and required to serialize in the expected fixed-microsecond form (`approval_record.py:76-94`). Ordering requires `inspected_at <= approved_at < expires_at` (lines 180-183). Verification rejects future, expired, overly old inspections, and TTLs over the configured maximum (`verifier.py:187-213`). These are internally consistent checks against the supplied record and local clock; there is no trusted/synchronized clock service.
- **Scope:** Scope is constrained to one target and one migration; it must match target environment/account/D1 UUID, migration filename and hash (`approval_record.py:188-211`). Prerequisite migrations are a sorted, unique list. Live target identity is not independently authenticated; see Finding 3.
- **Duplicate/alternative representations:** Report JSON duplicate keys are rejected (`verifier.py:101-134`). Approval records are validated after they have become dictionaries, so duplicate raw JSON keys are not detectable there. Canonical serialization prevents alternate dictionary key order/whitespace from changing the signed bytes.
- **Mutable-without-signature fields:** No record field was identified as mutable without invalidating the record signature. Signature metadata is explicitly excluded from the record signature, but verification checks its advertised algorithm/key ID and the ledger digest covers the complete canonical envelope.

### Audit 2 — Signing

- The signature is over the complete canonical approval record, excluding signature metadata; canonical envelope hashing includes record and signature (`approval_record.py:237-267`).
- The synthetic HMAC fixture uses `hmac.compare_digest()` for constant-time comparison (`tests/migration_approval_fixtures.py:12-25`).
- The fixed key is labelled `TEST-ONLY` and lives only in `migration_approval_fixtures.py`; no production key or fallback to test signing was found in the production package.
- `signing.py:6-28` exposes an `ApprovalSigner` protocol (`algorithm`, `key_id`, `sign`, `verify`) but has no KMS/HSM implementation, trusted key registry, MFA, approver identity/authorization, or revocation mechanism. The verifier trusts the supplied compatible signer’s verification result and metadata. This is an interface seam, not production signing security.
- **Conclusion:** Test signing is separated from production interfaces, and production code does not silently fall back to the fixture key. Test HMAC is not production-grade approval security.

### Audit 3 — Evidence verification

`verifier.py:32-43, 77-99, 248-270` identifies artifact fields, rejects symlinks/non-regular files in `sha256_file()`, hashes actual bytes, and compares digests for Migration 0003, prerequisites, manifest, preflight tool, schema-gate tool, both reports, and reviewed configuration. Missing/unreadable files fail verification. Migration and prerequisite filenames reject separators and traversal-like names (`approval_record.py:66-74`).

- Modified report bytes fail their signed digest check.
- Report JSON parsing rejects duplicate keys/non-finite values.
- Report status checks are not equivalent to independently recomputing report findings or validating all report context. They do not bind target/database identity, report inspection time, or unchanged-database status to the signed record (Findings 1 and 3).
- Artifact paths for config/tools/reports are supplied through `ApprovalContext`; their bytes are hashed but those artifact filenames/paths are not themselves signed. The verifier has no authenticated D1 target resolver.
- **Caller-supplied status/digest:** A caller-supplied report digest alone is not accepted as proof of bytes—the verifier hashes bytes and compares. However, the caller-supplied context and the report’s declared statuses are not independently validated against live D1 state. The readiness gap is detailed in Finding 1.

### Audit 4 — Single-use ledger and state machine

- Application-level reservation is serialized with `BEGIN IMMEDIATE`; the approval state/digest/expiry are checked and the `RESERVED` event is committed transactionally (`ledger.py:224-250`). Concurrent reservations through this code path cannot both commit successfully.
- Record IDs are unique in the records table; state reconstruction uses the latest event. Valid transitions are enforced by Python `ALLOWED_TRANSITIONS`, not by SQLite transition constraints/triggers.
- Events are protected from ordinary SQL UPDATE/DELETE by triggers, but the schema permits direct INSERTs that do not follow the Python transition graph. The file is not protected against an owner who can rewrite the database or schema. Therefore it is **not genuinely append-only or tamper-resistant**.
- Per-transition writes are atomic for normal SQLite transactions; a crash before commit rolls back that transaction. Evidence verification and reservation are not one transaction (Finding 2), and direct database writers bypass application transition checks.
- State reconstruction is deterministic for the persisted event sequence (`_state()`, `ledger.py:119-126`); it does not itself prove the sequence was valid.

### Audit 5 — Concurrency test validity

`tests/test_migration_approval.py:333-369` is a genuine local SQLite concurrency test. Two worker threads, each calling `ledger.reserve()` for the same approval, synchronize on a barrier. A third connection holds `BEGIN IMMEDIATE` to force contention, then releases the lock. The test waits for both futures, expects one `"reserved"` and one `"rejected"`, and queries the ledger to assert exactly one `RESERVED` event.

**Conclusion:** Valid for demonstrating one-winner reservation behavior for two independent SQLite connections using the local ledger implementation. The test does not directly retry the losing contender, does not assert the total count of every event type, and does not race `verify_approval()` against `reserve()`. The explicit lock and test timeouts exercise SQLite contention but do not prove behavior of a remote ledger. It says nothing about Cloudflare D1, distributed transactions, network failures, lease semantics, or consistency across worker instances.

### Audit 6 — Crash and recovery behavior

- **Immediately after reservation:** The committed state remains `RESERVED`; no automatic code converts it to `UNKNOWN` or retries it.
- **After `EXECUTING`:** A crash leaves `EXECUTING`; no automated reconciliation/timeout transition was found.
- **During migration invocation or after migration completion but before `SUCCEEDED`:** The ledger can remain `EXECUTING`, even if the external migration may have partially or fully applied. The system cannot determine the actual database outcome.
- **While transitioning to `UNKNOWN`:** The individual local ledger transition is transactional. A crash before commit leaves the previous state; after commit it remains `UNKNOWN`.
- `UNKNOWN` and `FAILED` are terminal under the Python transition table. No uncertain approval is automatically reusable; it can remain stuck and unavailable rather than being retried.
- The test at `test_migration_approval.py:397-409` simulates state changes by manually calling `mark_unknown()`; it does not kill a process or exercise automatic crash recovery.

**Required human reconciliation:** Do not retry or reset the same approval. An authorized operator must inspect the actual target’s migration history and schema using the approved operational process, determine whether Migration 0003 was applied wholly, partially, or not at all, document the evidence, and terminalize the old approval as `UNKNOWN` when outcome cannot be established. Any later attempt must use a newly reviewed approval tied to current evidence and target state. This audit did not access D1 or perform that reconciliation.

### Audit 7 — Test quality and what tests establish

`test_migration_approval.py` contains 30 `test_*` methods and executed **30 tests** in this run. They cover canonical serialization/signature failure, structure/timestamps/scope, digest and target mismatches, expiry/revocation, report status checks, transition behavior, duplicate reservations, a two-connection reservation race, and synthetic terminal/crash-state handling. The concurrent test asserts persisted `RESERVED` event count; multiple other tests exercise ledger-backed state.

The tests do **not** establish: real process-crash recovery; duplicate approval JSON-key rejection at ingestion; report/database/target/freshness binding; atomic verify-and-reserve; KMS/HSM or approver identity controls; tamper resistance against SQLite-file owners; actual Cloudflare D1 behavior; or whether Migration 0003 applies/rolls back under real deployment conditions. `migration_integrity_test.py` exercises its explicit disposable SQLite transaction wrapper, not D1’s migration runner.

## Prioritized required fixes

1. **High:** Fail closed when preflight’s final database fingerprint differs or is unknown; make report readiness and verifier acceptance require an unchanged database.
2. **Medium:** Bind all report context (target/database identity, schema fingerprint, inspection timestamp, and unchanged status) to the signed record and trusted target resolution.
3. **Medium:** Replace the separate verification/reservation sequence with a verify-and-reserve operation that rechecks evidence and ledger state immediately before execution.
4. **Medium:** Enforce transition invariants at the storage boundary and move any production single-use ledger to a protected, tamper-evident service.
5. **Low:** Define a strict approval JSON ingestion parser that rejects duplicate keys before converting to dictionaries, if raw JSON approval ingestion is supported.
6. **Production prerequisite:** Implement a protected KMS/HSM signing integration, trusted key/approver policy, and authenticated target identity; validate recovery and execution boundary behavior in authorized staging.

## Validation performed

All commands were run without Wrangler, migration execution, Cloudflare access, or D1 access. Tests used their synthetic fixtures/disposable SQLite databases.

| Command | Result |
|---|---|
| `python3 -B chatbot/worker/tests/test_migration_approval.py` | **PASS** — 30 tests, 1.237s |
| `python3 -B chatbot/worker/tests/test_migration_0003_preflight.py` | **PASS** — 23 tests, 1.301s |
| `python3 -B chatbot/worker/tests/test_migration_0003_schema_gate.py` | **PASS** — 20 tests, 1.373s |
| `python3 -B chatbot/worker/tests/migration_integrity_test.py` | **PASS** — 10 tests, 0.216s |
| `git diff --check` | **PASS** — exit code 0 |

## Explicit limitations and change confirmation

This is a source-and-synthetic-test audit only. No Cloudflare account or D1 database was accessed; Wrangler and migration commands were not invoked. These results do not prove D1 transaction, locking, backup/restore, migration ledger, or partial-application behavior, nor do they establish production enforcement. The local verifier cannot prevent direct Wrangler/D1 bypasses.

The worktree already contained unrelated tracked modifications and untracked files before the audit. The requested test runs left that status unchanged. No implementation files were modified; this report is the only file created for the audit.
