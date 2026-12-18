# Migration 0003 Controlled Approval — Post-Fix Security Audit

**Audit date:** 2026-12-15  
**Scope:** Current local synthetic approval implementation, source, schema, documentation, and synthetic tests.  
**Verdict:** **PASS WITH FINDINGS** as an isolated synthetic approval prototype. The previous preflight/readiness and report-binding weaknesses are substantially fixed, and the new atomic verify-and-reserve path plus SQLite transition triggers improve local correctness. The system is **not safe as a live migration authorization gate**: file evidence can change between hashing and parsing or after reservation, low-level ledger methods bypass evidence revalidation, and no authenticated D1 target, protected signer, or enforced migration runner exists.

## Findings

| # | Severity | File | Lines | Finding | Confidence |
|---|---|---|---|---|---|
| 1 | 🟡 MEDIUM | `chatbot/worker/tools/migration_approval/verifier.py` (`sha256_file`, `validate_approval_evidence`, report readers); `chatbot/worker/tools/migration_approval/ledger.py` (`reserve`, `start_execution`) | 95-107, 182-249, 352-365; 264-293, 329-347 | Hashing, parsing, and subsequent use are not bound to the same immutable bytes. Report files are hashed and then reopened for parsing; evidence may be swapped between these operations or after reservation. Standalone `reserve()` and `start_execution()` do not revalidate evidence. | 8/10 |
| 2 | ⚪ LOW | `chatbot/worker/tools/migration_approval/ledger.py` (SQLite event schema/triggers) | 62-136 | SQLite enforces event types, ordinary append-only behavior, transitions, and monotonic timestamp string ordering, but it does not validate canonical timestamp syntax at the SQL boundary. Direct SQL can insert a malformed timestamp on an otherwise legal event. | 7/10 |

### Finding 1 — Evidence bytes are not bound across verification and use (Medium)

`sha256_file()` checks `is_symlink()`/`is_file()` and opens a path for hashing (`verifier.py:95-107`). The evidence loop hashes report files in `validate_approval_evidence()` (`verifier.py:182-249`), then `_verify_preflight_report()` and `_verify_schema_gate_report()` separately reopen those paths and parse them (`verifier.py:137-249`). The SQLite `BEGIN IMMEDIATE` in `ApprovalLedger.verify_and_reserve()` serializes ledger writers but does not lock or snapshot filesystem artifacts (`ledger.py:295-327`). A local process able to replace a report between the hash and parsing can therefore make the verifier validate content different from the signed/hash-checked bytes. A symlink/path substitution can also race the `is_symlink()`/`is_file()` checks against `open()`.

The public low-level `reserve()` method checks state, record digest, and expiry and appends `RESERVED`, but does not revalidate evidence (`ledger.py:264-293`). `start_execution()` checks state/digest/expiry and appends `EXECUTING`, but likewise does not revalidate evidence (`ledger.py:329-347`). Thus, a consumer that calls these methods instead of `verify_and_reserve()` can use evidence that changed after registration or verification. No migration execution wrapper exists in the inspected package; this is a dangerous API boundary if a future consumer treats `RESERVED`/`EXECUTING` as authorization.

**Required mitigation before any execution integration:** Open evidence using safe file descriptors and hash/parse the same bytes; or create and verify an immutable content-addressed bundle that the executor consumes verbatim. Make the evidence-backed reservation path the only authorization API exposed to an executor; do not treat standalone state changes as proof of current evidence.

### Finding 2 — Timestamp syntax is not enforced by SQLite (Low)

Python ledger methods call `_timestamp()` to require timezone-aware UTC and emit canonical six-digit microsecond timestamps. The database-level monotonic-time trigger compares `event_at` values as text (`ledger.py:130-136`) but the `approval_events` schema does not constrain timestamps to a canonical ISO-8601 UTC format (`ledger.py:62-76`). Direct SQL insertion can use a malformed or noncanonical timestamp while satisfying the transition trigger. This does not bypass Python API validation, but it means persisted ordering/timestamp guarantees rely partly on using those APIs.

**Suggested mitigation:** Add SQL-level format/length checks or store normalized integer timestamps; validate persisted values during state reconstruction. This does not make an owner-controlled SQLite file tamper-proof.

## Disposition of previous audit findings

| Previous finding | Current disposition | Evidence |
|---|---|---|
| Preflight could remain ready after changed/unknown fingerprint | **Fixed in inspected path.** Final fingerprint failure or mismatch yields `database_unchanged = false` and blocks the report; the verifier requires the field to be exactly `true`. | `migration_0003_preflight.py:985-1010`; `migration_approval/verifier.py:152-179`; test `test_migration_0003_preflight.py:135-162`. |
| Reports were weakly bound to signed target/database context | **Substantially fixed internally; live authenticity unresolved.** Verifier checks target equality, database and schema fingerprints, `database_unchanged`, report time relative to signed inspection time, and freshness. A report declares target values; they are not independently authenticated against live D1. | `migration_approval/verifier.py:152-179, 182-249`; `test_migration_approval.py:172-205`. |
| Verification and reservation were separate | **Partially fixed.** `verify_and_reserve()` validates evidence and appends the reservation in one SQLite write transaction. The filesystem is outside that transaction, and standalone `reserve()` / `start_execution()` remain callable without evidence checks (Finding 1). | `migration_approval/ledger.py:295-327, 264-293, 329-347`; `migration_approval/verifier.py:400-415`. |
| SQLite transition enforcement was Python-only | **Fixed for ordinary SQL using the initialized schema; not tamper-proof.** Database triggers reject illegal transitions and UPDATE/DELETE. An owner able to replace the database or schema can defeat local controls. Timestamp syntax remains a database-boundary gap (Finding 2). | `migration_approval/ledger.py:47-136`; transition tests `test_migration_approval.py:478-493, 567-584`. |
| Duplicate JSON approval keys | **No raw approval JSON ingestion API found.** Approval records are Python mappings; report JSON parser rejects duplicate keys. If a JSON import API is added, it must reject duplicate keys during parsing. | `approval_record.py:237-267`; `verifier.py:108-134`. |

## Audit details

### Preflight readiness

The preflight computes before/after fingerprints, marks missing or changed results as `database_unchanged = false`, appends a failing database-unchanged check, and forces overall outcome to `BLOCKED` (`migration_0003_preflight.py:985-1010`). Its error path does not produce an approval-ready report. The verifier independently requires `database_unchanged is True` and requires the report's database/schema fingerprints and target to match signed record fields (`verifier.py:152-179`).

The report's status cannot alone establish readiness: required checks must exist with passing statuses (`verifier.py:182-219`), and the schema gate requires a ready outcome, passing required checks, and an exact schema comparison with no missing/unexpected/changed entries (`verifier.py:222-249`). These are structural checks on report content, not an independent rerun of the database inspection.

### Evidence binding and file safety

The verifier hashes Migration 0003, its two prerequisites, config, manifest, preflight tool, schema-gate tool, and both reports from their actual bytes (`verifier.py:32-43, 95-107, 248-270`). It rejects missing/unreadable files, obvious symlinks, non-regular files, wrong filenames for migrations/prerequisites, and digest mismatches. Report parsing rejects duplicate JSON keys and non-finite constants (`verifier.py:108-134`). Migration/prerequisite names are constrained to single filenames in `approval_record.py:66-74`.

Signed digests bind report bytes at the time hashing occurs, and report assertions bind target, database/schema fingerprints, unchanged state, and freshness. Nonetheless, the same bytes are not guaranteed between hash and parse or between verification and later execution (Finding 1). Artifact path locations for config/tools/reports come from caller-supplied context; their bytes are checked, but no authenticated repository/config path resolver or live D1 evidence source is present.

The report timestamps are checked as UTC and must not be newer than the signed inspection timestamp; the policy enforces inspection freshness (`verifier.py:138-179, 187-213`). Both reports are thus constrained to the same signed target and fingerprint values, but need not have identical inspection timestamps. The signed record binds the reports' exact digests.

### Verification and reservation

`verify_and_reserve()` delegates to `ApprovalLedger.verify_and_reserve()` (`verifier.py:400-415`). The ledger begins `BEGIN IMMEDIATE`, calls full evidence validation, checks the current state and registered digest, checks expiry, appends `RESERVED`, and commits; exceptions roll back in `finally` (`ledger.py:295-327`). This is a genuine local SQLite transaction for ledger state and allows only one successful competing reservation.

The transaction cannot make filesystem reads immutable, and evidence can change after the verification call returns. Failures before commit roll back ledger changes. An expiry transition is committed as `EXPIRED` before `ApprovalExpired` is raised, which is an intentional terminal outcome rather than an unchanged ledger. The legacy `reserve()` API does not perform evidence validation (Finding 1).

### Ledger schema, state, and recovery

The schema has a primary key on approval ID, foreign-key events, non-null fields, event-type checks, an index for latest state, and triggers preventing normal UPDATE/DELETE of records/events (`ledger.py:47-98`). The event transition trigger rejects invalid event-type sequences on insertion; a second trigger rejects lexically backward event timestamps (`ledger.py:100-136`). Python methods use `BEGIN IMMEDIATE` for register/reserve/transition operations, and `_state()` deterministically takes the highest event ID (`ledger.py:140-169, 119-126`). The trigger is stronger than Python-only enforcement and constrains ordinary direct SQL inserts, but SQLite is still replaceable by its local owner.

State-changing APIs serialize SQLite writers. The tests exercise two independent worker threads/connections against one approval; this establishes local SQLite one-winner behavior for this schema/API only. A crash before transaction commit rolls back that transition; after a committed event it remains in that state. No recovery automation retries uncertain work.

The SQLite ledger is **append-only for ordinary operations under its own schema**, not truly tamper-proof: a file owner can replace the file, remove triggers, or create a different database. Direct insertion remains possible subject to current triggers; timestamp syntax is not constrained by SQL (Finding 2).

### Concurrency test validity

The test `test_concurrent_reservation_attempts_have_one_winner()` (`test_migration_approval.py:389-426`) uses two worker threads calling `reserve()` with the same approval ID and digest. Each obtains its own connection through the ledger method. A third connection starts `BEGIN IMMEDIATE` before the workers begin, holding SQLite's writer lock until both contenders are waiting; it then commits to release contention. The test asserts one `"reserved"` and one `"rejected"` result and queries persisted events to require exactly one `RESERVED` event. It does **not** retry the loser in that test.

The separate `test_concurrent_verify_and_reserve_has_one_winner()` (`test_migration_approval.py:428-450`) synchronizes two callers to the evidence-validating path and asserts a single winner and final `RESERVED` state. It does not use a third lock-holding connection or assert the event count directly, but exercises actual competing SQLite write transactions.

I repeated both tests **10 times each** using synthetic fixtures: **20/20 passed**. This supports local SQLite serialization under these conditions. It does not prove remote service semantics, cross-machine behavior, D1 transactions, or behavior under network partitions.

### Signing and canonical records

`approval_record.py` uses exact field allowlists and strict format checks; the current `RECORD_VERSION` is 2. Canonical serialization uses sorted keys, compact JSON, UTF-8, and rejects non-finite values (`approval_record.py:9-53, 129-229, 237-267`). Security-relevant record fields are signed; signature metadata is excluded from the signed record and validated separately. Scope must exactly equal one target and one migration; timestamp ordering and fixed UTC format are checked (`approval_record.py:76-94, 180-211`).

Report JSON duplicate keys are rejected in `_read_report()`. No raw approval JSON parser is present; canonicalization accepts Python dictionaries, so duplicate-key rejection would be necessary if raw JSON approval ingestion is introduced.

The `ApprovalSigner` is a protocol, not a protected signer (`signing.py:1-21`). HMAC-SHA256 with a public, fixed test-only key is used only by synthetic test fixtures (`tests/migration_approval_fixtures.py:12-25`); no production fallback to that fixture was found. There is no KMS/HSM implementation, trusted key registry, MFA, approver identity validation, or role authorization. Therefore the signing seam is clear but not production security.

### Crash and recovery

1. **Immediately after reservation:** committed state remains `RESERVED`; no automatic retry or state reset exists.
2. **After `EXECUTING`:** a crash leaves `EXECUTING`.
3. **During a future migration invocation:** no invocation wrapper exists here. If an executor is later added, the database may be unchanged, partially changed, or fully changed while the ledger remains `EXECUTING`.
4. **After migration completion but before `SUCCEEDED`:** state remains `EXECUTING`; the ledger cannot infer the migration outcome.
5. **During transition to `UNKNOWN`:** before commit, the prior state remains; after commit, `UNKNOWN` is terminal. Transition operations are transactional.

`RESERVED`, `EXECUTING`, and `UNKNOWN` can require human reconciliation. Operators must not automatically reuse the approval: inspect the actual target's migration ledger/schema under an authorized operational process, document whether the migration was not applied, partially applied, or completed, then create a new approval only after fresh review. This audit did not contact D1 or perform reconciliation.

### Synthetic prototype safety and production limits

For isolated synthetic tests, the system is improved and useful: report readiness is fail-closed, report evidence is tied to signed fields, the preferred combined reservation path is atomic at the SQLite layer, and ordinary event transitions are constrained. Use it only with synthetic local fixtures and a trusted single local process; do not treat the ledger or approval as production authorization.

The code does not authenticate caller-supplied target identity against Cloudflare/D1, provide protected signing, guard the SQLite file from its owner, or enforce that all migration execution flows use the evidence-validating API. There is no protection against direct Wrangler or other out-of-band migration execution. Production use requires an authenticated target resolver, managed signing/approver policy, protected remote ledger, immutable verified evidence consumed by the runner, and tested execution/recovery semantics.

## Test results

Commands were run separately using synthetic fixtures/local temporary SQLite databases. No Cloudflare, D1, Wrangler, deployment, or migration command was invoked.

| Command | Result |
|---|---|
| `python3 -B chatbot/worker/tests/test_migration_approval.py` | **PASS** — 33 tests, 1.439s |
| `python3 -B chatbot/worker/tests/test_migration_0003_preflight.py` | **PASS** — 24 tests, 1.615s |
| `python3 -B chatbot/worker/tests/test_migration_0003_schema_gate.py` | **PASS** — 20 tests, 1.312s |
| `python3 -B chatbot/worker/tests/migration_integrity_test.py` | **PASS** — 10 tests, 0.313s |
| Concurrency tests, 10 repetitions each | **PASS** — 20/20 test executions |
| `git diff --check` | **PASS** — exit code 0 |

The tests prove synthetic local behavior for covered cases. They do not prove authenticated D1 identity, remote ledger atomicity, production signing, process-crash recovery, filesystem immutability, or actual Cloudflare migration semantics.

## Worktree and audit limitations

The initial and final `git status --short --untracked-files=all` listings were identical before this report was created; they contained pre-existing user modifications/untracked files. `git diff --check` passed both before and after testing. No implementation or test files were modified, and no existing report was overwritten. This new audit report is the only file created.

