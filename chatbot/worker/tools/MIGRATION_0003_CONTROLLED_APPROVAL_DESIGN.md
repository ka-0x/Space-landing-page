# Migration 0003 Controlled Approval Design

## 1. Executive summary

The current preflight checker and schema gate are useful read-only evidence, but they are not an approval system and do not control Cloudflare D1. They inspect a supplied local SQLite file, produce ordinary reports, and exit. They do not prove which D1 database the file came from, record a human approval, or prevent someone from invoking Wrangler directly.

The recommended design is a protected, single-use approval workflow in a controlled CI/CD environment. A signed approval must bind one target environment and D1 database identity to the exact schema and migration-relevant data state, report files, migration SQL checksums, prerequisite migration state, inspection time, approver, and expiry. Immediately before execution, the controlled runner must authenticate the target again, repeat the checks, reserve the approval exactly once, and refuse any mismatch.

This still cannot make inspection and D1 migration execution one atomic operation unless Cloudflare's supported migration mechanism provides and the project verifies that guarantee. The workflow must therefore freeze competing writes and migration operators during the short execution window, test D1 failure behavior in authorized staging, and stop for human recovery whenever the result is uncertain. Direct Wrangler bypasses must be controlled through credentials, account permissions, protected CI, and audit—not by claiming the Python checker can intercept them.

No live database or Cloudflare behavior was inspected for this design. The existing configuration contains placeholder D1 IDs, so it does not identify a real target.

## 2. Current safety-control limitations

### What the tools do today

`migration_0003_preflight.py` opens an explicitly supplied SQLite file using `mode=ro` and `PRAGMA query_only=ON`. It checks SQLite integrity, foreign keys, visit/session relationships, duplicate active visits and idempotency keys, selected schema differences, and apparent migration markers. It records an inspection time, schema fingerprint, and local database/sidecar fingerprint before and after the check; changed or unavailable final fingerprints block readiness. Optional target flags carry caller-supplied target assertions into the report. The tool does not connect to Cloudflare, authenticate those declarations, record the checksum of migration 0003, or stop a later migration command.

`migration_0003_schema_gate.py` compares the supplied file's SQLite schema objects with the checked-in pre-0003 manifest. Its SHA-256 schema fingerprint is deterministic for the inspected table, explicit index, trigger, and view definitions. The manifest includes checksums for migrations 0001 and 0002, and the gate verifies those local files. The gate records an inspection time, local database/sidecar fingerprint, and whether that fingerprint remained unchanged. Optional target flags carry caller-supplied target assertions; they do not prove D1 identity. It does not inspect D1's migration ledger.

### What the fingerprints mean

- **Schema fingerprint:** a collision-resistant digest of the schema object inventory and SQL-definition hashes. It is a practical equality check, not a mathematically unique identity. It excludes SQLite-generated `sqlite_%` objects and objects without stored SQL text; table definitions carry many inline constraints, but this is not a hash of every database setting or row. It does not include the database's owner, account, environment, location, or identity. Equivalent SQL with different stored text can also hash differently.
- **Preflight database-file fingerprint:** a SHA-256 digest of the local SQLite file and present sidecars. It detects a byte-level difference in that local copy, but two byte-identical copies have the same digest. It does not establish that the copy is the intended D1 database. The approval prototype can bind this digest and caller-declared target values into signed local evidence; neither authenticates a live D1 resource.
- **Report fingerprint:** neither current tool signs or separately records a checksum of the complete report. A person who can edit a report can change its contents. A report filename or path is not proof of authenticity.

The preflight's migration-state assessment is inferred from schema markers and known history-table names. It is not authoritative evidence that D1 applied a particular migration checksum. The schema gate verifies migrations 0001 and 0002 against its manifest locally, but does not bind the report to migration 0003's checksum. Both tools record inspection time; neither records an approval time, expiration, approver identity, or single-use state.

### Reuse and time-of-check/time-of-use

A report can currently be copied or reused with another database because it contains no authenticated target identity or consumed approval token. It can also become stale: the database can change after inspection and before migration execution. Comparing a local file before and after a read-only scan only detects changes during that scan, not after it.

In beginner terms, the tools take a photograph of part of the situation. They do not lock the database, prove which live D1 database was photographed, or stop someone changing it before the migration. That gap is a time-of-check/time-of-use (TOCTOU) risk. No existing component closes it.

## 3. Approval record design

Store an approval as a versioned, canonical record in a restricted, append-only approval ledger—not as an editable file beside the migration. The approver reviews the human-readable reports; the signed record contains their exact hashes and scope.

| Field | Required meaning |
|---|---|
| `approval_id` | Random, globally unique identifier; never reused. |
| `record_version` | Version of the approval schema and canonical serialization rules. |
| `target_environment` | Explicit value such as `staging` or `production`, not inferred from a branch name. |
| `cloudflare_account_id` | Authoritatively verified account identifier. |
| `d1_database_id` | Exact D1 UUID; the database name is descriptive only. |
| `worker_name`, `binding`, `config_digest` | Expected Worker, D1 binding, and hash of the reviewed deployment configuration. |
| `schema_fingerprint` | Exact schema fingerprint observed for this target. |
| `data_state_fingerprint` | Digest of the relevant migration state, from a consistent snapshot or approved read-only computation; details in section 5. |
| `migration_filename`, `migration_sha256` | Exact migration filename and SHA-256 of its bytes. |
| `prerequisite_migrations` | Ordered filenames and SHA-256 checksums, plus authoritative evidence that the required migrations are applied and migration 0003 is not already applied. |
| `manifest_sha256`, `gate_tool_sha256`, `preflight_tool_sha256` | Exact reviewed baseline and checker versions used to generate the evidence. |
| `preflight_report_sha256`, `schema_gate_report_sha256` | SHA-256 of the exact archived report bytes, not just their filenames. |
| `inspected_at` | Trusted UTC inspection timestamp. |
| `approved_at`, `expires_at` | Trusted UTC approval and expiry timestamps. |
| `approver_subject`, `approver_role` | SSO-backed identity and role of the human approver. |
| `approval_status` | State in the controlled state machine, such as `APPROVED`. |
| `approval_scope` | One target, one database, one migration/checksum, and one execution window; no wildcard scope. |
| `runner_version`, `wrangler_version`, `source_revision` | Exact controlled execution tooling and reviewed source revision. |
| `signature` | Approver's cryptographic signature over the canonical record, or an equivalent signed approval event from a trusted approval service. |

The approval signer must authenticate with MFA. The canonical payload is signed using a protected signing service or key-management system; ordinary contributors cannot alter the signing key or rewrite the ledger. Store reports and the record in access-controlled, immutable/append-only storage with audit logging. Record revocation as a new event rather than editing history. Do not include visitor names, phone numbers, emails, credentials, or raw visitor rows in the approval record.

Require separation of duties: the approver must not be the same identity that executes the production migration. The approver signs the exact digests and scope, not a vague statement such as “approve migration 0003.”

## 4. Database identity strategy

Treat **identity**, **schema**, and **data state** as separate checks:

1. **D1 resource identity:** verify the authenticated Cloudflare account ID and D1 database UUID through an approved inventory/control-plane source, then verify the runner is configured to address that exact UUID and environment. Record the Worker binding and reviewed config digest as additional context. A database name, Worker name, Wrangler environment label, branch, or file path is not sufficient identity.
2. **Local SQLite-copy identity:** record how the copy was obtained, its immutable artifact ID, source environment/resource identity, capture time, and file/sidecar digest. A digest proves byte equality, not provenance; provenance must come from an authorized export/backup process and its audit record.
3. **Target binding:** the execution runner must resolve its configured target to the approved account ID and database UUID immediately before apply. It must refuse missing IDs, placeholders, unexpected accounts, environment mismatches, or configuration drift. It must not choose a target from a default or fall back from staging to production.

The current [production Wrangler config](../wrangler.toml) uses database name `ac-mtaani-vms` but a placeholder database ID. The [staging config](../wrangler.staging.toml) uses a staging name and a placeholder ID, and explicitly sets `migrations_dir = "migrations"`; the production config does not explicitly set that field. These files therefore cannot establish a real database identity. `workers_dev = true` is not migration isolation. `[ai] remote = true` concerns the AI binding; it does not mean that a D1 migration is approved or safely targeted.

No Cloudflare account or database was queried for this task. Before implementation, the organization must choose the authoritative resource inventory and verify how the approved Wrangler version resolves database UUIDs, account credentials, and environments.

## 5. Fingerprint and checksum strategy

Keep the following values distinct; do not call all of them “the database hash”:

- **Schema digest:** deterministic inventory of all relevant stored schema definitions, including tables, columns, constraints, indexes, triggers, and views. Include the manifest version and canonicalization/tool version. Unexpected, missing, or changed definitions block or require explicit review; never normalize away meaningful SQL.
- **Migration-state digest:** a privacy-preserving digest over the migration-relevant table state and authoritative migration ledger. For a live D1 target, compute it using an approved consistent snapshot/read mechanism. A keyed HMAC with a protected key can reduce the risk of exposing low-entropy values through a plain data hash; the key must never be in the report. The implementation must specify precisely which columns/rows are included and prove that the calculation corresponds to the database state being approved.
- **Local file digest:** preserve the existing preflight's file-plus-sidecar SHA-256 for a local SQLite artifact. Do not treat it as a D1 resource identifier or assume a downloaded/exported file has the same physical bytes as D1.
- **Report digests:** hash the exact Markdown and JSON report bytes after generation and archive those files. Approval must refer to both digests. Any changed byte means a different report and invalidates the signature.
- **Migration digests:** hash the exact bytes of migration 0003 and all required prerequisite migration files. Also hash the baseline manifest and checker code. Any change requires new reports and a new approval.

The required migration ledger evidence must come from the target, not a local guess: prerequisites must be recorded as applied with the expected checksums, and migration 0003 must not already be applied. If D1's migration history does not store or expose checksums in the form required, verify the migration file and ledger through another reviewed, target-specific method. A filename or a row saying “0003” alone is not proof that the applied SQL was identical.

## 6. Approval expiry and single-use rules

Use an explicit policy, for example: reports are eligible for approval only while less than four hours old; an approval expires no later than one hour after signing. The organization may choose shorter limits. Trusted UTC time and clock synchronization are required. Expiry is the earlier of the policy limit and the approved execution window.

Use an append-only state machine:

`DRAFT -> APPROVED -> RESERVED -> EXECUTING -> SUCCEEDED`

with terminal or exceptional states `REVOKED`, `EXPIRED`, `FAILED`, and `UNKNOWN`. The wrapper performs an atomic compare-and-swap from `APPROVED` to `RESERVED`, keyed by approval ID and target/migration scope. A uniqueness constraint prevents a second reservation or a parallel runner from consuming the same approval.

Do not renew, edit, or replay an expired, revoked, failed, or consumed approval. Re-run inspection and obtain a new signature. If the runner crashes after reservation but before it is clear whether migration started, set the approval to `UNKNOWN`; reconcile the D1 ledger and actual schema under a stop-write condition. Never retry with the same approval simply because a client did not receive a success response.

## 7. Pre-execution verification procedure

The controlled runner must perform these checks immediately before invoking the D1 migration runner:

1. Verify the approval signature, record version, approver role, revocation status, exact scope, trusted timestamps, expiry, and that status is still `APPROVED`.
2. Atomically reserve the approval. Reject a duplicate, already reserved, already consumed, or concurrently claimed approval.
3. Authenticate the intended Cloudflare account and resolve the target to the exact approved D1 UUID, environment, Worker binding, and configuration digest. Reject placeholders and defaults.
4. Verify migration 0003 filename and SHA-256, prerequisite migration checksums, baseline manifest digest, checker digests, runner versions, and reviewed source revision.
5. Re-read authoritative migration history and confirm prerequisites are in the expected state and migration 0003 is not applied.
6. Recompute the schema fingerprint and migration-state checks against the target or a verified, current snapshot. Require exact equality with the approved digests and zero blocking preflight findings. Do not accept a report generated for a different file or target.
7. Verify backup identity, completion, checksum, and restore-test evidence; confirm the maintenance/write-freeze window and designated recovery operator.
8. Recheck approval expiry and target identity immediately before starting. Mark `EXECUTING`, invoke only the pinned migration runner once, and record command identity, start time, output digest, and result.
9. After execution, verify migration history, schema, constraints, indexes/triggers, and required data-preservation measures. Record `SUCCEEDED` only after post-validation; otherwise stop and record `FAILED` or `UNKNOWN`.

The approval and migration runner are separate operations. D1 may not provide a supported transaction that atomically compares this external approval record and fingerprint and then applies the migration. Rechecking narrows the race but cannot, by itself, eliminate it. The operational control is to schedule a maintenance window, disable or block application/background writes and all other migration principals, retain the write freeze through migration and validation, and ensure the only credential allowed to mutate the target is held by the controlled runner. Verify these controls and D1 migration serialization in staging. If another writer cannot be excluded or the target cannot be revalidated, do not proceed.

## 8. Cloudflare D1/Wrangler enforcement limitations

| Component | What it can do | What it cannot guarantee by itself |
|---|---|---|
| Local Python preflight/schema gate | Inspect an explicitly supplied local SQLite file read-only and report findings. | Identify the live D1 resource, lock it, or stop a remote command. |
| Controlled migration wrapper | Validate the signed approval, target, checksums, expiry, and single-use state, then invoke a pinned runner. | Prevent use of another credential or direct command unless access controls deny that route; eliminate a check/apply race without a verified D1 mechanism. |
| Protected CI/CD gate | Require reviewed changes, independent approval, protected environment access, and a logged execution path. | Prevent an account administrator or other sufficiently privileged credential from bypassing CI. |
| Direct Wrangler migration command | Apply migrations through Wrangler to the target it resolves from command/configuration and chosen local/remote mode. | Automatically consult this project's Python manifest or approval ledger. A direct invocation can bypass both. |
| Cloudflare D1 migration runner | Execute the configured migration files and maintain its own migration bookkeeping according to the installed Cloudflare/Wrangler behavior. | Enforce this custom approval record, or provide transaction/rollback guarantees that have not been independently verified here. |

Practical bypasses include invoking Wrangler directly from a developer machine, choosing a different config/database, using another account token, using Cloudflare dashboard/API permissions, or changing the protected pipeline/configuration. Reduce these risks by:

- withholding production D1 write credentials from developer workstations and ordinary CI jobs;
- using a narrowly scoped, short-lived production credential only in a protected deployment environment;
- requiring branch protection, reviewed configuration/migration changes, two-person approval, and an audited environment approval before the job can access that credential;
- restricting Cloudflare account/D1 mutation permissions to a small operator group and reviewing available permission scopes; if D1-specific least privilege is unavailable, protect the credential in a central broker and log every use;
- making the controlled runner the documented and operationally exclusive production path, monitoring Cloudflare audit events, and treating any out-of-band apply as an incident requiring immediate reconciliation.

Do not tell developers that a Python check “blocks Wrangler.” It does not. This design becomes an effective organizational gate only when the credentials and permissions needed for direct bypass are withheld or tightly controlled.

## 9. Failure and recovery procedures

| Event | Required response |
|---|---|
| Approval expired or revoked | Refuse execution. Keep the record for audit; rerun inspection, obtain a new approval, and do not edit the old expiry. |
| Database identity or schema/data fingerprint changed | Abort before migration. Preserve the new evidence, investigate the cause, repeat preflight and review. Never update the approval's digest in place. |
| Migration or prerequisite checksum changed | Abort. Review the changed SQL and dependency chain, regenerate evidence, and obtain a new approval. |
| Unexpected schema object or blocking preflight finding | Block. Identify ownership and semantics; create a reviewed preservation or migration decision. Do not auto-replay, drop, or repair objects. |
| Migration reports failure | Keep writers frozen. Capture runner output and authoritative migration history/schema. Do not rerun or assume rollback. Determine whether the runner applied all, some, or none of the statements. |
| Partial application is observed | Mark approval `UNKNOWN`/`FAILED`, stop later migrations and application writes, preserve logs and backup, and have a designated D1 operator assess recovery. Restore only from a verified backup or execute a separately reviewed repair plan. |
| Connection is lost during apply | Treat the result as `UNKNOWN`, not failed or successful. Do not retry. Reconcile target schema and migration ledger read-only before any new action. |
| Duplicate approval or simultaneous runner | Atomic reservation rejects the second attempt. Alert the operator; inspect whether the first runner started before taking further action. |
| Backup or restore test fails | Block approval and execution. Resolve backup/restore capability first; no manual confidence or partial backup substitutes. |
| Post-migration validation fails | Keep the maintenance/write freeze. Do not mark success, continue later migrations, or automatically roll back. Follow the documented restore/repair decision with the recovery owner. |

No automatic rollback, data repair, retry, or schema cleanup is assumed. The actual D1 runner's behavior must be demonstrated in an authorized staging environment for the pinned Wrangler version.

## 10. Recommended architecture and workflow

Use a protected CI/CD migration job as the only production execution route, with an append-only approval ledger and a separate human approver. Local Python tools remain advisory until adapted to collect target-bound evidence through an approved D1 read/snapshot mechanism.

1. **Identify and authorize:** confirm the target environment, Cloudflare account ID, D1 UUID, Worker binding, configuration revision, owner, and maintenance window from an authoritative inventory. Reject placeholders.
2. **Control change:** review and pin the migration, prerequisite chain, manifest, checkers, Wrangler version, and runner source revision. Require independent code review.
3. **Freeze writes:** schedule maintenance; stop or gate application and background writes and prevent other D1 migration operators from acting for the window.
4. **Capture recovery evidence:** take a supported, consistent backup/export of the exact target. Record its target identity and checksum; restore it to a disposable environment and verify the restored artifact before proceeding.
5. **Inspect:** use an approved, consistent D1 snapshot or read-only target inspection. Run preflight and schema checks without printing personal rows. Confirm the pre-0003 schema and migration ledger; investigate every issue.
6. **Create evidence bundle:** archive reports and tool/config/migration digests in restricted immutable storage. Generate schema and migration-state fingerprints from that same approved snapshot/target state.
7. **Approve:** an authorized person reviews findings, backup/restore evidence, and exact target/checksum scope, then signs a short-lived single-use record. No unresolved blocker or unknown schema object may be waived implicitly.
8. **Revalidate and consume:** the protected runner reserves the approval once, verifies target identity, ledger state, fingerprints, checksums, expiry, backup, and write freeze immediately before invoking the pinned Wrangler/D1 runner.
9. **Execute once:** mark the approval executing and apply only the approved migration against the exact UUID/environment. Preserve output and Cloudflare audit evidence.
10. **Validate and close:** verify migration history, expected schema objects/constraints, data preservation, foreign keys, and application health. Record success only after independent post-checks; otherwise stop and follow recovery procedures.
11. **Release controls:** resume writes only after the migration and post-check are accepted by the named operational owner. Archive the final status and release the maintenance freeze.

The D1-specific snapshot, remote read-only inspection, lock/write-freeze method, runner atomicity, and recovery behavior are not established by the current local tools or configuration. Until those are verified, this workflow is a proposed control design, not an executable production procedure.

## 11. Implementation phases

1. **Operational decisions:** name the D1 owner, approval authority, executor, recovery operator, environment identities, credential custodian, outage policy, expiry window, and audit-retention policy.
2. **D1 behavior validation:** in an explicitly authorized disposable staging account, establish the supported target identity lookup, consistent backup/restore method, read-only inspection path, migration-history evidence, write-freeze controls, and runner failure/partial-apply behavior. This is separate from the current design-only task.
3. **Evidence format:** define canonical record serialization, schema/data fingerprint inputs, report redaction, manifest and prerequisite checksums, signatures, state transitions, and append-only storage.
4. **Synthetic implementation/testing:** implement approval validation and single-use reservation without D1 access first. Test altered reports, copied approvals across databases, expired approvals, checksum changes, duplicate consumption, changed schema/data, invalid signatures, and crash states using synthetic fixtures.
5. **Protected wrapper and access controls:** implement a wrapper that refuses all mismatches and invokes only pinned tooling. Configure protected CI, restricted credentials, branch/environment approvals, and audit monitoring so direct production bypass is not available to routine developers.
6. **Authorized staging rehearsal:** test the full protected workflow and failure/recovery cases against an explicitly approved non-production D1 resource. No production approval follows from SQLite-only tests.
7. **Production readiness review:** independently review evidence, access controls, backup restoration, stop/go ownership, and all unresolved risks before considering any production migration.

## 12. Conditions before any migration is approved

Do not approve migration 0003 until all of these are true:

1. The actual target is identified by verified Cloudflare account ID and D1 database UUID; no placeholder or name-only selection remains.
2. A consistent, current target state has been inspected with the approved D1 mechanism, and the schema plus migration-relevant data fingerprints match the signed evidence.
3. No unknown schema differences or blocking preflight findings remain; every exception has explicit owner review and a tested preservation decision.
4. Exact migration 0003, prerequisite, manifest, checker, configuration, and runner checksums are recorded and match immediately before execution.
5. Authoritative migration history proves the prerequisites are applied and migration 0003 is not already applied.
6. Reports are archived, hashed, access-controlled, and covered by an unexpired, unrevoked, single-use approval signed by an authorized human independent of the executor.
7. A consistent backup of the exact target has been restored and verified in a disposable environment.
8. The maintenance/write freeze, restricted migration credential, direct-bypass controls, and recovery operator are confirmed for the execution window.
9. The pinned Cloudflare D1/Wrangler runner's transaction, concurrency, ledger, failure, retry, and recovery behavior has been tested in an authorized staging environment.
10. A post-migration validation plan, stop/go authority, and non-automatic recovery procedure are documented and accepted.

Even when every condition is met, the approval is scoped only to the exact database state, target, migration checksum, and time window signed. Any mismatch, expiry, unexpected write, lost connection, or uncertain runner outcome cancels the approval and requires a stop and fresh human review.
