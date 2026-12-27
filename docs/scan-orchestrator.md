# Scan Orchestrator (Central Discovery Core)

`backend/orchestrator/` owns **scan records and their lifecycle** in the Central
Discovery Core: creating scans, validating state changes, recording audit events and
reporting progress. It is the bookkeeping half of a scan. The **work** (connecting to
PostgreSQL, MySQL or S3, sampling, classifying) happens in the Scanner Agent inside the
client environment.

## Responsibilities

| Orchestrator (Core) does                         | Orchestrator does **not**                          |
| ------------------------------------------------ | -------------------------------------------------- |
| create scans for a tenant's data source          | open connections to client databases or buckets    |
| validate and apply state transitions             | import Scanner Agent connectors or samplers        |
| keep `started_at` / `completed_at` consistent     | handle sampled values, object keys or credentials  |
| record lifecycle events in the append-only audit log | dispatch work (Celery/Redis come later)        |
| expose safe status and progress                   |                                                    |

A unit test enforces the boundary: no module in `backend/orchestrator/` imports `agent`,
`boto3`, `botocore`, `psycopg` or `pymysql`, or calls `create_engine`. Compatibility
with the Day 7 connector architecture is checked by tests instead of imports:

* `SUPPORTED_SOURCE_TYPES` must equal the agent registry's types (`postgresql`, `mysql`,
  `s3`);
* `FailureCategory` must cover every connector `ErrorCategory`.

## State machine (`state_machine.py`)

It uses the **existing** `ScanStatus` values, which the `scans.status` CHECK constraint
enforces. No state or constraint was added.

```
pending ──start──► running ──complete──► completed
   │                  ├────fail───────► failed
   └──cancel──┐       └────cancel─────► cancelled
              └──────────────────────► cancelled
```

| From \ event | start                     | complete                    | fail                        | cancel                          |
| ------------ | ------------------------- | --------------------------- | --------------------------- | ------------------------------- |
| `pending`    | → `running`               | ✗ invalid                   | ✗ invalid                   | → `cancelled`                   |
| `running`    | ✗ `ScanAlreadyRunningError` | → `completed`             | → `failed`                  | → `cancelled`                   |
| `completed`  | ✗ `ScanAlreadyCompletedError` | no-op (idempotent)      | ✗ `ScanAlreadyCompletedError` | ✗ `ScanAlreadyCompletedError` |
| `failed`     | ✗ invalid                 | ✗ invalid                   | no-op (idempotent)          | ✗ `CancellationNotPermittedError` |
| `cancelled`  | ✗ invalid                 | ✗ invalid                   | ✗ invalid                   | no-op (idempotent)              |

* **Terminal states** (`completed`, `failed`, `cancelled`) have no outgoing transitions
  and are never restarted. A new scan must be created.
* **Failure:** only a running scan can fail. A pending scan that won't run is cancelled.
* **Repeated terminal operations:** repeating the operation that produced the current
  terminal state is idempotent. It returns `changed=False`, writes nothing and is not
  audited again. Any other operation on a terminal scan raises an error.
* **Duplicate start** raises `ScanAlreadyRunningError`, to surface double dispatch.

`plan_transition(current, event)` is a pure function, unit-tested over the full table.

## Lifecycle service (`service.py`)

`ScanLifecycleService(session_factory, *, progress_store=None, clock=…, lock_timeout_ms=5000)`.
The session factory is injected (for example `backend.store.database.get_session_factory()`);
there is no global session.

| Operation | Effect |
| --------- | ------ |
| `create_scan(tenant_id=, source_id=, actor=)` | Checks the tenant exists, the source exists, belongs to the tenant (`TenantSourceMismatchError`) and has a supported type. Creates a `pending` scan and audits `scan.created`. |
| `start_scan(scan_id, tenant_id=, actor=)` | `pending → running`; sets `started_at` (never before `created_at`); audits `scan.started`. |
| `complete_scan(...)` | `running → completed`; sets `completed_at` (never before `started_at`) and the source's existing `last_scan_at`; audits `scan.completed`. |
| `fail_scan(..., category=, detail_code=None)` | `running → failed`. `category` must be a `FailureCategory`. `detail_code` is an optional normalised code (`[A-Za-z0-9_.:-]{1,64}`, for example `libpq:authentication_failed` or `1045`). Free text and raw errors are rejected. Audits `scan.failed`. |
| `cancel_scan(...)` | `pending|running → cancelled`; sets `completed_at`; audits `scan.cancelled`. |
| `get_scan_status(scan_id, tenant_id=)` | Returns a `ScanStatusView`. |

Every operation is scoped by `(scan_id, tenant_id)`. A scan belonging to another tenant
is reported as **not found**, so tenants cannot probe each other's scan ids.

**`completed_at` is the time the scan reached any terminal state** (completed, failed
or cancelled), which satisfies the existing `completed_at >= started_at` constraint.
The timestamps come from an injectable UTC clock, floored at `created_at` / `started_at`
so clock skew can never break that constraint.

**`ScanStatusView`** contains the scan, tenant and source ids, the source type, status,
timestamps, `failure_category`, `changed` and the latest `progress`. It never contains
the data-source name, owner e-mail, region, vault reference or any credential.

**Failure category storage:** the `scans` table has no failure column, and no migration
was added. The category (and optional `detail_code`) is stored in the `scan.failed`
audit event's metadata, written in the same transaction, and `get_scan_status` reads it
back.

## Progress reporting (`progress.py`)

`ProgressTracker(scan_id, sink)` validates updates and emits immutable `ScanProgress`
snapshots to any callable sink. `InMemoryProgressStore` is a thread-safe sink holding
the latest snapshot per scan, which the service includes in `get_scan_status`.

| Field | Rule |
| ----- | ---- |
| `stage` | `initializing → discovering_assets → processing_assets → classifying_findings → finalizing`; never backwards |
| `total_assets` | `None` until known; may grow, never shrink |
| `assets_processed`, `assets_skipped`, `findings_count` | non-negative ints; never decrease |
| consistency | `processed + skipped <= total` whenever the total is known |
| `percentage` | `None` while the total is unknown (not fabricated); 100 when the total is 0; otherwise `(processed + skipped) / total × 100`, rounded to 2 decimals, within [0, 100] |
| `status` | follows the state machine; a terminal status freezes the progress |
| `last_updated` | timezone-aware UTC |

Violations raise `InvalidProgressUpdateError` and leave the previous snapshot unchanged.
Starting over means a new tracker, i.e. a new scan attempt. The model has **no
free-text field**, so an event cannot carry personal data, sampled values, credentials,
connection strings or S3 object keys. Progress is in-process only. It is not persisted
(there is no suitable column, and no migration was added) and has no message broker
today.

## Audit integration

Each transition appends one `AuditLog` row through the existing model, **in the same
transaction** as the status change:

| Field | Value |
| ----- | ----- |
| `action` | `scan.created`, `scan.started`, `scan.completed`, `scan.failed`, `scan.cancelled` |
| `resource_type` / `resource_id` | `scan` / the scan UUID |
| `tenant_id`, `actor` | the scan's tenant; caller identity (`[A-Za-z0-9_.:@+-]{1,255}`; prefer user/service ids) |
| `metadata` | `source_id`, `source_type`, `from_status`, `to_status`, and `failure_category` / `detail_code` on failure |

* **Safe metadata:** it holds identifiers and enums only. No source name, owner,
  region, vault reference, PII, sampled values, object keys or connection strings.
* **Atomic with the status change:** if the audit insert fails, the status change rolls
  back too (tested).
* **Append-only protection unchanged:** the `AuditLogImmutableError` guard and the
  documented database permissions still apply.

## Transactions and concurrency

* **One transaction per operation.** It commits on success. Any domain or database error
  rolls back both the scan update and the audit event, so there are no partial writes.
* **Row locks.** Transitions load the scan with `SELECT … FOR UPDATE`. Competing
  requests (for example `complete` and `cancel` at the same moment) are serialised. The
  second one sees the committed result and is validated against it, so two conflicting
  terminal states can never both be committed.
* **Lock timeout.** On PostgreSQL, `lock_timeout` (default 5 s) bounds the wait. A
  timeout raises `ScanPersistenceError` (`cause_type="LockNotAvailable"`); nothing
  changes and the caller may retry.
* **Safe errors.** Database errors become `ScanPersistenceError` with a generic message.
  The driver message (SQL, parameters, hosts) is never included, and the exception is
  not chained.
* **Scope.** The Core database is PostgreSQL. The MySQL and S3 sources are only read by
  the agent and are unaffected.

Tests on live PostgreSQL cover:

* 10 rounds of a real `complete` vs `cancel` race (exactly one wins, one terminal audit
  event);
* a 4-way duplicate-start race;
* a deterministic test showing a transition waits on a held row lock and then sees the
  committed state;
* the lock-timeout path;
* audit-failure rollback.

## Errors (`errors.py`)

`OrchestratorError` → `ScanNotFoundError`, `InvalidScanConfigurationError`
(→ `TenantSourceMismatchError`), `InvalidStateTransitionError` (→ `ScanAlreadyRunningError`,
`ScanAlreadyCompletedError`, `CancellationNotPermittedError`), `InvalidProgressUpdateError`,
`ScanPersistenceError`. Each has a stable `code`. Messages contain ids and status names
only.

## Current limitations

* **No API endpoints yet:** the service is a Python API, and HTTP routes and
  authentication are future work.
* **No dispatch:** nothing sends scans to agents; the agent-to-Core transport that would
  call `start` / `complete` / `fail` with real outcomes is future work.
* **Progress is in-memory:** it is lost on restart, and it is not shared between Core
  processes.
* **Failure category lives only in the audit log:** querying failed scans by category
  needs the audit table, or a future `scans.failure_category` column (a migration needing
  approval).
* **Scan completion (Day 20):** scans are closed from their tasks' results, see
  [asset-inventory.md](asset-inventory.md#how-a-scan-ends).
* **No scan-level retry:** a failed scan stays failed, and a new scan is created to
  retry. Task-level attempts and retries exist since Day 9 ([scan-tasks.md](scan-tasks.md)).
* **Staleness:** a scan whose agent disappears is recovered through its task's lease and then
  retried or failed. Both need the maintenance scheduler to run.

## Planned integration

* **Scheduler:** creates scans for due sources (`create_scan`) on a schedule.
* **Celery + Redis:** a dispatcher task moves a scan to `running` and hands the job to
  a queue. Agents pick it up, then report progress and the final outcome back through an
  authenticated agent-to-Core API, which calls `complete_scan` / `fail_scan` with
  connector error categories mapped to `FailureCategory`.
* **Progress transport:** the progress sink becomes a Redis pub/sub or stream
  publisher; the `ScanProgress` model and its invariants stay the same.
* **Heartbeats:** running scans without heartbeats are failed with
  `FailureCategory.TIMEOUT`.
