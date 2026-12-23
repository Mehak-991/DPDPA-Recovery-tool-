# Scan tasks (Central Discovery Core)

A scan is split into **tasks**: units of work that Scanner Agents claim and report on.
Day 9 adds the persistent task model, its state machine, and a tenant-scoped service
for creating, assigning, claiming, running, failing, cancelling, releasing and retrying
tasks. **Nothing executes tasks yet.** There are no workers, no Celery or Redis, and no
API endpoints. Agents will *pull* tasks through a future authenticated agent API; the
Core never connects to agents, customer databases or S3.

Code: `backend/store/models/scan_task.py`, migration `6d821c26bb0a`, and in
`backend/orchestrator/`: `task_state_machine.py`, `task_parameters.py`,
`task_repository.py` and `task_service.py`.

## Model: `scan_tasks`

| Column | Notes |
| ------ | ----- |
| `id`, `created_at`, `updated_at` | UUID primary key; timezone-aware timestamps (existing mixins) |
| `tenant_id`, `scan_id` | FKs (`ON DELETE CASCADE`). Source and other scan data are **not** duplicated |
| `task_type` | `discover_assets`, `extract_metadata`, `sample_data`, `classify_data`, `store_findings` |
| `status` | `pending`, `claimed`, `running`, `completed`, `failed`, `cancelled` |
| `priority` | 0–100 (higher first); default 50 |
| `assigned_agent_id` | `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`; reservation or claim holder |
| `attempt_count` / `max_attempts` | 0 ≤ attempts ≤ max; max 1–10 (default 3) |
| `claimed_at`, `started_at`, `completed_at`, `next_retry_at` | timezone-aware |
| `lease_expires_at` | timezone-aware; set exactly while `claimed`/`running` (Day 14, see below) |
| `failure_category` | enumerated `FailureCategory` (same values as scans and the connector error categories) |
| `failure_code` | optional short code `^[A-Za-z0-9_.:-]{1,64}$` (for example `1045`, `libpq:authentication_failed`) |
| `parameters` | JSONB object; allow-listed keys only (below) |

**Indexes:** `(tenant_id, scan_id)`, `(status, priority)`, `assigned_agent_id`,
`next_retry_at`, and (Day 14) a partial index on `lease_expires_at` for claimed/running
tasks, used by lease recovery.

**CHECK constraints** enforce the bounds and formats, and keep each status consistent
with its data:
* `pending` has no claim, start or end time;
* `claimed` has an agent and `claimed_at`;
* `running` also has `started_at` and at least one attempt;
* terminal states have `completed_at`;
* `failed` has a `failure_category`;
* the timestamps are ordered;
* (Day 14) a lease exists exactly while the task is `claimed` or `running`, and ends
  after `claimed_at`.

These hold even for code that bypasses the service (tested).

**Why a migration:** tasks are durable, shared coordination state, and claiming relies
on database row locks; no existing table fits. Migration `6d821c26bb0a` only creates
`scan_tasks` and its indexes, and its downgrade only drops them. Tests run upgrade,
downgrade, and upgrade again on a throwaway database, and compare the models with the
migrated schema (no differences).

**Day 14 migration** `9b6be5e34db2` adds `lease_expires_at`, its CHECKs and partial
index, and the agents' stored health columns. Existing claimed/running rows are
backfilled with a fresh 300-second lease before the CHECK is added. The downgrade drops
only these additions, and no earlier revision was changed. Upgrade, downgrade and
upgrade again are tested on a throwaway database, including the backfill.

`FailureCategory` moved, unchanged, from `backend/orchestrator/service.py` to
`backend/store/models/enums.py`, because the CHECK constraint needs it in the store
layer. `backend.orchestrator.FailureCategory` is still the same class.

## Parameters (`task_parameters.py`)

Only these keys, each strictly validated, and only those permitted for the task type.
There are no free text, nested objects, raw S3 keys, SQL, connection strings or
credentials. Error messages name the key, never the value.

| Key | Value | Allowed for |
| --- | ----- | ----------- |
| `asset_refs` | 1–1000 log-safe ids: `schema.table` or S3 `obj:<12 hex>[.ext]` (`key_ref`) | extract, sample, classify, store |
| `schemas` | 1–50 SQL identifiers | discover |
| `incremental` | bool | discover |
| `max_rows` | 1–1000 | sample |
| `max_object_bytes` | 1–64 MiB | sample |
| `detector_version` | `[A-Za-z0-9_.:+-]{1,50}` | classify |

## State machine (`task_state_machine.py`)

```
pending ──claim──► claimed ──start──► running ──complete──► completed
   ▲                  │                  ├────fail───────► failed ──retry──► pending
   └────release───────┘                  └────cancel─────► cancelled
pending / claimed ──cancel──► cancelled
```

* **Base transitions**, as specified: `pending→claimed`, `claimed→running`,
  `claimed→pending` (release), `running→completed|failed|cancelled` and
  `failed→pending` (retry).
* **Addition:** `pending→cancelled` and `claimed→cancelled`. Without them, the
  outstanding tasks of a cancelled scan could never be closed; `cancel_open_tasks`
  relies on this.
* **Terminal:** `completed` and `cancelled` are final. `failed` restarts only through
  `retry_task`.
* **Idempotent repeats:** repeating `complete`, `fail` or `cancel` returns
  `changed=False`, writes nothing and isn't audited again. Other invalid transitions
  raise `InvalidTaskTransitionError` (or a subclass).

## Service operations (`ScanTaskService`)

Every operation takes `tenant_id`. Tasks and scans of another tenant are reported as
not found. Each operation is one transaction: the task change and its audit event
commit together, and errors roll back both (`ScanPersistenceError`, with no driver
messages).

| Operation | Who | Rule |
| --------- | --- | ---- |
| `create_task(tenant_id, scan_id, task_type, actor, priority, max_attempts, parameters)` | operator | scan exists for the tenant and is `pending`/`running`; inputs validated |
| `get_task`, `list_scan_tasks(statuses=)` | any | tenant-scoped; ordered by priority |
| `assign_task(..., agent_id, actor)` | operator | `pending` only; reserves the task for that agent |
| `claim_task(..., agent_id)` | agent | `pending`, not reserved for another agent, retry time reached, scan open. A repeat by the holder is idempotent; another agent gets `TaskAlreadyClaimedError` |
| `claim_next_task(tenant_id, agent_id, task_types=, scan_id=)` | agent | highest priority first, claimable task via `FOR UPDATE SKIP LOCKED`; `None` if nothing is available |
| `start_task(..., agent_id)` | holder | `claimed → running`; **scan must be running**; `attempt_count += 1` (never above `max_attempts`) |
| `complete_task`, `fail_task(category, failure_code)` | holder | `running` → final; failure input enumerated or short-code only. Since Day 10, `complete_task` also requires the scan to be `running` |
| `release_task(..., agent_id)` | holder | `claimed → pending`; clears agent and reservation; consumes no attempt |
| `cancel_task`, `cancel_open_tasks(scan_id)` | operator | pending/claimed/running → `cancelled` |
| `retry_task(..., actor, retry_at=None)` | operator | `failed` only, attempts left, scan open. `retry_at` is timezone-aware and at most 30 days ahead (`None` = immediately). Keeps the last failure category and code |
| `extend_lease(..., agent_id, duration=None)` | holder | Day 14: claimed or running, lease not yet expired; new end = now + duration (60-3600 s, default = service lease), forward only |

**Leases (Day 14).** `ScanTaskService(lease_duration=…)` (default 300 s, bounds 60-3600 s;
the API uses `TASK_LEASE_SECONDS`). Claim sets `lease_expires_at = claimed_at + lease`
and start renews it. It is cleared by release, retry, complete, fail and cancel. Once
the lease has expired, `start`, `complete`, `fail`, `extend_lease` and a repeat claim by
the holder raise `TaskLeaseExpiredError` (`task_lease_expired`, HTTP 409). Only
`release` still works. Lease recovery
([agents.md](agents.md#lease-recovery-day-14)) then returns the task to the pool
through the same state machine and retry rules.

**Agents** are identified by an id supplied by the (future) authenticated service
layer. It is validated as 1–128 characters of `[A-Za-z0-9_.:-]`. Agent operations are
audited with actor `agent:<id>`. Only the holder can start, complete, fail or release.

## Concurrency

* **Specific task:** `SELECT … FOR UPDATE` on the task row. Two agents claiming the same
  task are serialised: exactly one succeeds and the other gets
  `TaskAlreadyClaimedError` (10 race rounds tested).
* **Next task:** `FOR UPDATE SKIP LOCKED OF scan_tasks`. Concurrent agents skip each
  other's locked rows, so they never receive the same task (8 agents against 5 tasks
  tested: 5 distinct claims, one audit event each).
* **Scan row:** read `FOR SHARE` by task operations, so scan transitions (`FOR UPDATE`)
  can't interleave with a task claim or start, while tasks of one scan still proceed in
  parallel.
* **Lock order** is always task then scan, and scan operations lock only the scan, so
  they can't deadlock.
* **Lock timeout:** PostgreSQL `lock_timeout` (5 s) bounds waits.
* **Lease recovery (Day 14)** locks the task `FOR UPDATE SKIP LOCKED`, then reads the
  holder's agent row `FOR SHARE SKIP LOCKED`, then the scan `FOR SHARE`. It never waits
  on an agent row, so it cannot deadlock with the agent gateway (agent, task, scan).
* **No in-memory locks** are used for correctness.

## Retry and failure

* **Attempts:** `start` consumes an attempt, and `retry` requires
  `attempt_count < max_attempts`, otherwise `TaskRetryLimitReachedError`. Completed and
  cancelled tasks cannot be retried (`TaskRetryNotAllowedError`), and neither can tasks
  of a finished scan.
* **Failure fields:** the task row keeps the **latest** failure category and code. The
  **full history** is in the audit log: one `task.failed` event per failure, with
  category, code, attempt count and `retry_eligible`.
* **Retry times:** `retry_at` delays claiming until that time. There is no automatic
  retry worker today.
* **Recovery (Day 14)** uses the same retry rule (`_retry_in`): a running task whose
  lease expired, or whose agent was revoked, deactivated or removed, is failed
  (`timeout` or `agent_error`, with the reason as `failure_code`) and retried only while
  attempts remain. Otherwise it stays `failed` (`task.recovery_exhausted`). Attempt
  counts are never reset.

## Audit events

`task.created`, `task.assigned`, `task.claimed`, `task.started`, `task.completed`,
`task.failed`, `task.cancelled`, `task.released` and `task.retry_scheduled`. Day 14
adds `task.lease_extended`, `task.recovered` and `task.recovery_exhausted`, and the
lease end (`lease_expires_at`) on `task.claimed` and `task.started`.

Each event (`resource_type="scan_task"`, `resource_id=<task id>`) is written in the same
transaction as the change. Metadata contains only:
* scan id, task type, status / `from_status`;
* attempt counts;
* agent id;
* failure category / code, `retry_eligible`, `next_retry_at`;
* lease end and length, recovery reason and outcome, previous agent id (Day 14);
* priority and **parameter keys** (not values).

The existing append-only audit protection is unchanged.

## Security and tenant isolation

* **Tenant scope:** every query filters by `tenant_id`, and cross-tenant ids behave as
  not found (tested).
* **No sensitive columns:** there's no column for credentials, connection strings,
  messages or payloads. Parameters are allow-listed, failures enumerated, and formats
  CHECK-constrained in the database.
* **Leakage tested:** sentinel PII and secret strings passed as parameters or failure
  codes are rejected, and appear nowhere in `scan_tasks` or `audit_log`.
* **Boundary:** the task modules import no agent code, AWS SDK, database driver, Celery
  or Redis (test-enforced).

## Known limitations

* **Agent API:** delivered on Day 13 ([agents.md](agents.md)).
* **Execution:** since Day 15 the Scanner Agent runtime executes `discover_assets`
  tasks ([agents.md](agents.md#scanner-agent-runtime-day-15)). It accepts only the
  `schemas` and `incremental` parameters listed above. Other task types have no handler
  yet, and an agent never claims a type it has no handler for. Results stay on the
  agent; the task records only `completed` or a safe failure.
* **Automatic recovery needs the scheduler process.** Since Day 14, leases bound how
  long a vanished agent can hold a task. Since Day 16 the maintenance scheduler
  (`python -m backend.agent_gateway.maintenance --loop`) recovers expired and orphaned
  tasks every `MAINTENANCE_INTERVAL_SECONDS`, within each task's `max_attempts`
  ([agents.md](agents.md#maintenance-scheduler-day-16)). It must be deployed as its own
  process; Day 17 provides a container image, a compose service and a systemd unit
  ([agents.md](agents.md#deployment-and-operations-day-17)). There is still no automatic retry of tasks that agents report as `failed`;
  retrying those remains an operator action.
* **Scan and task lifecycles are linked through `ScanTaskCoordinator` (Day 10,
  [scan-task-coordination.md](scan-task-coordination.md)).** It creates initial tasks and
  cascades cancellation atomically. Completing a scan still doesn't check its tasks, and
  the scan-only `ScanLifecycleService.cancel_scan` doesn't cancel them.
* **Releasing a reserved task clears the reservation.**
