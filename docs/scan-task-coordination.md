# Scan-to-task coordination (Central Discovery Core)

Day 10 links the scan lifecycle ([scan-orchestrator.md](scan-orchestrator.md)) to scan
tasks ([scan-tasks.md](scan-tasks.md)). `ScanTaskCoordinator`
(`backend/orchestrator/coordinator.py`) changes a scan and its tasks in **one
transaction**: the scan row, the task rows and every audit event commit together or not
at all.

**Nothing executes tasks yet.** There are no workers, no Celery or Redis, no agent
communication, no API endpoints and no migration.

## Why a coordinator

`ScanLifecycleService` and `ScanTaskService` each commit one transaction per public call.
Calling `start_scan` and then `create_task` could commit the scan change but not its task
(or the reverse) if the second call failed. To avoid this, both services now expose a few
**session-aware internal operations**. These run in a transaction owned by the caller and
never commit:

| Service | Internal operation | Used by |
| ------- | ------------------ | ------- |
| `ScanLifecycleService` | `_create_in`, `_apply_transition`, `_require_source` (and the existing `_load`, `_view`, `_transaction`) | `create_scan`, `_transition` and the coordinator |
| `ScanTaskService` | `_insert_task`, `_cancel_open_in` (and the existing `_apply`) | `create_task`, `cancel_open_tasks` and the coordinator |

The public methods now delegate to these, with **the same signatures, results, errors
and audit events**. The coordinator opens one transaction (the scan service's, with the
same `lock_timeout` and safe error wrapping) and calls the internals of both services
inside it.

## Initial tasks: the gap and the chosen design

The code defines five task types but not which ones a scan starts with.
`extract_metadata`, `sample_data`, `classify_data` and `store_findings` all work on
`asset_refs`, and those exist only after discovery has run. So only `discover_assets`
can be planned up front.

**Design:** every prepared scan gets **one `discover_assets` task**. It has no
parameters, priority 50 and `max_attempts` 3 (the existing defaults). This is
`INITIAL_TASK_PLAN`. The later stages will be created from discovery results by the
future pipeline. No task types, stages, parameter keys or columns were added.

The plan is checked once, when the coordinator is constructed: parameters must pass
`validate_parameters`, and priority and attempts must be within the CHECK bounds.

## Operations

| Operation | Effect | Repeat |
| --------- | ------ | ------ |
| `create_scan(tenant_id, source_id, actor)` | Inserts a `pending` scan and its initial tasks | n/a (new scan each call) |
| `prepare_scan(scan_id, tenant_id, actor)` | Adds any missing initial tasks to an open (`pending`/`running`) scan | Idempotent: `changed=False`, nothing written |
| `start_scan(scan_id, tenant_id, actor)` | Ensures the initial tasks exist, then `pending → running` | A duplicate start raises `ScanAlreadyRunningError`, as before; nothing is written |
| `cancel_scan(scan_id, tenant_id, actor)` | `pending/running → cancelled`, then cancels all `pending`, `claimed` and `running` tasks | Safe (see below) |

Each operation returns a `CoordinatedScanView`:
* `scan`: the existing `ScanStatusView`;
* `tasks`: every task of the scan, as `TaskView`s;
* `created_task_ids` and `cancelled_task_ids`;
* `changed`;
* `open_tasks`.

`coord.scans` and `coord.tasks` give direct access to the two services for operations
that need no coordination, such as agent claims and queries.

### Preparation rules

* **Duplicates:** a task type the scan already has is never created again, whatever that
  task's status (including failed or cancelled; a failed task is retried with
  `retry_task`). The scan is locked `FOR UPDATE` before its tasks are read, so concurrent
  prepares or starts are serialised. Exactly one task is created (tested with 9
  concurrent callers).
* **Eligibility:** only `pending` and `running` scans get tasks. Completed, failed and
  cancelled scans are rejected with `InvalidStateTransitionError`, and nothing is
  written.
* **Tenant:** the scan is loaded by `(scan_id, tenant_id)`; another tenant's scan is
  "not found". The scan's data source must also belong to the **scan's tenant** and be a
  supported type, otherwise `TenantSourceMismatchError`. No database constraint enforces
  this, so it is checked again at preparation.
* **Parameters:** task parameters come only from the allow-listed plan.

### Cancellation propagation

* `pending`, `claimed` and `running` tasks become `cancelled`.
* `running` is included even though the request mentioned only pending and claimed
  tasks. A running task of a cancelled scan would still be executable, and the existing
  `cancel_open_tasks` and state machine already treat `running → cancelled` as normal.
* **Completed, failed and cancelled tasks are not modified** (their `updated_at` is
  unchanged, which is tested).
* **Repeated cancel:** the scan transition is idempotent, so it is not changed or audited
  again. Open tasks are still swept, so a scan cancelled through the scan-only
  `ScanLifecycleService.cancel_scan` can be repaired by calling the coordinator's
  `cancel_scan`.
* **Finished scans:** a completed or failed scan cannot be cancelled
  (`ScanAlreadyCompletedError` / `CancellationNotPermittedError`), and none of its tasks
  is touched.

## Transactions, atomicity and locking

* **One transaction per coordinated operation.** A failed task insert, task cancel or
  audit insert rolls back the scan change too. Tests force real PostgreSQL errors (a
  CHECK violation and a division by zero after the task updates). They confirm that no
  scan, task or audit row survives.
* **Safe errors.** Database errors become `ScanPersistenceError`, which carries only the
  driver exception's class name. Domain errors roll back and propagate unchanged.
* **Lock order.** Task operations lock the task, then the scan `FOR SHARE`. The
  coordinator keeps that order:
  * **Prepare and start** lock only the scan (`FOR UPDATE`) and insert new rows, so they
    never wait on a task lock.
  * **Cancel** locks the scan's open tasks first, then the scan, then sweeps again under
    the scan lock. The sweep catches a task committed in between, and no new task can
    then be created, because `create_task` needs the scan `FOR SHARE`.
  * Tested with concurrent cancels, prepare, agent start, `claim_next_task` and operator
    `create_task`: no deadlocks, lock timeouts or open tasks left.
  * One theoretical deadlock remains. An agent could lock a task created in the narrow
    window between the two cancel sweeps and then wait for the scan. PostgreSQL would
    detect it and abort one transaction cleanly, as a retryable `ScanPersistenceError`.

## State validation

| Rule | Where it is enforced |
| ---- | -------------------- |
| A task starts only while its scan is `running` | `ScanTaskService.start_task` (Day 9) |
| No claim for a finished or cancelled scan | `claim_task` and `claim_next_task` (Day 9) |
| **No completion after the scan stops running** | `ScanTaskService.complete_task` (**new**, see below) |
| Terminal tasks stay terminal | task state machine (unchanged) |
| Retry and attempt rules | unchanged; `retry_task` still rejects tasks of finished scans |
| Tenant isolation | every query is filtered by `tenant_id` |

**The only behaviour change:** `complete_task` on a **running** task now also requires
its scan to be `running`; otherwise it raises `InvalidTaskTransitionError`. Without this,
a task left running after a scan-only cancel could still be completed. An idempotent
repeat on an already-completed task still returns `changed=False`, even after the scan
has completed. `fail_task` is unchanged: reporting a failure is always safe and never
makes the task executable. **The scan and task state machines are unchanged.**

## Audit

* The existing events are reused: `scan.created`, `scan.started`, `scan.cancelled`,
  `task.created` and `task.cancelled`. They are written in the same transaction as the
  change, through the same append-only `audit_log` helpers.
* Task events created by the coordinator carry one extra metadata key, `cause`, with the
  value `scan_prepared` or `scan_cancelled` (fixed enumerated strings).
* Metadata stays limited to ids, statuses, counts, enumerated categories and parameter
  *keys*. No values, PII, credentials or exception text are recorded.

## Known limitations and pending work

* **The scan-only `ScanLifecycleService.cancel_scan` still cancels only the scan.** It was
  left unchanged for compatibility. Its leftover tasks cannot be claimed, started or
  completed, and calling `ScanTaskCoordinator.cancel_scan` closes them. New callers
  should use the coordinator.
* **`complete_scan` and `fail_scan` don't check or close a scan's tasks.** Since Day 20
  scans are normally closed by scan settlement, which does
  ([asset-inventory.md](asset-inventory.md#how-a-scan-ends)).
* **There is no database uniqueness constraint on `(scan_id, task_type)`.** Coordinated
  creation is deduplicated under the scan lock, while an operator's explicit
  `create_task` may still add more tasks of a type, for example per-asset sample tasks.
* **Later pipeline stages aren't created yet:** extract, sample, classify and store tasks
  will come from discovery results.
* **No API endpoints, agent API, workers or scheduling yet** (later roadmap days).
