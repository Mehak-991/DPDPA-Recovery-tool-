# Scanner Agent communication (Day 13), health and task leases (Day 14), runtime (Day 15)

Registered Scanner Agents talk to the Central Discovery Core through a small HTTP API
under `/api/v1/agent`. An agent can:
* check in and send heartbeats;
* list its tasks;
* claim (acknowledge) a task, confirm its start, extend its lease, release it;
* report completion or a safe failure.

Since Day 14 the Core also evaluates each agent's **health** from its heartbeats, gives
every claim a **lease**, and **recovers** tasks whose lease expired or whose agent can no
longer work (see [Agent health](#agent-health-day-14), [Task leases](#task-leases-day-14)
and [Lease recovery](#lease-recovery-day-14)).

The registry, agent lifecycle and certificate identities are described in
[agent-registry.md](agent-registry.md) (Day 12).

Since Day 15 the **Scanner Agent runtime** (`agent/runtime/`) uses this API to execute
`discover_assets` tasks against PostgreSQL, MySQL and S3. See
[Scanner Agent runtime](#scanner-agent-runtime-day-15).

**Not included (later stages):** other task types (metadata extraction, sampling,
classification), PII classification in the runtime, result ingestion, Celery/Redis
dispatch, push notifications to agents, monitoring dashboards and an agent installer.

Code:
* `backend/api/agent_auth.py`: the trusted-proxy mTLS boundary;
* `backend/api/v1/agent_channel.py`: routes and schemas;
* `backend/agent_gateway/service.py`: the gateway;
* `backend/agent_gateway/assignment.py`: operator assignment;
* `backend/agent_gateway/health.py`: health rule and health pass (Day 14);
* `backend/agent_gateway/recovery.py`: lease recovery (Day 14);
* `backend/agent_gateway/maintenance.py`: the maintenance pass and its CLI (Day 14);
* `backend/agent_gateway/scheduler.py`: the maintenance scheduler (Day 16).

## Architecture

```
 Scanner Agent ──mTLS──► TLS-terminating proxy ──HTTP + verified cert──► Core
 (client cert + key)     (verifies the chain      X-Client-Verify: SUCCESS
                          against the agent CA)   X-Client-Cert:  <URL-encoded PEM>

 Core:  agent_auth.py          trusted-peer check, certificate parsing
          │
          ▼
        AgentAuthenticator     fingerprint → registered, approved, active agent (Day 12)
          │  AgentPrincipal(agent_id, tenant_id, fingerprint)
          ▼
        AgentGatewayService    locks the agent row, re-checks it, then calls the
          │                    existing ScanTaskService logic in the same transaction
          ▼
        scan_tasks / agents / audit_log
```

* **Separate from humans.** Agent endpoints never read bearer tokens. Human endpoints
  never read certificates. A human token sent to an agent endpoint gets `401
  agent_unauthenticated`; an agent certificate sent to a human endpoint gets `401
  unauthenticated`.
* **Pull model.** The Core never connects to agents. Agents poll for work.
* **No second task model.** Claiming, starting, completing, failing and releasing use
  the Day 9 `ScanTaskService` rules and audit events unchanged. The task service's
  agent operations were split into session-aware internals (`_claim_in`, `_start_in`,
  …) so the gateway can run them inside its own transaction.

## Authentication flow

1. **TLS termination.** The proxy terminates mutual TLS and verifies the client
   certificate against the internal agent CA (and CRL/OCSP where available).
2. **Header hand-off.** The proxy forwards `X-Client-Verify: SUCCESS` and `X-Client-Cert:
   <URL-encoded PEM>`. It must **strip any client-supplied copies** of both headers.
3. **Trusted-peer check.** The Core accepts these headers **only if the TCP peer address
   is in `AGENT_MTLS_TRUSTED_PROXIES`**. Any other peer gets `401`, and the headers are
   not parsed.
4. **Certificate check.** The Core requires:
   * exactly one verify header, equal to `SUCCESS`;
   * exactly one certificate header, at most 48 KiB;
   * exactly one PEM certificate, with no private key material.

   It then converts the certificate to DER.
5. **Registry lookup.** `AgentAuthenticator` (Day 12):
   * recomputes the SHA-256 fingerprint;
   * finds the agent;
   * checks the serial number and expiry;
   * requires `approved` + `active`;
   * returns the agent id and **tenant** from the registry.
6. **Re-check in the operation.** Every operation then locks the agent row (`FOR SHARE`
   for task operations, `FOR UPDATE` for check-in/heartbeat) and re-checks the agent's
   status and fingerprint. Revoke and deactivate lock the same row `FOR UPDATE`, so no
   agent operation can commit after a revocation has committed.

**Every failure gives the same answer:** `401 {"error": {"code":
"agent_unauthenticated", "message": "Agent authentication failed"}}`. This covers an
untrusted peer, missing or unverified headers, a malformed certificate, an unknown,
pending, inactive or revoked agent, an expired certificate, a mismatch and a wrong
tenant. The reason is logged server-side as a fixed keyword (for example
`reason=revoked`), never with certificate contents.

**Agent id and tenant are never taken from the client.** No agent endpoint accepts an
`agent_id` or `tenant_id`. Request models reject unknown fields.

**Fail closed.** With `AGENT_MTLS_TRUSTED_PROXIES` empty (the default) or invalid, every
agent endpoint answers `503 agent_authentication_not_configured`. There is no
development bypass.

### mTLS infrastructure requirements

Not provided by this repository; required before agents can connect:

| Requirement | Notes |
| ----------- | ----- |
| Internal agent CA | Issues client certificates with EKU `clientAuth`. Agent keys are generated on the agent host; only the public certificate is registered. |
| TLS-terminating proxy | Requires a client certificate and verifies it against the agent CA only. |
| Header hygiene | The proxy **overwrites or removes** `X-Client-Verify` and `X-Client-Cert` on every request. |
| Network isolation | The Core's agent listener is reachable **only** from the proxy, and the proxy's addresses are listed in `AGENT_MTLS_TRUSTED_PROXIES`. |
| Peer address | The ASGI server must not rewrite the client address from `X-Forwarded-For` (uvicorn: `--no-proxy-headers`, or `--forwarded-allow-ips` limited to the proxies). Otherwise the trusted-peer check sees the agent's address and rejects every request. |

Example nginx configuration (illustrative):

```nginx
server {
    listen 8443 ssl;
    ssl_certificate         /etc/nginx/tls/core.crt;
    ssl_certificate_key     /etc/nginx/tls/core.key;
    ssl_client_certificate  /etc/nginx/tls/agent-ca.crt;   # agent CA only
    ssl_verify_client       on;
    ssl_crl                 /etc/nginx/tls/agent-ca.crl;

    location /api/v1/agent/ {
        proxy_set_header X-Client-Verify $ssl_client_verify;        # overwrites client values
        proxy_set_header X-Client-Cert   $ssl_client_escaped_cert;
        proxy_pass http://core-agent-listener:8000;
    }
}
```

Settings (`.env`):

```
AGENT_MTLS_TRUSTED_PROXIES=["10.0.5.10/32"]
AGENT_MTLS_CERT_HEADER=X-Client-Cert
AGENT_MTLS_VERIFY_HEADER=X-Client-Verify
```

## Check-in and heartbeat

| Endpoint | Body | Effect | Audit |
| -------- | ---- | ------ | ----- |
| `POST /api/v1/agent/check-in` | none | Sets `last_seen_at` to server time and returns the agent's status | `agent.checked_in`, every time |
| `POST /api/v1/agent/heartbeat` | none | Sets `last_seen_at` to server time | `agent.heartbeat`, at most once per agent per 15 minutes |

* **Server time only.** Any request body is ignored, so an agent cannot set its own
  time or status.
* **Monotonic.** `last_seen_at` never moves backwards.
* **Concurrent heartbeats** are serialised by the agent row lock. The throttled audit
  check runs under the same lock, so it cannot be raced.
* **Health.** Check-in and heartbeat also store the agent's health as `active`. Only an
  actual change is written and audited (`agent.health_changed`), so steady heartbeats
  add no health audit rows.
* **Heartbeats do not extend task leases.** A lease is renewed only by start and by
  `POST /tasks/{id}/lease`, so a hung worker behind a live heartbeat loop still loses
  its task.
* `heartbeat_interval_seconds` comes from `AGENT_HEARTBEAT_INTERVAL_SECONDS`.

```http
POST /api/v1/agent/check-in
```
```json
{"agent_id": "5b7e2f90-3c1d-4a8e-b6f4-9d2c0e1a7b33", "name": "mumbai-dc-scanner-01",
 "registration_status": "approved", "operational_status": "active",
 "cert_not_after": "2027-12-01T00:00:00Z", "last_seen_at": "2026-12-20T09:30:00Z",
 "server_time": "2026-12-20T09:30:00Z", "heartbeat_interval_seconds": 30}
```
```http
POST /api/v1/agent/heartbeat
```
```json
{"ack": true, "server_time": "2026-12-20T09:30:30Z"}
```

## Task retrieval

`GET /api/v1/agent/tasks?status=pending&task_type=sample_data&include_available=true&limit=50&offset=0`

**What an agent can see:**
* tasks **reserved for it** by an operator (`reserved: true`);
* tasks it has **claimed or is running** (`held: true`);
* with `include_available=true`, the tenant's **claimable pool**: unassigned pending
  tasks of open scans whose retry time has passed. This is the same rule
  `claim_next_task` uses.

Results are ordered highest priority first (then `created_at`, `id`). The default
statuses are pending, claimed and running. Pagination follows the Day 11 bounds.

Any other task, including another agent's or another tenant's, is reported as `404` by
`GET /api/v1/agent/tasks/{id}` and by every action.

**Task data returned:**
* ids, type, status, priority, attempt counts and timestamps;
* the safe failure category and code;
* the scan's `source_id` and `source_type`;
* parameter **keys** for every task;
* parameter **values** (already allow-listed by `task_parameters.py`) only for tasks the
  agent holds.

Never returned: data-source names, `vault_ref`, credentials, other agents' ids and
exception text. Reads are not audited (as on Day 11).

```json
{"total": 1, "limit": 50, "offset": 0, "items": [{
  "id": "c3a9e2f1-…", "scan_id": "7d0c4a3e-…", "source_id": "1f4b2c6d-…",
  "source_type": "postgresql", "task_type": "sample_data", "status": "claimed",
  "priority": 80, "attempt_count": 0, "max_attempts": 3, "retry_eligible": false,
  "held": true, "reserved": false, "parameter_keys": ["asset_refs", "max_rows"],
  "parameters": {"asset_refs": ["public.customers"], "max_rows": 1000}, "…": "…"}]}
```

## Claiming, acknowledgement and start

| Endpoint | Transition | Rules (existing `ScanTaskService`) |
| -------- | ---------- | ---------------------------------- |
| `POST /tasks/claim-next` (optional body `{"task_types": [...], "scan_id": "…"}`) | `pending → claimed` | Highest-priority claimable task with `SKIP LOCKED`, so concurrent agents never receive the same task. Returns `{"task": null}` when none is available |
| `POST /tasks/{id}/claim` | `pending → claimed` | This is the **acknowledgement**. Allowed for a task reserved for this agent or in the pool, while the scan is open. A repeat is a no-op. A concurrent loser gets `404` or `409 task_already_claimed` |
| `POST /tasks/{id}/start` | `claimed → running` | **Start confirmation.** The holder only; the scan must be `running`. Consumes one attempt; `409 task_retry_limit_reached` when none are left |
| `POST /tasks/{id}/release` | `claimed → pending` | The holder only; no attempt is used |

There is no separate "acknowledged" state: the claim is the acknowledgement. This
follows the rule against creating a second task state machine.

**Scan start.** Tasks can be claimed while the scan is `pending`, but only started once
it is `running`. Operators start a scan with `POST /api/v1/scans/{scan_id}/start`
(`scans:write`, Day 13). It calls the Day 10 `ScanTaskCoordinator.start_scan`; agents
cannot change scan state.

**Operator reservations.** `POST /api/v1/tasks/{id}/assign` now requires the `agent_id`
(a UUID) of an **approved, non-revoked agent of the caller's tenant**, checked in the
same transaction with the agent row locked. Otherwise it answers `400
agent_not_assignable`. Another tenant's task is still `404`.

## Agent health (Day 14)

**Registration status** (`pending`, `approved`, `revoked`) and **operational status**
(`active`, `inactive`) are operator decisions (Day 12). **Health** is an observation:
whether an agent that is allowed to work is actually talking to the Core. It is derived
only from `agents.last_seen_at`, which the Core sets from its own clock on check-in and
heartbeat. Client timestamps are never used, and no new heartbeat endpoint was added.

| Health | Condition | `health_reason` |
| ------ | --------- | --------------- |
| `active` | approved, active, silent for at most `AGENT_INACTIVE_AFTER_SECONDS` (90 s) | `heartbeat_ok` |
| `inactive` | approved and active, silent for longer, up to `AGENT_UNREACHABLE_AFTER_SECONDS` (600 s) | `heartbeat_late` |
| `unreachable` | approved and active, silent for longer than that | `heartbeat_missing` |
| `unreachable` | approved and active, never seen | `never_seen` |
| `inactive` | revoked / not approved / deactivated, however recent the heartbeat | `revoked` / `not_approved` / `deactivated` |

* Boundaries are inclusive: exactly 90 s of silence is still `active`, exactly 600 s is
  still `inactive`. A `last_seen_at` slightly in the future (clock differences between
  Core nodes) counts as just seen.
* Thresholds are validated at start-up: `heartbeat interval < inactive after <
  unreachable after`, each within bounds.
* **Live versus stored.** The admin API (`GET /api/v1/agents`, `GET
  /api/v1/agents/{id}`) returns `health` and `health_reason` **computed at request
  time**. The stored `agents.health_status` and `health_changed_at` exist to detect and
  audit a change once. They are updated by check-in and heartbeat (to `active`) and by
  the health pass.
* **Health pass** (`AgentHealthService.evaluate`): reads all agents without locks, then
  locks only the agents whose state changed (`FOR UPDATE SKIP LOCKED`), re-evaluates
  them under the lock and writes the new state with an `agent.health_changed` event in
  one transaction. Unchanged agents cost no write. An agent row that is busy (check-in,
  heartbeat, revocation) is skipped and picked up by the next pass.
* Health alone never takes work away: an agent with late heartbeats keeps a task while
  its lease is valid. The lease, which the agent must keep extending, is what bounds a
  stopped agent.

## Task leases (Day 14)

| Moment | `lease_expires_at` |
| ------ | ------------------ |
| claim (`pending → claimed`) | `claimed_at + TASK_LEASE_SECONDS` (default 300 s) |
| start (`claimed → running`) | renewed to `started_at + lease`, never shortened |
| `POST /tasks/{id}/lease` | `now + duration_seconds` (default: the lease; 60-3600 s), forward only |
| release, retry, complete, fail, cancel, recovery | cleared |

* The lease is a timezone-aware column on `scan_tasks`. The database enforces that a
  lease exists **exactly** while the task is `claimed` or `running`
  (`ck_scan_tasks_lease_matches_ownership`) and ends after the claim
  (`ck_scan_tasks_lease_after_claim`).
* The lease belongs to the holder (`assigned_agent_id`). No other agent can claim a
  claimed or running task, expired or not, until recovery has returned it to the pool.
* **Extension:** only the authenticated holder, only for a claimed or running task, and
  only before the lease expires. A request that would shorten the lease changes nothing
  (`changed: false`). Audited as `task.lease_extended` with the new end and length.
* **After expiry, before recovery:** only **release** is allowed (for a claimed task).
  Start, complete, fail, extend and a repeated claim answer `409 task_lease_expired`.
  A running task with an expired lease waits for recovery.
* **Expiry never means completion.** An expired task is recovered as described below,
  never marked completed.

```http
POST /api/v1/agent/tasks/c3a9e2f1-6b4d-4e8a-8f2c-1d0e9b7a6c55/lease
{"duration_seconds": 600}
```
```json
{"task": {"id": "c3a9e2f1-…", "status": "running", "lease_expires_at": "2026-12-20T09:45:00Z", "…": "…"},
 "changed": true}
```

Unknown fields give `422`. The agent id comes only from the certificate.

## Lease recovery (Day 14)

`LeaseRecoveryService.recover()` takes claimed or running tasks back when:

| Reason (`recovery_reason`) | Condition | Timing |
| -------------------------- | --------- | ------ |
| `lease_expired` | `lease_expires_at <= now` | after expiry |
| `agent_revoked` | the holder was revoked | immediately, even with a valid lease |
| `agent_deactivated` | the holder was deactivated | immediately |
| `agent_not_approved` | the holder is not approved | immediately |
| `agent_missing` | `assigned_agent_id` names no agent of the tenant | immediately |

| Task state | What recovery does | Outcome |
| ---------- | ------------------ | ------- |
| `claimed` | RELEASE → `pending` (no attempt was used; none is refunded) | `released` |
| `running`, attempts left | FAIL (category `timeout` for an expired lease, otherwise `agent_error`; `failure_code` = the reason), then RETRY → `pending` | `retry_scheduled` |
| `running`, no attempts left | FAIL; the task stays `failed` | `exhausted` (`task.recovery_exhausted`) |
| claimed or running, scan already finished | CANCEL | `cancelled` |

* Every change goes through the task state machine and the existing `retry_task` rules
  (shared `_retry_in`). Attempt counts are never reset, and `max_attempts` is always
  respected.
* Completed, failed and cancelled tasks are never selected, so they are never reopened.
* Each task is recovered in **its own transaction** with its audit events: the normal
  `task.released` / `task.failed` / `task.retry_scheduled` / `task.cancelled` plus
  `task.recovered` (or `task.recovery_exhausted`). All are by actor
  `system:lease-recovery`. If any write, including an audit insert, fails, that task is
  left exactly as it was.

**Concurrency guarantees** (tested against PostgreSQL):

* The candidate task is locked `FOR UPDATE SKIP LOCKED`, so parallel recovery passes
  never pick the same task. Each task is recovered exactly once.
* A holder's start, complete or extend locks the same task row. Either it commits first
  (recovery then re-evaluates the task under its lock and leaves a renewed lease alone)
  or recovery commits first (the holder then gets `404`, since the task is no longer
  its own). There are never two owners.
* The holder's agent row is locked `FOR SHARE SKIP LOCKED`. Revocation or reactivation
  cannot change it mid-decision, and recovery never waits on an agent row, so it cannot
  deadlock with the gateway's lock order (agent, then task). A busy agent row defers the
  task to the next pass.
* Claims racing recovery: a recovered task is claimable by other agents only after the
  recovery transaction commits, and `claim-next` uses `SKIP LOCKED`.

## Scheduling the maintenance pass

`backend.agent_gateway.maintenance.run_maintenance_pass(session_factory)` runs one
health pass, then one recovery pass (up to 100 tasks):

```bash
python -m backend.agent_gateway.maintenance --once      # one pass (cron, ad hoc)
```

Passes may overlap safely (`SKIP LOCKED`) and repeat cheaply (nothing to change means
nothing is written). The CLI prints counts only.

## Maintenance scheduler (Day 16)

Since Day 16 the Core can run maintenance continuously as a **standalone process**,
separate from the API. It needs no Celery, Redis or other infrastructure:

```bash
python -m backend.agent_gateway.maintenance --loop      # until SIGINT/SIGTERM
```

The scheduler (`backend/agent_gateway/scheduler.py`) adds **no recovery logic**. Each
pass calls the existing `AgentHealthService.evaluate()` and
`LeaseRecoveryService.recover()`. Those keep the retry limits, the parent-scan check
(tasks of a finished scan are cancelled, not retried), the task state machine and the
audit events.

| Setting | Default | Meaning |
| ------- | ------- | ------- |
| `MAINTENANCE_INTERVAL_SECONDS` | 30 | time between pass starts (5–3600) |
| `MAINTENANCE_RECOVERY_BATCH_LIMIT` | 100 | tasks per recovery batch (1–1000) |
| `MAINTENANCE_MAX_BATCHES_PER_PASS` | 10 | full batches drained per pass (1–100) |
| `MAINTENANCE_MAX_BACKOFF_SECONDS` | 300 | wait cap after failed passes (5–3600, at least the interval) |

Choose an interval well below the lease length (`TASK_LEASE_SECONDS`, 300 s) and the
health thresholds. Recovery happens at most one interval after a lease expires.

Behaviour:

* **One pass at a time.** In-process, a pass is skipped while another is running.
  Across processes (replicas), a PostgreSQL session-level advisory lock
  (`pg_try_advisory_lock`, a fixed key) lets one pass run cluster-wide at a time.
  * The lock is held on a dedicated connection for the pass and unlocked afterwards.
    If the connection or process dies, the server releases it.
  * A process that doesn't get the lock skips that pass.
  * Correctness never depends on the lock: health and recovery lock rows with
    `SKIP LOCKED`, and concurrent schedulers are tested to recover each task exactly
    once.
* **Steps are isolated.** A failing health step doesn't skip recovery.
  * Recovery isolates failing tasks: a task whose recovery transaction fails is rolled
    back (unchanged, no audit event), counted as `failed`, and skipped for the rest of
    the pass. The other tasks are still recovered, and a later pass retries it.
  * Full batches are drained up to `MAINTENANCE_MAX_BATCHES_PER_PASS`.
* **Failures never stop the loop.** Any exception (database unreachable, a bug) is
  logged by step and exception class. The next pass still runs. Consecutive failed
  passes double the wait, up to `MAINTENANCE_MAX_BACKOFF_SECONDS`; a successful pass
  resets it.
* **Graceful shutdown.** On SIGINT/SIGTERM no new pass or batch starts. A batch in
  progress finishes the task transaction it is in and its remaining tasks (bounded by
  the batch limit), then the process exits with code 0. Exit code 2 means invalid
  settings; the message names the setting, never its value.
* **Tenant isolation.** A pass covers every tenant. Each task is recovered in its own
  transaction, with audit events in its own tenant. A valid lease is never touched.
* **Sanitized logs.** One line per pass with counts only, at INFO when something changed
  and DEBUG otherwise:
  * health: evaluated, changed, skipped;
  * recovery: batches, recovered, released, retry_scheduled, exhausted, cancelled,
    skipped, failed.

  There are no tenant, task or agent identifiers, names, or exception messages.

Run one scheduler process per environment, or more for availability (the advisory
lock keeps them from overlapping). Supervise it like any service (systemd, a container
with a restart policy, a Kubernetes Deployment). `--once` from cron remains an
alternative.

## Task status updates

`POST /api/v1/agent/tasks/{id}/status`

```json
{"status": "completed"}
{"status": "failed", "failure_category": "timeout", "failure_code": "57014"}
```

* Only `completed` and `failed`, and only from `running`, by the agent holding the task.
* The **scan must still be running**. After a scan is cancelled its running tasks are
  cancelled with it (Day 10), and any late report gets `409`. Since Day 13 `fail_task`
  enforces this too, like `complete_task` already did.
* `failure_category` is the predefined `FailureCategory` enum. `failure_code` is
  optional and short (`[A-Za-z0-9_.:-]{1,64}`). No message or other free text is
  accepted; unknown fields give `422`, and the rejected value is never echoed back.
* Repeating the same report is a no-op (`changed: false`).

## Audit events

| Event | Actor | When | Metadata |
| ----- | ----- | ---- | -------- |
| `agent.checked_in` | `agent:<id>` | every check-in | registration and operational status |
| `agent.heartbeat` | `agent:<id>` | at most once per 15 min per agent | registration and operational status |
| `task.claimed`, `task.started`, `task.completed`, `task.failed`, `task.released` | `agent:<id>` | each change | existing Day 9 task metadata (ids, statuses, attempts, category/code) |
| `task.assigned` | `user:<sub>` | operator reservation | agent id, previous agent id |
| `task.lease_extended` | `agent:<id>` | each lease extension that moves the lease | agent id, new `lease_expires_at`, `lease_seconds` |
| `agent.health_changed` | `agent:<id>` (check-in/heartbeat) or `system:agent-health` | each stored health change | `from_health`, `health`, `reason` |
| `task.recovered` | `system:lease-recovery` | each recovered task | `recovery_reason`, `outcome`, `previous_agent_id`, `from_status`, old `lease_expires_at` |
| `task.recovery_exhausted` | `system:lease-recovery` | recovery found no attempts left | same as `task.recovered` |
| `scan.started` | `user:<sub>` | operator scan start | existing Day 8 metadata |

* Each audit row is written in the **same transaction** as the change. If the audit
  insert fails, nothing is committed: check-in, `last_seen_at` and task changes are all
  rolled back.
* Audit rows never contain tokens, certificates, private keys, task parameter values or
  raw PII.

## Known limitations

* **mTLS infrastructure** (agent CA, proxy, network isolation) is a deployment
  dependency (see above). The Core trusts the proxy's chain verification and does not
  verify chains itself.
* **No agent-to-data-source binding.** Any active agent of a tenant may claim
  unassigned tasks of that tenant, which is the existing assignment model. Use
  reservations to pin work to an agent.
* **Recovery is only as prompt as its schedule.** The scheduler (Day 16) must be
  deployed and supervised as its own process (`--loop`). It is not started by the API.
  Recovery lags lease expiry by up to one `MAINTENANCE_INTERVAL_SECONDS`.
* **Scheduler limits.**
  * The scheduler has no health endpoint, metrics or alerting; watch its logs.
  * The advisory lock is PostgreSQL-only. Other databases get the in-process lock only
    (the Core supports PostgreSQL).
  * A pass blocked on the database waits for the connection and lock timeouts; there is
    no separate pass deadline.
* **Pending reservations are not recovered.** A pending task *reserved* for an agent
  that was later revoked stays reserved until an operator reassigns or cancels it (only
  claimed and running tasks hold leases).
* **A running task whose lease expired cannot be released by its agent** (the state
  machine allows release only from `claimed`). It waits for the next recovery pass.
* **Service clocks.** Leases and health use the Core's clock. Core nodes must keep their
  clocks synchronised (NTP); skew shortens or lengthens leases by the same amount.
* **No push.** Agents poll; there is no queue or notification channel.
* **Heartbeat interval is advisory** (`AGENT_HEARTBEAT_INTERVAL_SECONDS`, 30 s). The
  Core does not reject early or frequent heartbeats; rate limiting belongs at the proxy.
* **No rate limiting** of agent endpoints; this belongs at the proxy.
* **No result ingestion.** `completed` records the outcome only; findings upload comes
  later. Discovery results stay on the agent (see the runtime limitations below).

## Scanner Agent runtime (Day 15)

The runtime is the process that runs inside the client's environment. It pulls tasks
from the Core over mutual TLS and executes them with a **closed set of handlers**. It
keeps their leases alive and reports outcomes as safe codes only. It never imports Core
code (`backend`), and the Core never sends it connection details or credentials.

Code (`agent/runtime/`):

| Module | Role |
| ------ | ---- |
| `config.py` | `AgentRuntimeConfig` from `DPDPA_AGENT_*` variables, strictly validated |
| `transport.py` | stdlib `http.client` over TLS 1.2+ with a client certificate (mTLS) |
| `core_client.py` | typed client for `/api/v1/agent`; status codes become typed errors |
| `engine.py` | `AgentRuntime`: check-in, heartbeats, claim, start, execute, report |
| `lease.py` | `LeaseKeeper`: conservative lease renewal and ownership tracking |
| `handlers.py` | `TaskHandler` protocol, `TaskHandlerRegistry`, cancellation token |
| `discover.py` | `DiscoverAssetsHandler` on the existing connector registry |
| `credentials.py` | `SourceMaterialProvider` (fail-closed) and the local provider |
| `errors.py` | `TaskFailure`, failure categories (mirroring the Core), safe codes |
| `bootstrap.py`, `__main__.py` | assembly and `python -m agent.runtime` |

### Configuration

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `DPDPA_AGENT_CORE_URL` | required | `https://` base URL of the Core (no credentials, query or fragment) |
| `DPDPA_AGENT_CLIENT_CERT` | required | agent certificate (PEM), registered in the Core |
| `DPDPA_AGENT_CLIENT_KEY` | required | its private key (PEM); stays on the agent host |
| `DPDPA_AGENT_CA_BUNDLE` | required | CA bundle that verifies the Core's server certificate |
| `DPDPA_AGENT_SOURCES_FILE` | none | local sources file (below); without it every task fails closed |
| `DPDPA_AGENT_POLL_SECONDS` | 10 | idle poll interval (1–300) |
| `DPDPA_AGENT_REQUEST_TIMEOUT_SECONDS` | 15 | per-request timeout (1–120) |
| `DPDPA_AGENT_LEASE_SECONDS` | 300 | lease duration requested on renewal (60–3600) |
| `DPDPA_AGENT_SHUTDOWN_GRACE_SECONDS` | 30 | how long a running task may finish after a stop signal (0–300) |
| `DPDPA_AGENT_MAX_ASSETS` | 10000 | discovery bound per task (1–100000) |
| `DPDPA_AGENT_STATE_DIR` | per-user | existing S3 snapshot store location (Day 6) |

Configuration errors name the setting, never its value. Files are checked at start-up.

### Transport and mTLS

* TLS 1.2 or newer, `CERT_REQUIRED` and hostname verification. Verification can't be
  turned off.
* The client certificate and key are loaded once into an `ssl.SSLContext`.
* No redirects are followed (a 3xx is a rejected request), and response bodies are
  capped at 1 MiB.
* Network and TLS failures keep only the exception class name.
* The agent sends no agent id or tenant id. Its identity is its certificate, verified
  at the proxy (see [mTLS infrastructure requirements](#mtls-infrastructure-requirements)).

### Lifecycle

```
check-in ─► heartbeat thread ─► loop:
   claim-next(task_types = registered handlers)
     └─ none ─► wait poll interval
     └─ task ─► handler known? ──no──► release
                stopping?      ──yes─► release
                start ─► 401: stop · 5xx/network: try release, abandon · 4xx: release
                lease confirmed (one synchronous extension) ──no──► abandon
                execute in a worker thread while the lease keeper renews
                   lease lost / shutdown grace exceeded ─► abandon (no report)
                report completed | failed(category, code), only while the lease is held
```

Runtime rules, each enforced in `engine.py` and covered by tests:

* **No execution without a confirmed claim, start and lease.** If the start can't be
  confirmed (the Core was unreachable), the task is released if possible and never
  executed.
* **No duplicate execution.** Claims are atomic in the Core (`SKIP LOCKED`). A runtime
  processes one task at a time, and a task is executed only by the agent whose start the
  Core accepted.
* **No execution after losing the lease.** The keeper cancels the task's token, the
  handler stops at its next safe point, and nothing is reported.
* **Inactive or revoked agents stop.** Any 401 (check-in, heartbeat, claim, start,
  lease or report) stops the runtime. A running task is abandoned and the Core's
  recovery takes it back.
* **Scan cancellation stops execution.** Cancelling the scan cancels its tasks. The next
  lease extension is refused (409) and the task is abandoned without a report.
* **No false success.** A task counts as completed only when the Core accepts the
  report. Otherwise the result is `unreported`. Transient errors are retried up to 3
  times, each time only while the lease is still held.
* **No dynamic code.** Handlers are registered in code (`bootstrap.build_handlers`).
  Task parameters are data validated against an allow-list. There is no `eval`/`exec`,
  shell, `subprocess` or pickle; a test scans the package for these.

### Lease renewal

`LeaseKeeper` sends one extension before execution and then one every third of the
lease, on a background thread. Its local deadline is the *time the request was sent*
plus the requested duration. That is never later than the Core's own expiry, so clock
differences between agent and Core don't matter.

| Renewal answer | Effect |
| -------------- | ------ |
| 200 | deadline moves forward |
| 401 | lost; the runtime stops |
| 404 / 409 (`task_lease_expired`, `invalid_task_transition`, recovered, cancelled) | lost; task abandoned |
| other 4xx | lost (`extension_rejected`) |
| 5xx / network | retried every second; ownership lasts only until the local deadline minus a margin of `min(30 s, lease/10)` |

A network outage never results in assumed ownership. Before reporting, the runtime
checks the lease again.

### Handlers and `discover_assets`

The only registered handler is `DiscoverAssetsHandler`. It reuses the existing
connector registry (`agent.connectors.build_default_registry`: PostgreSQL, MySQL, S3).
No new connectors were added.

* **Parameters:** only `schemas` and `incremental` are accepted. Anything else fails
  with `configuration` / `invalid_parameters`.
* **Databases:** read-only `list_assets`, bounded by `DPDPA_AGENT_MAX_ASSETS`.
  * The engine uses `NullPool`, a 10 s connect timeout and, for MySQL, a 60 s read
    timeout. It is disposed after every task.
  * Requested schemas must lie within the source's local `schemas` allow-list, else
    `authorization` / `schema_not_allowed`.
* **S3:** read-only listing.
  * With `incremental` and a state directory, new/changed/unchanged/removed counts come
    from the existing snapshot store (read-only `plan`).
  * Snapshots are not saved by the runtime, and object contents are never read.
* **Output:** asset id, kind, container, size, ETag and last-modified only. No rows, no
  object contents, no credentials. The Core receives only the status. The full result
  stays in the agent process (`AgentRuntime.last_outcome`), and only counts are logged.

### Source material (credentials)

A task names only its `source_id` and `source_type`. The agent resolves connection
details locally through a `SourceMaterialProvider`. Resolution happens once per task,
after the start is confirmed. Values are held in memory only and are excluded from
`repr` and from messages.

* `UnconfiguredSourceMaterialProvider` (no sources file) fails every task with
  `configuration` / `credentials_not_configured`.
* `LocalSourceMaterialProvider` reads a JSON file of **non-secret** settings per source
  UUID:
  * database passwords come from environment variables named in the file, restricted
    to `DPDPA_SRC_*`;
  * S3 uses the standard AWS chain, optionally with a named profile;
  * inline secrets (`password`, `url`, `dsn`, keys, tokens) are rejected.

```json
{"sources": {
  "1f4b2c6d-8e9a-4b3c-9d7e-5a6b7c8d9e0f": {
    "type": "postgresql", "host": "db.internal", "port": 5432, "database": "crm",
    "username": "dpdpa_reader", "password_env": "DPDPA_SRC_CRM_PASSWORD",
    "schemas": ["public"], "sslmode": "verify-full"},
  "7a1c9e2b-3d4f-4a5b-8c6d-0e1f2a3b4c5d": {
    "type": "s3", "bucket": "acme-exports", "prefix": "hr/", "region": "ap-south-1",
    "profile": "dpdpa-readonly"}}}
```

**Vault contract** (for a future `VaultSourceMaterialProvider`; no vault client is
included and no vault API is assumed):
* implement `resolve(source_id, source_type)` and return `DatabaseMaterial` or
  `S3Material`, keyed by the source UUID. The Core's `data_sources.vault_ref` names the
  secret's location *inside the client environment*;
* on any failure raise `CredentialUnavailableError` with one of `not_configured`,
  `unknown_source`, `type_mismatch`, `invalid_definition` or `secret_missing`;
* never put secret values or vault paths in messages, and never cache secrets beyond
  one task.

### Failure reporting

Failures are reported as `(failure_category, failure_code)` only. The category is one
of the Core's `FailureCategory` values; anything else is sent as `internal`. Codes match
`[A-Za-z0-9_.:-]{1,64}`, otherwise they are dropped. Exception messages are never sent.

| Situation | Category / code |
| --------- | --------------- |
| unknown parameter | `configuration` / `invalid_parameters` |
| source type without a connector | `unsupported_operation` / `unsupported_source_type` |
| source material unavailable | `configuration` / `credentials_<reason>` |
| schema outside the local allow-list | `authorization` / `schema_not_allowed` |
| connector error | the connector's category (`connection`, `authentication`, `authorization`, `not_found`, `timeout`, ...) / its cause code |
| unexpected handler exception | `agent_error` / `handler_error` (only the class name is logged) |

### Running

```bash
export DPDPA_AGENT_CORE_URL=https://core.example.internal
export DPDPA_AGENT_CLIENT_CERT=/etc/dpdpa-agent/agent.crt
export DPDPA_AGENT_CLIENT_KEY=/etc/dpdpa-agent/agent.key
export DPDPA_AGENT_CA_BUNDLE=/etc/dpdpa-agent/core-ca.pem
export DPDPA_AGENT_SOURCES_FILE=/etc/dpdpa-agent/sources.json
export DPDPA_SRC_CRM_PASSWORD=...   # from the host's secret store, not a file
uv run python -m agent.runtime          # until SIGINT/SIGTERM
uv run python -m agent.runtime --once   # one claim attempt, then exit (cron, testing)
```

Exit codes: `0` normal, `2` configuration error, `3` rejected by the Core (401). On
SIGINT/SIGTERM no new task is claimed. A running task gets the grace period; after
that it is abandoned and recovery takes it back.

### Tests

* `tests/unit/test_agent_runtime.py`: lifecycle, lease keeper, Core error mapping,
  reporting, shutdown, credentials, config, handlers and S3 discovery (botocore
  Stubber). Runs against an in-memory fake Core.
* `tests/unit/test_agent_runtime_tls.py`: real local TLS server with a throwaway CA.
  Covers mutual auth, an untrusted CA, hostname mismatch, a missing client certificate,
  no redirects and the response cap.
* `tests/integration/test_agent_runtime_postgres.py`: the real Core app and PostgreSQL.
  * Full lifecycle with discovery of a synthetic schema, and sanitized failures.
  * Two agents racing for one task.
  * Revocation before and during execution, scan cancellation, lease expiry and
    recovery by another agent, and shutdown.
  * MySQL discovery when `TEST_MYSQL_URL` is set.

### Runtime limitations

* **Results are agent-local.** There is no result-ingestion API. The Core records only
  `completed` / `failed`, and the runtime never claims central persistence. Discovered
  assets do not become `data_assets` rows yet.
* **One task at a time** per runtime process. Run more processes (each with its own
  certificate) for parallelism.
* **No vault integration.** Only the local sources file and environment secrets exist.
  A vault provider must implement the contract above.
* **S3 incremental snapshots are not saved** by the runtime (counts only). Saving them
  belongs with result ingestion, so a failed task cannot advance the baseline.
* **No live S3 test.** S3 discovery is tested with the botocore Stubber; the repo has no
  MinIO or AWS test account.
* **No agent installer or service unit.** Packaging and process supervision (systemd,
  Windows service) are deployment work.
* **An abandoned worker thread** finishes its current connector call (bounded by the
  timeouts) before it notices cancellation. Its result is discarded.
