# Scanner Agent communication (Day 13), health and task leases (Day 14)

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

**Not included (later stages):** scanner execution, database or S3 scanning, PII
classification, result ingestion, Celery/Redis dispatch, push notifications to agents,
monitoring dashboards and an agent installer.

Code:
* `backend/api/agent_auth.py`: the trusted-proxy mTLS boundary;
* `backend/api/v1/agent_channel.py`: routes and schemas;
* `backend/agent_gateway/service.py`: the gateway;
* `backend/agent_gateway/assignment.py`: operator assignment;
* `backend/agent_gateway/health.py`: health rule and health pass (Day 14);
* `backend/agent_gateway/recovery.py`: lease recovery (Day 14);
* `backend/agent_gateway/maintenance.py`: the schedulable maintenance pass (Day 14).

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
health pass, then one recovery pass (up to 100 tasks). It is the integration point for
any scheduler, and it starts no threads, workers or queues:

```bash
python -m backend.agent_gateway.maintenance --once      # e.g. every 30-60 s from cron
```

Passes may overlap safely (`SKIP LOCKED`) and repeat cheaply (nothing to change means
nothing is written). The CLI prints counts only. Run it at least as often as the lease
length divided by a small factor: recovery is only as prompt as the schedule.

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
* **Recovery is only as prompt as its schedule.** Nothing runs the maintenance pass
  automatically yet. A deployment must schedule
  `python -m backend.agent_gateway.maintenance --once`; there is no in-process worker.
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
  later.
