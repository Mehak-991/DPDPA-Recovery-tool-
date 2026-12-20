# Scanner Agent communication (Day 13)

Registered Scanner Agents talk to the Central Discovery Core through a small HTTP API
under `/api/v1/agent`. An agent can:
* check in and send heartbeats;
* list its tasks;
* claim (acknowledge) a task, confirm its start, release it;
* report completion or a safe failure.

The registry, agent lifecycle and certificate identities are described in
[agent-registry.md](agent-registry.md) (Day 12).

**Not included (later stages):** scanner execution, database or S3 scanning, PII
classification, result ingestion, Celery/Redis dispatch, push notifications to agents,
monitoring dashboards and an agent installer.

Code:
* `backend/api/agent_auth.py`: the trusted-proxy mTLS boundary;
* `backend/api/v1/agent_channel.py`: routes and schemas;
* `backend/agent_gateway/service.py`: the gateway;
* `backend/agent_gateway/assignment.py`: operator assignment.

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
* **No lease timeouts.** A task claimed or run by an agent that disappears, or that is
  deactivated or revoked, stays claimed or running until an operator cancels it.
  Automatic release belongs with later heartbeat monitoring.
* **No push.** Agents poll; there is no queue or notification channel.
* **Heartbeat interval is advisory** (30 s); liveness is not evaluated by the Core yet.
* **No rate limiting** of agent endpoints; this belongs at the proxy.
* **No result ingestion.** `completed` records the outcome only; findings upload comes
  later.
