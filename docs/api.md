# Core REST API v1: scans, tasks and agents

Day 11 exposes scan and task management over HTTP under `/api/v1`. The routes are thin
wrappers around the existing orchestrator services and the Day 10
`ScanTaskCoordinator`: they hold no business logic and never access repositories
directly.

The interactive OpenAPI docs are served at `/docs`, and the schema at `/openapi.json`,
except in production (`APP_ENV=production`), where both answer 404.

`GET /health` and `GET /ready` report on the database and need no authentication
([production-configuration.md](production-configuration.md#health-and-readiness)). Since
Day 19, `/health` answers `503` when the database is unreachable.

Day 12 adds the **agent administration** endpoints (`/api/v1/agents`, see
[Agents](#agents) and [agent-registry.md](agent-registry.md)). They are for human
operators and use the same OIDC/JWT authentication.

Day 14 adds `POST /api/v1/agent/tasks/{task_id}/lease` (lease extension), the
`lease_expires_at` field on task responses, live `health`/`health_reason` on agent
responses, and the `409 task_lease_expired` error ([agents.md](agents.md#task-leases-day-14)).

Day 13 adds the **agent communication** endpoints under `/api/v1/agent` (check-in,
heartbeat, task retrieval, claiming, start, release and status reports), called by
Scanner Agents with mutual-TLS client certificates, not bearer tokens. They are
documented in [agents.md](agents.md), together with the trusted-proxy contract. Day 13
also adds `POST /api/v1/scans/{scan_id}/start`, and the assign endpoint now requires a
registered agent.

**Not included:** workers, queues, scheduling, scanner execution, result ingestion and
UI. These are later roadmap stages.

Code: `backend/api/auth.py`, `backend/api/errors.py`, `backend/api/v1/routes.py` and
`backend/api/v1/schemas.py`.

## Authentication and tenant isolation

Before Day 11 the project had no authentication. The approved design is **OIDC / JWT
bearer tokens issued by an external identity provider** (Keycloak, Azure AD, Auth0 and
so on). The Core only *verifies* tokens; it never issues them or stores credentials.

| Setting (env) | Meaning |
| ------------- | ------- |
| `AUTH_ISSUER` | Expected `iss` (required; `https://` in production) |
| `AUTH_AUDIENCE` | Expected `aud` (required) |
| `AUTH_JWKS_URL` | Provider's JWKS endpoint (keys cached for 5 minutes; `https://` in production), **or** |
| `AUTH_PUBLIC_KEY` | One PEM public key |
| `AUTH_ALGORITHMS` | Default `["RS256"]`; only asymmetric algorithms are allowed |
| `AUTH_TENANT_CLAIM` | Claim holding the tenant UUID (default `tenant_id`) |
| `AUTH_LEEWAY_SECONDS` | Clock-skew tolerance (default 30) |

**Verification.** Every request must send `Authorization: Bearer <JWT>`.
* The signature is checked against the provider's key. `none` and `HS*` tokens are
  always rejected, which also blocks algorithm-confusion attacks.
* `iss`, `aud`, `exp`, `iat` and `sub` are required.
* `sub` must be 1–200 characters of `[A-Za-z0-9_.:@+-]`; it becomes the audit actor
  `user:<sub>`.

**Tenant.** The tenant comes **only** from the signed tenant claim. The API accepts no
tenant id in paths, queries or bodies (a `tenant_id` body field is rejected with `422`).
The tenant must exist in `tenants`, otherwise `403 tenant_not_provisioned`.

**Scopes.** Scopes come from `scope` (space-separated) or `scp`:

| Scope | Endpoints |
| ----- | --------- |
| `scans:read` | list and get scans |
| `scans:write` | create and cancel scans |
| `tasks:read` | list and get tasks |
| `tasks:write` | assign and cancel tasks |
| `agents:read` | list and get agents |
| `agents:write` | register and deactivate agents |
| `agents:approve` | approve, activate and revoke agents (approver ≠ registrant) |
| `assets:read` | list a data source's assets (Day 20) |

**Fail closed.** If the auth settings are missing:
* requests without a token get `401`;
* requests with a token get `503 authentication_not_configured`.

There is no development bypass. Bad tokens are rejected before the database is touched.

**IDOR and isolation.** Every service query filters by the token's tenant. Another
tenant's scan or task is reported as `404`, exactly like a missing one. A data source
that is missing and one that belongs to another tenant both give the same
`400 invalid_data_source`.

## Endpoints

| Method and path | Scope | Success | Errors |
| --------------- | ----- | ------- | ------ |
| `POST /api/v1/scans` | `scans:write` | `201` + `Location` | 400, 401, 403, 422, 503 |
| `GET /api/v1/scans` | `scans:read` | `200` page | 401, 403, 422, 503 |
| `GET /api/v1/scans/{scan_id}` | `scans:read` | `200` | 401, 403, 404, 422, 503 |
| `POST /api/v1/scans/{scan_id}/start` | `scans:write` | `200` | 401, 403, 404, 409, 422, 503 |
| `POST /api/v1/scans/{scan_id}/cancel` | `scans:write` | `200` | 401, 403, 404, 409, 422, 503 |
| `GET /api/v1/scans/{scan_id}/tasks` | `tasks:read` | `200` page | 401, 403, 404, 422, 503 |
| `GET /api/v1/tasks/{task_id}` | `tasks:read` | `200` | 401, 403, 404, 422, 503 |
| `POST /api/v1/tasks/{task_id}/assign` | `tasks:write` | `200` | 400, 401, 403, 404, 409, 422, 503 |
| `POST /api/v1/tasks/{task_id}/cancel` | `tasks:write` | `200` | 401, 403, 404, 409, 422, 503 |
| `POST /api/v1/agents` | `agents:write` | `201` + `Location` | 400, 401, 403, 409, 422, 503 |
| `GET /api/v1/agents` | `agents:read` | `200` page | 401, 403, 422, 503 |
| `GET /api/v1/agents/{agent_id}` | `agents:read` | `200` | 401, 403, 404, 422, 503 |
| `POST /api/v1/agents/{agent_id}/approve` | `agents:approve` | `200` | 401, 403, 404, 409, 422, 503 |
| `POST /api/v1/agents/{agent_id}/activate` | `agents:approve` | `200` | 401, 403, 404, 409, 422, 503 |
| `POST /api/v1/agents/{agent_id}/deactivate` | `agents:write` | `200` | 401, 403, 404, 409, 422, 503 |
| `POST /api/v1/agents/{agent_id}/revoke` | `agents:approve` | `200` | 401, 403, 404, 409, 422, 503 |
| `GET /api/v1/data-sources/{source_id}/assets` | `assets:read` | `200` page | 401, 403, 404, 422, 503 |

The assets endpoint is described in
[asset-inventory.md](asset-inventory.md#reading-the-inventory). Every endpoint refuses a body
over 1 MiB with `413`.

### Create a scan

Uses `ScanTaskCoordinator.create_scan`: the scan, its initial `discover_assets` task and
their audit events are written in one transaction. "Scan configuration" is the data
source only, because the scan service accepts no other options yet. Unknown fields are
rejected.

```http
POST /api/v1/scans
Authorization: Bearer eyJ...
Content-Type: application/json

{"source_id": "1f4b2c6d-8e9a-4b3c-9d7e-5a6b7c8d9e0f"}
```
```http
HTTP/1.1 201 Created
Location: /api/v1/scans/7d0c4a3e-5b8f-4f8e-9a51-2f6d1c9b0e11

{
  "scan": {
    "id": "7d0c4a3e-5b8f-4f8e-9a51-2f6d1c9b0e11",
    "source_id": "1f4b2c6d-8e9a-4b3c-9d7e-5a6b7c8d9e0f",
    "source_type": "postgresql",
    "status": "pending",
    "created_at": "2026-12-16T09:00:00Z",
    "started_at": null,
    "completed_at": null,
    "failure_category": null,
    "is_terminal": false
  },
  "task_ids": ["c3a9e2f1-6b4d-4e8a-8f2c-1d0e9b7a6c55"]
}
```

**One open scan per source** (Day 25): while a scan of the source is `pending` or `running`, the
answer is `409` with the code `source_scan_in_progress`. Wait for that scan or cancel it.

### List scans

`GET /api/v1/scans?status=pending&status=running&source_id=<uuid>&limit=20&offset=0`

* **Order:** newest first (`created_at` desc, then `id` desc), so it is stable.
* **Filters:** `status` can be repeated (values: `pending`, `running`, `completed`,
  `failed`, `cancelled`); `source_id` takes one id.
* **Pagination:** `limit` 1–100 (default 50), `offset` 0–10000. Out-of-range values give
  `422`.

```json
{"total": 37, "limit": 20, "offset": 0, "items": [{ "id": "…", "status": "running", "…": "…" }]}
```

### Start a scan

`POST /api/v1/scans/{scan_id}/start` moves a scan from `pending` to `running`. It uses
`ScanTaskCoordinator.start_scan`, so the initial tasks are guaranteed to exist in the
same transaction. Agents can start and complete tasks only of a running scan. Starting
again gives `409 scan_already_running`; a finished scan gives `409`.

```json
{"scan": {"id": "…", "status": "running", "…": "…"}, "created_task_ids": []}
```

### Cancel a scan

Uses `ScanTaskCoordinator.cancel_scan` (Day 10 rules):
* pending, claimed and running tasks are cancelled in the same transaction;
* completed, failed and cancelled tasks are untouched;
* repeating the call returns `changed: false`;
* a completed or failed scan gives `409`.

```json
{"scan": {"id": "…", "status": "cancelled", "…": "…"}, "changed": true,
 "cancelled_task_ids": ["c3a9e2f1-6b4d-4e8a-8f2c-1d0e9b7a6c55"]}
```

### Tasks

`GET /api/v1/scans/{scan_id}/tasks?status=pending&task_type=sample_data&limit=50&offset=0`
returns tasks highest priority first (then `created_at`, `id`). `status` and `task_type`
can be repeated.

A task response contains ids, enums, counts and timezone-aware timestamps. **Parameter
values are never returned**, only `parameter_keys`, because values such as table names
can be sensitive.

```json
{
  "id": "c3a9e2f1-6b4d-4e8a-8f2c-1d0e9b7a6c55",
  "scan_id": "7d0c4a3e-5b8f-4f8e-9a51-2f6d1c9b0e11",
  "task_type": "sample_data",
  "status": "pending",
  "priority": 80,
  "assigned_agent_id": "agent-mumbai-01",
  "attempt_count": 0,
  "max_attempts": 3,
  "retry_eligible": false,
  "created_at": "2026-12-16T09:30:00Z",
  "updated_at": "2026-12-16T09:31:00Z",
  "claimed_at": null, "started_at": null, "completed_at": null, "next_retry_at": null,
  "failure_category": null,
  "failure_code": null,
  "parameter_keys": ["asset_refs", "max_rows"]
}
```

**Assign** (`{"agent_id": "5b7e2f90-3c1d-4a8e-b6f4-9d2c0e1a7b33"}`) reserves a
**pending** task for one agent, using the existing `assign_task` rules:
* repeating it for the same agent returns `changed: false`;
* other states give `409`;
* since Day 13, `agent_id` must be the UUID of an **approved, non-revoked agent of the
  caller's tenant**. A non-UUID gives `422`; an unknown, pending, revoked or other
  tenant's agent gives `400 agent_not_assignable`.

The agent is not contacted; it sees the reservation through `GET /api/v1/agent/tasks`.

**Cancel** works on pending, claimed and running tasks. A repeat returns
`changed: false`; completed or failed tasks give `409`.

Both actions return `{"task": {…}, "changed": true|false}`.

### Agents

Administration of the Scanner Agent registry (lifecycle and security model in
[agent-registry.md](agent-registry.md)). These endpoints are **not** used by agents, and
no agent-facing endpoint exists yet.

**Register.** Send the agent's **public** client certificate (one PEM block, at most
16 KiB). Input containing private key material is rejected with
`400 invalid_certificate`. The tenant comes from the token; a `tenant_id` or `agent_id`
body field gives `422`.

```http
POST /api/v1/agents
Authorization: Bearer eyJ...
Content-Type: application/json

{"name": "mumbai-dc-scanner-01", "description": "Scanner in the Mumbai data centre",
 "certificate_pem": "-----BEGIN CERTIFICATE-----\nMIIB…\n-----END CERTIFICATE-----\n"}
```
```http
HTTP/1.1 201 Created
Location: /api/v1/agents/5b7e2f90-3c1d-4a8e-b6f4-9d2c0e1a7b33

{"id": "5b7e2f90-…", "name": "mumbai-dc-scanner-01", "registration_status": "pending",
 "operational_status": "inactive", "cert_fingerprint_sha256": "3f2a…", "cert_serial": "4d2a91f0c3",
 "cert_not_before": "…", "cert_not_after": "…", "registered_at": "…", "approved_at": null, "…": "…"}
```

**Lifecycle actions** (`approve`, `activate`, `deactivate`, `revoke`) return
`{"agent": {…}, "changed": true|false}`. Repeating an action that already took effect
returns `changed: false`. `revoke` requires
`{"reason": "key_compromise" | "decommissioned" | "superseded" | "administrative"}`.

**List.** `GET /api/v1/agents?registration_status=pending&operational_status=active&limit=50&offset=0`
returns agents newest first. Both filters can be repeated.

**Agent-specific errors:**
* `409 agent_identity_conflict`: the certificate is already registered (any tenant,
  including revoked agents).
* `409 agent_name_conflict`: the name is already used in this tenant.
* `403 four_eyes_required`: the approver is the registrant.
* `409 invalid_agent_transition`, `409 agent_revoked` or `409 agent_certificate_expired`.
* `404 agent_not_found`: the agent is missing or belongs to another tenant.

## Errors

Every error has the same body and an `X-Request-ID` header:

```json
{"error": {"code": "scan_not_found", "message": "Scan 7d0c… not found",
           "request_id": "4f1c…", "details": null}}
```

| Status | `code` examples | When |
| ------ | --------------- | ---- |
| 400 | `invalid_data_source`, `invalid_scan_configuration`, `invalid_task_configuration`, `invalid_certificate`, `invalid_agent_input`, `agent_not_assignable` | domain validation |
| 401 | `unauthenticated`, `invalid_token`, `agent_unauthenticated` | missing, malformed, expired or untrusted token (`WWW-Authenticate: Bearer`); agent endpoints: any certificate authentication failure (one generic answer) |
| 403 | `insufficient_scope`, `tenant_not_provisioned`, `four_eyes_required` | authenticated but not allowed |
| 404 | `scan_not_found`, `task_not_found`, `agent_not_found`, `data_source_not_found`, `not_found` | missing, or another tenant's |
| 409 | `scan_already_completed`, `source_scan_in_progress`, `cancellation_not_permitted`, `invalid_task_transition`, … | lifecycle conflict (existing domain codes) |
| 413 | `payload_too_large` | request body over 1 MiB |
| 422 | `validation_error` | bad UUID, enum, bounds or body. `details` lists `loc`, `type` and `msg`; **the submitted value is never echoed** |
| 503 | `service_unavailable` (`Retry-After: 1`), `authentication_not_configured`, `authentication_unavailable`, `agent_authentication_not_configured` | database failure or lock timeout (nothing committed), auth unavailable |
| 500 | `internal_error` | unexpected error |

Responses never contain stack traces, SQL, driver messages, `cause_type`, tokens or
claims. Unexpected errors are logged server-side with the exception class name and
request id only.

## Transactions and audit

* **Transactions:** each request maps to one service or coordinator call, which is one
  transaction. A failure rolls back everything, including audit rows (tested through the
  API with a forced CHECK violation).
* **Audit:** audit events are unchanged, and their actor is now `user:<sub>`. Read
  endpoints write no audit events.

## Known limitations

* **Identity provider setup** (realms, scope mapping, a tenant claim mapper) is
  deployment configuration and is not part of this repository.
* **Token revocation** is not checked: access tokens should be short-lived.
* **Token subjects** containing characters outside `[A-Za-z0-9_.:@+-]` (for example
  `auth0|…`) are rejected. Configure the provider to emit a compatible `sub`.
* **Scan creation** accepts only `source_id` until the scan service supports
  configuration options.
* **Listing** reads the source type per scan (fine at 100 items per page). Offset
  pagination is capped at 10,000; keyset pagination can follow if needed.
* **No rate limiting.** It belongs at the gateway.
