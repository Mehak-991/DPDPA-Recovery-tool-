# Agent registry and identity (Day 12)

The Central Discovery Core keeps a registry of the **Scanner Agents** that are allowed
to talk to it. Each agent is identified by its **X.509 client certificate**, which is
used for mutual TLS (architecture requirement). Day 12 provides:

* the `agents` table and its migration;
* `AgentRegistryService`, which lets human operators register, approve, activate,
  deactivate and revoke agents;
* `AgentAuthenticator`, which maps a TLS-verified client certificate to an active agent
  and its tenant;
* OIDC-protected admin endpoints under `/api/v1/agents` (see [api.md](api.md#agents)).

**Not included on Day 12:** any agent-facing endpoint. Day 13 adds them (check-in,
heartbeat and task operations; see [agents.md](agents.md)). Workers, queues, scanner
execution and installation packages remain later stages. Nothing in this package
talks to an agent.

Code: `backend/agent_registry/` (`certificates.py`, `state_machine.py`, `service.py`,
`authentication.py`, `errors.py`), `backend/store/models/agent.py`,
`backend/api/v1/agents.py`, migration `82cfbcd04bad`.

## Data model (`agents`)

| Column | Notes |
| ------ | ----- |
| `id` | UUID primary key |
| `tenant_id` | FK `tenants` (`ON DELETE CASCADE`), indexed |
| `name`, `description` | Name is unique per tenant: 1–100 characters of `[A-Za-z0-9 ._-]`. Description is at most 500 printable characters |
| `registration_status` | `pending` / `approved` / `revoked` |
| `operational_status` | `inactive` / `active` |
| `cert_fingerprint_sha256` | SHA-256 of the DER certificate, 64 lowercase hex characters, **globally unique** |
| `cert_serial`, `cert_not_before`, `cert_not_after` | Public certificate facts |
| `registered_by`/`registered_at`, `approved_by`/`approved_at` | Human actors (`user:<sub>`) |
| `activated_at`, `deactivated_at`, `revoked_at`, `revocation_reason`, `last_seen_at` | Lifecycle timestamps. The reason is one of `key_compromise`, `decommissioned`, `superseded`, `administrative` |
| `health_status`, `health_changed_at` | Day 14: last evaluated operational health (`active` / `inactive` / `unreachable`, default `unreachable`) and when it last changed. An observation, not a lifecycle decision; see [agents.md](agents.md#agent-health-day-14) |
| `created_at`, `updated_at` | Standard timestamps |

**Database constraints:**
* fingerprint and serial format;
* `not_after > not_before`;
* `active` requires `approved`;
* `approved` requires approval information;
* `revoked` requires `inactive` plus a revocation time and reason, and non-revoked rows
  have neither;
* unique fingerprint, and unique `(tenant_id, name)`;
* index on `(tenant_id, registration_status)`.

**What is never stored:** private keys, PEM bodies, passwords or tokens. Only the
fingerprint, serial and validity window of the *public* certificate are kept.

## Lifecycle

```
            approve (four-eyes)          activate
 pending/inactive ───────────► approved/inactive ◄──────► approved/active
        │                             │            deactivate      │
        └──────────── revoke ─────────┴────────────────────────────┘
                                      ▼
                             revoked/inactive  (terminal)
```

* **register** creates `pending`/`inactive`. Requires `agents:write`.
* **approve** moves `pending` to `approved`. Requires `agents:approve`, and the approver
  must be a different user from the registrant (**four-eyes**, `403
  four_eyes_required`).
* **activate** moves `approved/inactive` to `approved/active`. Requires
  `agents:approve`, and the certificate must be within its validity window
  (`409 agent_certificate_expired` otherwise).
* **deactivate** moves `approved/active` to `approved/inactive`. Requires
  `agents:write`. The agent can be activated again.
* **revoke** moves any state to `revoked/inactive`. Requires `agents:approve` and a
  predefined reason. Revocation is **permanent**: a revoked agent cannot authenticate,
  and its certificate can never be registered again, in any tenant.
* **Repeats are idempotent.** Repeating an operation that already took effect returns
  `changed: false` and writes nothing. Other transitions give `409
  invalid_agent_transition`, or `409 agent_revoked` on a revoked agent.

**Guarantees:**
* Every operation runs in one transaction with a row lock (`SELECT … FOR UPDATE`) and a
  PostgreSQL `lock_timeout`.
* Concurrent registrations of the same certificate produce exactly one agent: the
  unique constraint decides, and the others get `409 agent_identity_conflict`.
* Concurrent lifecycle calls are serialised.

## Audit

Every state change writes an `audit_log` row **in the same transaction**: if the audit
insert fails, the change is rolled back. The events are `agent.registered`,
`agent.approved`, `agent.activated`, `agent.deactivated` and `agent.revoked`.

* `actor`: `user:<sub>` of the human operator.
* `resource_type`: `agent`; `resource_id`: the agent id.
* `metadata`: new and previous statuses, plus the revocation reason (an enumerated
  value). Registration also records the public fingerprint and `cert_not_after`.
* Names, descriptions, certificates and tokens are **not** audited.

Authentication does not write audit rows (that would mean one row per request). It
updates `last_seen_at` at most once per 60 seconds.

## Agent authentication (mutual TLS contract)

Human and agent authentication are **completely separate**:

| | Humans (console/API) | Scanner Agents |
| - | ------------------- | -------------- |
| Credential | OIDC/JWT bearer token | X.509 client certificate (mTLS) |
| Code | `backend/api/auth.py` | `backend/agent_registry/authentication.py` |
| Principal | `Principal` (`user:<sub>`) | `AgentPrincipal` (`agent:<id>`) |

`AgentAuthenticator.authenticate(verified_client_certificate_der)` works as follows:

1. It parses the DER certificate that the TLS layer **already verified**.
2. It rejects the certificate if it is not valid now (`certificate_not_valid_now`).
3. It looks up the agent by SHA-256 fingerprint (`unknown_agent`).
4. It checks that the serial and `not_after` match the registry
   (`certificate_mismatch`, a guard against tampering).
5. It requires `approved` + `active` (`revoked`, `not_approved`, `inactive`).
6. It returns `AgentPrincipal(agent_id, tenant_id, fingerprint)`. The tenant comes from
   the registry; `require_tenant()` rejects any other tenant (`wrong_tenant`).
7. It updates `last_seen_at` with a conditional update. If the agent was deactivated or
   revoked in the meantime, the update matches nothing and authentication fails.

Failures raise `AgentAuthenticationError` with an `AgentAuthFailure` reason for
server-side logging. The message is always "Agent authentication failed".

**The agent id and tenant are never taken from a request body, query or header** chosen
by the agent. They come only from the verified certificate and the registry.

### Infrastructure dependency (not in this repository yet)

The certificate chain is verified by a **TLS terminator**, not by Python code. Before
any agent-facing endpoint is added, the deployment must provide:

1. **An internal agent CA** that issues agent client certificates (EKU `clientAuth`).
   Keys are generated on the agent host, and only the public certificate is registered.
   This repository generates no production keys or certificates.
2. **A mutual-TLS listener** (reverse proxy such as nginx/Envoy, or the Core's own TLS
   listener). It must:
   * require a client certificate;
   * verify the chain against the agent CA only (not public CAs);
   * check validity, plus CRL/OCSP where available.
3. **A trusted hand-off** of the verified certificate's DER bytes to the Core. If a
   proxy forwards them in a header:
   * the Core must be reachable **only** through that proxy;
   * the proxy must strip any client-supplied copy of the header.

Day 13 adds the HTTP entry point. It accepts the certificate header only from
configured trusted proxy addresses and fails closed when none are configured (see
[agents.md](agents.md#mtls-infrastructure-requirements)).

### Registration certificate checks

`parse_agent_certificate` accepts exactly one PEM certificate of at most 16 KiB. It
rejects:
* any input containing private key material;
* CA certificates;
* RSA keys under 2048 bits, and EC curves other than P-256/384/521 (Ed25519 and Ed448
  are allowed);
* an EKU without `clientAuth`;
* certificates that are not currently valid.

Error messages never echo the input.

## Known limitations

* **`assign_task` linking (resolved on Day 13).** The operator assign endpoint now
  requires an approved, non-revoked agent of the caller's tenant. The service-level
  `ScanTaskService.assign_task` stays generic (see [agents.md](agents.md)).
* **No certificate rotation flow.** To rotate, register the new certificate as a new
  agent and revoke the old one with `superseded`.
* **No CRL/OCSP in the Core.** Revocation of a CA-issued certificate must be enforced at
  the TLS terminator; registry revocation is enforced by the Core.
* **Identity-provider role mapping** for `agents:*` scopes is deployment
  configuration.
* **No agent-facing endpoints, heartbeats or monitoring yet**, by design.
