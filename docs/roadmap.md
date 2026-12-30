# Roadmap: pending items

Items that belong to later development days. The order and day numbers follow the
Developer Guide; nothing here is implemented yet. Keep this list in sync with
[week1-demo-note.md](week1-demo-note.md).

## Evaluation corpus coverage (Developer Guide §9.1)

Status of the Day 5 seeded corpus (`agent/evaluation/corpus.py`, version `day5-v1`)
against the guide's corpus checklist:

| Guide item                               | Status      | Notes |
| ---------------------------------------- | ----------- | ----- |
| Aadhaar                                  | Covered     | valid (two formats), invalid Verhoeff, 12-digit look-alikes |
| PAN                                      | Covered     | valid, invalid holder-type structure, generic column name |
| Mobile                                   | Covered     | valid in five formats; only 6 look-alikes (thin) |
| Email                                    | Covered     | valid on reserved `example.*` domains, rule-breaking look-alikes |
| Card                                     | Covered     | 15/16/19-digit valid, invalid Luhn, timestamp/random look-alikes |
| Date of birth                            | **Pending** | no DOB detector exists yet |
| Invalid checksums                        | Covered     | Aadhaar, card, GSTIN (and GSTIN invalid state codes) |
| Look-alike identifiers                   | Covered     | order numbers, timestamps, random digits, email-like text |
| Under-18 records                         | **Pending** | needs DOB detection and age derivation first |
| Guardian fields                          | **Pending** | needs a guardian/parent field classifier (DPDPA s.9 children's data) |
| PostgreSQL                               | Covered     | seeded, sampled and evaluated in `discovery_test` |
| MySQL                                    | Covered     | seeded, sampled and evaluated in `sampler_test` |
| S3 objects                               | **Pending** | connector implemented (Day 6, [s3-connector.md](s3-connector.md)); synthetic S3 objects not yet part of the seeded evaluation corpus |
| Log files                                | **Pending** | no file/log connector or line-oriented extraction yet |
| Scanned PDFs                             | **Pending** | needs document extraction and OCR |

Also covered beyond the checklist: IFSC (positives only, so its false-positive behaviour
is untested) and GSTIN (current, legacy 25/28, bad checksum, bad state code).

## Pending work (later days)

* **Date of birth and minors.** A DOB detector (common Indian date formats, plausibility
  bounds), age derivation, under-18 flagging and guardian-field detection. Corpus
  additions: DOB columns, minors' rows linked to guardian fields, date look-alikes
  (transaction dates, expiry dates).
* **Unstructured and file sources.** The read-only S3 connector exists (Day 6). Still
  pending: a log-file connector, S3 objects in the seeded evaluation corpus, and a full
  S3 exposure assessment (bucket policy status, ACLs, account-level block). Incremental
  snapshots persist locally on the agent host; central persistence would need
  `data_assets` columns and approval. Corpus additions: synthetic objects and log lines.
* **Scanned documents.** PDF text extraction and OCR, plus synthetic scanned-PDF
  fixtures.
* **Corpus depth.** IFSC and mobile negatives, more generic-named and free-text fields
  per category, so that field-level metrics become meaningful.
* **Scoring.** Calibrate weights on a larger, independently authored corpus. Decide on
  the formula choice (see
  [confidence-scoring-and-evaluation.md](confidence-scoring-and-evaluation.md#formula-selection-weighted-vs-developer-guide)).
* **Persistence (needs approval).** A migration for `name_hint`, `context_hits`,
  occurrence counts and validation status on `findings`, if they are wanted for audit.
* **Connector architecture (Day 7, done).** Common contract, capability model and
  explicit registry for PostgreSQL, MySQL and S3 ([connector-architecture.md](connector-architecture.md)).
  Still pending for databases: streaming, incremental change detection and security
  posture (not implemented; capability flags say so).
* **Scan orchestrator (Day 8, lifecycle done).** State machine, lifecycle service with
  row-locked transitions, audited events and in-process progress
  ([scan-orchestrator.md](scan-orchestrator.md)). Still pending: API routes, dispatch
  (scheduler, Celery/Redis workers), agent-to-Core reporting, heartbeats, persisted
  progress, and optionally a `scans.failure_category` column (migration, approval).
* **Scan tasks (Day 9, foundation done).** Persistent `scan_tasks` (migration
  `6d821c26bb0a`), task state machine, tenant-scoped claim/start/complete/fail/cancel/
  release/retry with row locks and `SKIP LOCKED` claiming, audited
  ([scan-tasks.md](scan-tasks.md)). Still pending: agent API and authentication, task
  execution, automatic retries and heartbeats/lease timeouts.
* **Scan-to-task coordination (Day 10, done).** `ScanTaskCoordinator` creates each
  scan's initial `discover_assets` task and cascades scan cancellation to open tasks, in
  one transaction with the scan change and audit events; no migration
  ([scan-task-coordination.md](scan-task-coordination.md)). Still pending: creating later
  pipeline stages from discovery results, and task-aware scan completion.
* **Scan and task management API (Day 11, done).** `/api/v1` endpoints to create, list,
  get and cancel scans and to list, get, assign and cancel tasks. OIDC/JWT bearer
  authentication with the tenant taken from the token, scope-based authorization,
  consistent safe errors; no migration ([api.md](api.md)). Still pending:
  identity-provider deployment configuration and rate limiting at the gateway.
* **Agent registration and identity (Day 12, foundation done).** `agents` table
  (migration `82cfbcd04bad`), certificate-fingerprint identities, a
  register/approve/activate/deactivate/revoke lifecycle with four-eyes approval and
  audited events, an `AgentAuthenticator` for the mutual TLS contract, and OIDC-protected
  admin endpoints ([agent-registry.md](agent-registry.md)). Still pending:
  * mTLS infrastructure: agent CA, TLS terminator, trusted certificate hand-off;
  * certificate rotation.
* **Agent communication API (Day 13, done).** `/api/v1/agent` endpoints:
  * check-in, heartbeat (throttled audit), task retrieval;
  * claim/acknowledge, start, release and status reports.

  They sit behind a trusted-proxy mTLS boundary that fails closed, re-check the agent
  under a row lock in every transaction, and reuse the existing task service. Also new:
  operator scan start, and assignment limited to registered agents; no migration
  ([agents.md](agents.md)). Still pending:
  * mTLS infrastructure;
  * agent-to-data-source binding;
  * result ingestion and scanner execution.
* **Agent health and task leases (Day 14, done).**
  * Server-side health (`active` / `inactive` / `unreachable`) from `last_seen_at`, with
    configurable thresholds, stored and audited only on change.
  * Task leases on claim and start, extendable by the holder
    (`POST /api/v1/agent/tasks/{id}/lease`).
  * Lease recovery of expired or orphaned tasks (revoked, deactivated or missing agents)
    through the existing state machine and retry limits, safe under concurrency.
  * A schedulable maintenance pass (`python -m backend.agent_gateway.maintenance --once`);
    migration `9b6be5e34db2` ([agents.md](agents.md#agent-health-day-14)).

  Still pending:
  * clearing pending reservations of revoked agents;
  * health dashboards and alerting.
* **Production deployment and service management (Day 17, done; not deployed to
  production).**
  * Images: `infrastructure/docker/agent.Dockerfile` (agent code only) and
    `core.Dockerfile` (Core code; default command is the scheduler). Both are non-root,
    use locked dependencies and contain no secrets; `.dockerignore` is an allow-list.
  * Services: the scheduler in `docker-compose.yml` (opt-in profile `core-services`),
    the agent in its own compose file, and two hardened systemd units.
  * Start-up checks:
    * agent: key and file permissions, certificate validity;
    * scheduler: PostgreSQL only, reachable within a timeout (exit 4), schema at head.
  * Clear exit codes for supervisors.
  * Monitoring: a 0600 status file per service with `--health-check`, and JSON logs
    without tracebacks.
  * Adds `cryptography` as a direct dependency (it was already locked). No migration and
    no API change ([agents.md](agents.md#deployment-and-operations-day-17)).

  Still pending:
  * a real production deployment;
  * the systemd units tested on a Linux host;
  * metrics and alerting;
  * image digest pinning and scanning;
  * an agent installer or Windows service;
  * a service definition for the API and its mTLS proxy.
* **Asset inventory pilot (Day 20, done; not deployed to production).**
  * Agents upload the tables of PostgreSQL and MySQL sources; the Core keeps them with
    first-seen, last-seen and missing times. Names with recognisable identifiers are replaced
    on the agent.
  * Scans complete, fail or are cancelled from their tasks' results, and temporary failures
    are retried automatically.
  * `GET /api/v1/data-sources/{id}/assets` (`assets:read`), and `python -m backend.admin` for
    tenants and data sources.
  * Request bodies are limited to 1 MiB. Migration `4c1e7a90d2f6`
    ([asset-inventory.md](asset-inventory.md)).

  Still pending:
  * S3 inventories and saving S3 snapshots after ingestion;
  * columns, sizes and row counts;
  * TLS for scanned MySQL sources; agent-to-source binding;
  * personal-data findings, classification and reports.
* **Developer Guide alignment (Day 25, done; not applied to a real server).**
  * Separate database logins, an audit log the services cannot rewrite, and row-level security
    ([database.md](database.md#database-logins-day-25)). Migrations `a7d35c90e814` and
    `c2f8416be05d`; `roles.sql` is run by an administrator.
  * One open scan per source.
  * The agent refuses source accounts that can write, limits its queries per second and lists
    views ([connector-architecture.md](connector-architecture.md)).
  * CI for every push (`.github/workflows/ci.yml`).

  Still pending: auditing of sensitive reads, such as a rights search, when they are built.
* **Production hardening (Day 19, done; not deployed to production).** Fixes from the
  2026-12-26 audit ([production-configuration.md](production-configuration.md)):
  * unsafe production settings are refused at start-up;
  * agent endpoints refuse forwarded requests (impersonation fix), and proxy headers are
    off by default;
  * `/health` and `/ready` check the database;
  * `LOG_LEVEL` and `LOG_FORMAT` apply to the API;
  * no API docs in production; `python -m backend.api` runs the server.

  No migration. Still pending from the audit: API rate limits, agent-to-source binding, TLS for scanned MySQL sources, and secret files or a
  vault. (Size limits, provisioning and table ingestion came with Day 20.)
* **Maintenance scheduler (Day 16, done).**
  * `python -m backend.agent_gateway.maintenance --loop` runs health evaluation and
    lease recovery periodically as a standalone process, reusing the Day 14 services.
  * One pass at a time, cluster-wide (PostgreSQL advisory lock); isolated steps and
    per-task recovery failures; backoff on failures; graceful shutdown; counts-only logs.
  * `MAINTENANCE_*` settings; no migration and no API change
    ([agents.md](agents.md#maintenance-scheduler-day-16)).

  Still pending: scheduler metrics and alerting (deployment and a liveness signal came
  with Day 17).
* **Scanner Agent runtime (Day 15, `discover_assets` done).** `python -m agent.runtime`:
  * mTLS client (stdlib, TLS 1.2+, strict verification), check-in and heartbeats;
  * claim, confirmed start and a confirmed lease before execution, with conservative
    lease renewal;
  * a closed handler registry with `discover_assets` on the existing PostgreSQL, MySQL
    and S3 connectors;
  * fail-closed source material (local sources file, `DPDPA_SRC_*` secrets) and
    sanitized failure reports.

  No Core changes or migration ([agents.md](agents.md#scanner-agent-runtime-day-15)).
  Still pending:
  * a vault-backed `SourceMaterialProvider`;
  * the remaining task types (`extract_metadata`, `sample_data`, `classify`, `store`);
  * saving S3 snapshots after accepted ingestion;
  * an agent installer, service unit and live S3/MinIO tests.
* **End to end.** Driving connectors through the registry from dispatched scans,
  agent-to-Core transport with authentication, and console views (see [week1-demo-note.md](week1-demo-note.md#planned-for-next-week)).
