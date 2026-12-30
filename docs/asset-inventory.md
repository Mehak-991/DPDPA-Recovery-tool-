# Asset inventory pilot (Day 20)

The pilot answers one question for PostgreSQL and MySQL sources: **which tables and views exist, and
which of them appeared or disappeared since the last scan?** An operator starts a scan, the
Scanner Agent lists them, and the Core stores the list.

Not part of the pilot: finding or classifying personal data, compliance reports, Amazon S3,
columns and row counts.

Contents: [flow](#flow) · [what the agent sends](#what-the-agent-sends) ·
[agent endpoints](#agent-endpoints) · [inventory rules](#inventory-rules) ·
[how a scan ends](#how-a-scan-ends) · [reading the inventory](#reading-the-inventory) ·
[admin commands](#admin-commands) · [upgrade and rollback](#upgrade-and-rollback) ·
[limitations](#limitations)

To try it on one computer, step by step: [pilot-local-runbook.md](pilot-local-runbook.md).

## Flow

1. An administrator creates the tenant and the data source on the Core host with
   `python -m backend.admin`, and puts the printed entry into the agent's sources file.
2. An operator registers the agent, a second one approves and activates it
   ([agent-registry.md](agent-registry.md)).
3. An operator creates and starts a scan (`POST /api/v1/scans`, then `/start`).
4. The agent claims the `discover_assets` task, lists tables and views with a read-only account,
   uploads them in batches and confirms the complete list.
5. The Core stores the list, completes the task and closes the scan, in one transaction.
6. Operators with `assets:read` read the inventory.

## What the agent sends

For each table or view: its path (`schema.table`), the kind (`table`, or `view` for views and
materialised views, since Day 25) and, if known, its size and
modification time. Nothing else has a place in the request: unknown fields are rejected.

**Names can contain personal data** (`visits_9876543210`), so the agent checks each part of a
path before sending it (`agent/runtime/asset_names.py`):

* A plain name is sent as it is: ASCII letters, digits, `_`, `$`, `-` and inner spaces, at
  most 64 characters, with no recognised identifier in it.
* Any other name is replaced by an opaque reference such as `~1f0c9a7b22d4e6f8`: an HMAC with
  a random key that never leaves the agent.

Recognised identifiers are Aadhaar, card number and GSTIN (with checksums), PAN, Indian mobile
number, email address, and any run of 10 or more digits that is not a timestamp.

> **Not recognised: people's names.** `patient_asha_verma` looks like any other name. Review
> the table names of a source before its first scan if they may be named after people.

The key is the file `.asset-ref-key` in `DPDPA_AGENT_STATE_DIR`. The container image and the
systemd unit set a persistent directory for it. Without one, a source that needs a reference
fails with `configuration` / `state_dir_required`. If the key is lost, the references change,
so those tables show up as missing and new.

## Agent endpoints

Both use the existing agent authentication ([agents.md](agents.md#authentication-flow)). The
tenant and data source come from the task and cannot be named in the request.

`POST /api/v1/agent/tasks/{task_id}/assets` uploads a batch of 1 to 500 assets. It waits in
`discovery_staging` and does not change the inventory yet.

```json
{"attempt": 1, "assets": [{"path": "public.customers", "asset_type": "table"}]}
```
```json
{"received": 1, "staged": 1}
```

`POST /api/v1/agent/tasks/{task_id}/assets/complete` confirms the complete list. The answer has
the same form as the other task operations.

```json
{"attempt": 1, "asset_count": 1, "truncated": false}
```

* `attempt` is the task's `attempt_count` from the answer to `start`. A request that belongs to
  an earlier attempt is refused, even from the same agent.
* The task must be running, held by this agent and inside its lease, on a running scan.
* **Repeating is safe.** A repeated batch changes nothing. A repeated confirmation with the
  same values answers `changed: false`.

| Status and code | Meaning |
| --------------- | ------- |
| `404 task_not_found` | unknown task, or another agent's or tenant's |
| `409 stale_attempt` | the request belongs to another attempt |
| `409 asset_count_mismatch` | the declared count differs from what arrived; nothing changed |
| `409 asset_limit_exceeded` | more than 100,000 assets for one task |
| `409 results_not_accepted` | not a discovery task, or not a PostgreSQL or MySQL source |
| `409 task_lease_expired`, `409 invalid_task_transition` | the task or scan is no longer running |
| `413 payload_too_large` | body over 1 MiB (this limit applies to every endpoint of the Core) |

## Inventory rules

Assets are stored in `data_assets`, one row per source and path.

* `created_at` is when the asset was first recorded. `last_seen_at` is the start of the latest
  discovery that listed it, and `last_scan_id` is that scan.
* An asset that a later complete discovery did not list gets `missing_since`. It is never
  deleted, and the mark is removed when the asset comes back.
* Nothing is marked missing after a truncated, an empty or a schema-limited discovery.
* A source has at most one open scan (Day 25). If results of an earlier scan still arrive late,
  the scan that started later wins.

Each accepted list writes one `inventory.recorded` audit event on the data source, with counts
only (`assets`, `new`, `missing`), never names.

## How a scan ends

| Tasks of the scan | Result |
| ----------------- | ------ |
| Some are still pending, claimed or running | nothing yet |
| One failed for good: permanent cause, or no attempts left | scan `failed`, with the task's category and code |
| Failed for a temporary cause, attempts left | retried after 1, 2, 4, 8, then 15 minutes |
| None failed, one was cancelled | scan `cancelled` |
| All completed, but the discovery never delivered a list | scan `failed` (`results_missing`) |
| All completed | scan `completed` |

Permanent causes are `configuration`, `authentication`, `authorization`, `not_found` and
`unsupported_operation`. A task has three attempts by default. After fixing a permanent cause,
create a new scan.

A successful scan closes as soon as its list is accepted. **Failures and retries are handled by
the maintenance scheduler** ([agents.md](agents.md#maintenance-scheduler-day-16)): without it,
failed scans stay `running`. It runs this as a third step, `settlement`, after health and lease
recovery (`backend/orchestrator/settlement.py`). A retried task goes back to the pool, so
another agent of the tenant may take it.

## Reading the inventory

`GET /api/v1/data-sources/{source_id}/assets` needs the scope `assets:read`, which has to be
added at the identity provider.

| Parameter | Meaning |
| --------- | ------- |
| `limit` | 1 to 500, default 100 |
| `after` | `next_after` of the previous page |
| `include_missing` | also list assets that disappeared (default `false`) |

The answer holds `items` in path order, `total`, `next_after` (null on the last page) and
`latest_inventory` (scan, time, count, and whether the list was truncated). A source of another
tenant gives the same `404 data_source_not_found` as one that does not exist.

## Admin commands

There is no API route for creating tenants or sources. The commands need the Core's
`DATABASE_URL` and a migrated PostgreSQL. Whoever may run them can administer every tenant.

```bash
python -m backend.admin tenant create --name "Acme" [--id UUID]
python -m backend.admin tenant list
python -m backend.admin source add --tenant UUID --name "CRM" --type postgresql \
    --environment production [--region ap-south-1] [--vault-ref vault:kv/crm#reader]
python -m backend.admin source list --tenant UUID
```

* Use `--id` if the identity provider already has a tenant id for its tenant claim.
* **Never enter a password.** `--vault-ref` is only a pointer (`scheme:path`), and connection
  strings are refused. `source add` prints an entry for the agent's sources file; the password
  belongs in the agent's environment, in the variable that the entry names.
* Creations are audited as `cli:<operating system user>`. Add `--operator NAME` before
  `tenant` or `source` where people share an account, as in a container. That name is what the
  person states, not a proven identity.
* There is no command to change or delete a tenant or source.

Exit codes: 0 done, 1 unexpected error, 2 usage or configuration error, 3 request refused,
4 database unreachable or not migrated.

## Upgrade and rollback

Migration `4c1e7a90d2f6` follows `9b6be5e34db2`. It only adds: the table `discovery_staging`,
four nullable columns on `data_assets` and two on `scan_tasks`.

**Upgrade**

1. Stop the maintenance scheduler and the API. Back up the database.
2. Run `alembic upgrade head`.
3. Start the new API, then the new scheduler.
   Scans that were left `running` although their discovery had finished are now closed as
   `failed` (`results_missing`): their results were never stored. Scan those sources again.
4. Upgrade the agents last. An older Core does not know the new endpoints, so a new agent's
   uploads would fail against it. An older agent keeps working with the new Core, but its
   discoveries end as `results_missing`.

**Rollback**

1. Stop the agents, the scheduler and the API.
2. Run `alembic downgrade 9b6be5e34db2` with the **new** code, then install the old code.
   The asset rows stay; when they were last seen or went missing is lost.
3. Start the old API, scheduler and agents.

## Limitations

* Tables and views only. For PostgreSQL and MySQL the size and modification time are not collected yet.
* The agent has a limit of its own, `DPDPA_AGENT_MAX_ASSETS` (default 10,000). A larger source
  is recorded as `truncated`, and nothing is marked missing for it.
* **One agent per tenant** is recommended. Agents are not bound to sources, so an agent may
  claim a task for a source it has no definition for. That fails permanently
  (`credentials_unknown_source`) and closes the scan.
* The agent does not enforce TLS for MySQL sources: `sslmode` is accepted but ignored. Scan
  MySQL only over a protected network.
* Narrowing a source's `schemas` in the agent's sources file makes the other tables appear as
  missing.
