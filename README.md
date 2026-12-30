# DPDPA Data Discovery Tool

## 1. Project overview

The DPDPA Data Discovery Tool helps organisations comply with India's **Digital Personal Data
Protection Act, 2023 (DPDPA)**. It finds personal data across an organisation's data sources,
classifies it by sensitivity, keeps a data inventory, and supports privacy workflows such as data
principal rights requests, retention, and breach response.

> **Status:** Day 20, asset inventory pilot (not deployed to production). PostgreSQL/Redis services,
> schema and migrations exist. The Core manages scan lifecycles and persistent scan
> tasks (claiming, retries, audit; no execution yet), creates and cancels a scan's tasks
> atomically, and exposes them through an OIDC/JWT-authenticated, tenant-isolated REST
> API under `/api/v1`. Scanner Agents are registered by certificate fingerprint, approved
> under a four-eyes rule, activated and revoked by operators, and authenticated through
> a mutual-TLS verification contract ([docs/agent-registry.md](docs/agent-registry.md)).
> Registered agents check in, send heartbeats, and retrieve, claim, start and report
> their tasks through `/api/v1/agent` behind a trusted-proxy mTLS boundary
> ([docs/agents.md](docs/agents.md)). Claims carry extendable leases. A maintenance
> scheduler (`python -m backend.agent_gateway.maintenance --loop`, a standalone process)
> periodically evaluates agent health from server-side heartbeats and recovers tasks
> whose lease expired or whose agent was revoked or deactivated, within the existing
> retry limits. The Scanner Agent runtime (`python -m agent.runtime`) pulls tasks over
> mTLS, confirms start and lease before executing, and runs `discover_assets` against
> PostgreSQL and MySQL. Credentials are resolved locally and fail closed. The Core keeps an
> inventory of the discovered tables, closes and retries scans, and serves the inventory to
> operators; personal-data findings are not ingested yet
> ([docs/asset-inventory.md](docs/asset-inventory.md)).
> Both the agent and the scheduler ship as non-root container images, compose services
> and hardened systemd units. They check their configuration, certificates, file
> permissions and database at start-up, use clear exit codes, write JSON logs, and keep
> a status file for `--health-check`
> ([docs/agents.md](docs/agents.md#deployment-and-operations-day-17)). Production
> deployment itself has not been performed or verified.
> The
> Scanner Agent reads PostgreSQL, MySQL and Amazon S3 through one connector contract,
> detects seven personal-data categories, validates checksums, masks values, scores
> fields and routes them to confirm/review/drop. Dispatch, workers and workflows are not
> implemented yet; see [docs/roadmap.md](docs/roadmap.md).

## 2. Main objective

Give a Data Fiduciary an accurate, continuously updated view of:

- **what** personal data it holds,
- **where** that data lives,
- **whose** data it is (data principals),
- **how sensitive** it is and what risk it carries,

while making sure that **raw personal data never leaves the client's environment**.

## 3. High-level architecture

The system is split into two trust zones:

```
┌──────────────────────────── Client environment ────────────────────────────┐
│                                                                             │
│   Data sources (DBs, file shares, SaaS)  ──►  Scanner Agent  (agent/)       │
│                                               connect → crawl → extract →   │
│                                               classify → resolve principal  │
│                                                                             │
└───────────────────────────────────┬─────────────────────────────────────────┘
                                    │  metadata & findings only
                                    │  (no raw personal data)
                                    ▼
┌────────────────────────── Central Discovery Core ──────────────────────────┐
│   API (backend/api)  ·  Inventory store  ·  Workflows  ·  Risk  ·  Reports  │
│                                    ▲                                        │
│                                    │                                        │
│                         Web console (console/)                              │
└─────────────────────────────────────────────────────────────────────────────┘
```

## 4. Scanner Agent responsibilities (`agent/`)

Runs **inside the client's environment**.

- **connectors/**: connect to the client's data sources.
- **crawler/**: enumerate schemas, tables, files and objects.
- **extractor/**: read bounded samples of content (capped by `MAX_SAMPLE_ROWS`).
- **classifier/**: detect and classify personal and sensitive data locally.
- **principal/**: link findings to data principals locally.
- Sends **only metadata, classifications and findings** to the Core. Raw values stay local.

## 5. Central Core responsibilities (`backend/`)

| Module          | Responsibility                                                |
| --------------- | ------------------------------------------------------------- |
| `api/`          | HTTP API (FastAPI) used by the console and agents             |
| `common/`       | Shared configuration and utilities                            |
| `connectors/`   | Connector definitions and registration                       |
| `orchestrator/` | Scheduling and coordinating scans                             |
| `crawler/`      | Core-side crawl coordination                                  |
| `extractor/`    | Core-side extraction coordination                             |
| `classifier/`   | Classification rules and models management                    |
| `principal/`    | Data principal identity management                            |
| `store/`        | Persistence layer and data inventory (PostgreSQL)            |
| `context/`      | Business context: purpose, owner, processing activity         |
| `flows/`        | Data flow mapping                                             |
| `risk/`         | Risk scoring                                                  |
| `retention/`    | Retention policies and enforcement tracking                   |
| `rights/`       | Data principal rights requests (access, correction, erasure)  |
| `breach/`       | Personal data breach workflows                                |
| `reports/`      | Compliance reporting                                          |

## 6. Technology stack

| Layer          | Technology                                                  |
| -------------- | ----------------------------------------------------------- |
| Language       | Python 3.12                                                 |
| Package mgmt   | uv                                                          |
| API            | FastAPI, Uvicorn                                            |
| Config         | pydantic-settings                                           |
| Database       | PostgreSQL 18 via SQLAlchemy 2 + psycopg 3, migrations via Alembic; PyMySQL for MySQL sources; boto3 for Amazon S3 |
| Cache / queue  | Redis 8                                                     |
| Frontend       | React + TypeScript + Vite                                   |
| Quality        | pytest, pytest-asyncio, Ruff, mypy                          |
| Infrastructure | Docker Compose (local PostgreSQL + Redis; opt-in scheduler), agent and Core images, systemd units |

## 7. Repository structure

```
.
├── backend/              # Central Discovery Core (Python package)
│   ├── admin/            #   command line for tenants and data sources
│   ├── api/              #   FastAPI app (main.py), auth, errors, v1 scan/task/agent routes
│   ├── agent_registry/   #   agent identities: certificates, lifecycle, mTLS authenticator
│   ├── agent_gateway/    #   agent check-in/heartbeat/tasks, health, lease recovery, scheduler
│   ├── common/           #   settings (config.py) and shared utilities
│   ├── orchestrator/     #   scan + task state machines, services, coordinator, progress
│   ├── store/            #   database layer
│   │   ├── base.py       #     declarative Base + UUID/timestamp mixins
│   │   ├── database.py   #     lazy engine, session factory, get_db dependency
│   │   ├── models/       #     ORM models (one module per entity)
│   │   ├── finding_repository.py  # metadata-only finding persistence
│   │   └── migrations/   #     Alembic environment + versions/
│   └── ...               #   connectors, orchestrator, risk, rights, ...
├── agent/                # Scanner Agent (Python package, runs in client env)
│   ├── runtime/          #   task runtime: mTLS client, leases, handlers, credentials
│   ├── extractor/        #   read-only samplers (≤ 1,000 rows): PostgreSQL, MySQL
│   ├── connectors/       #   contract, capabilities, registry, errors, DB + S3 adapters
│   │   └── s3/           #     read-only Amazon S3 connector (boto3)
│   ├── classifier/       #   detectors/, validators/, masking, context, scoring, findings
│   └── evaluation/       #   seeded corpus, ground truth, seeding, metrics, baseline report
├── console/              # Web console (React + TypeScript + Vite)
├── infrastructure/
│   ├── docker/           # agent.Dockerfile, core.Dockerfile, agent.compose.yml (Day 17)
│   └── systemd/          # scanner-agent and maintenance-scheduler service units (Day 17)
├── tests/
│   ├── unit/
│   ├── integration/
│   └── corpus/           # SYNTHETIC only: day5_ground_truth.json (no raw values)
├── docs/                 # database.md: schema, data rules, audit-log requirements
│                         # sampling-and-detection.md: sampler + detector usage
│                         # validation-and-safe-storage.md: checksums, masking, storage
│                         # confidence-scoring-and-evaluation.md, evaluation/day5-baseline.md
│                         # week1-demo-note.md, roadmap.md, s3-connector.md,
│                         # connector-architecture.md, scan-orchestrator.md, scan-tasks.md,
│                         # scan-task-coordination.md, api.md, agent-registry.md,
│                         # agents.md, asset-inventory.md
├── scripts/
├── docker-compose.yml    # Local PostgreSQL 18 + Redis 8 (+ optional MySQL test source)
├── alembic.ini           # Alembic config (DB URL comes from settings, not this file)
├── .env.example          # Development configuration template
├── pyproject.toml        # Python deps + Ruff / pytest / mypy config
└── uv.lock
```

## 8. Local setup

Prerequisites: Python 3.12, [uv](https://docs.astral.sh/uv/), Node.js 22+ LTS with npm, Git,
Docker Desktop (for PostgreSQL and Redis).

```powershell
# Python environment (creates .venv and installs locked dependencies)
uv sync

# Local configuration
Copy-Item .env.example .env      # then set a local POSTGRES_PASSWORD (and the same value
                                 # in DATABASE_URL). .env is git-ignored.

# Frontend dependencies
Set-Location console
npm install
Set-Location ..
```

> **Port 5432 already in use?** If PostgreSQL is installed natively on Windows, it usually
> listens on 5432. Set `POSTGRES_HOST_PORT=5433` in `.env` and use `:5433` in
> `DATABASE_URL`. Use `127.0.0.1` rather than `localhost` in URLs: on Windows `localhost`
> may resolve to IPv6 `::1` first, while the containers are published on IPv4 only.

### Database and services

**Start PostgreSQL and Redis** (and wait until both are healthy):

```powershell
docker compose up -d --wait
```

**Check container health:**

```powershell
docker compose ps                                   # STATUS should show "(healthy)"
docker compose exec postgres pg_isready -U app -d discovery
docker compose exec redis redis-cli ping            # -> PONG
docker compose logs postgres --tail 50              # if something is wrong
```

**Run migrations:**

```powershell
uv run alembic upgrade head                         # apply all migrations
uv run alembic current                              # show applied revision
uv run alembic check                                # verify models and DB are in sync
uv run alembic revision --autogenerate -m "describe change"   # after changing models
```

**Inspect database tables:**

```powershell
docker compose exec postgres psql -U app -d discovery -c "\dt"
docker compose exec postgres psql -U app -d discovery -c "\d findings"
```

**Stop containers safely** (data is kept in the named volumes):

```powershell
docker compose stop          # stop, keep containers and data
docker compose down          # remove containers and network, KEEP volumes and data
```

> ⚠️ `docker compose down -v` **deletes the database and Redis volumes**. Don't use it
> unless you intend to wipe all local data.

See [docs/database.md](docs/database.md) for the schema, the personal-data rules and the
audit-log permission requirements, and
[docs/sampling-and-detection.md](docs/sampling-and-detection.md) for the Scanner Agent's
sampler and pattern detectors, and
[docs/validation-and-safe-storage.md](docs/validation-and-safe-storage.md) for checksum
validation, masking and what may be persisted, and
[docs/confidence-scoring-and-evaluation.md](docs/confidence-scoring-and-evaluation.md) for
confidence scoring, routing and the seeded precision/recall evaluation
(`uv run python -m agent.evaluation baseline`), and
[docs/s3-connector.md](docs/s3-connector.md) for the read-only Amazon S3 connector, and
[docs/connector-architecture.md](docs/connector-architecture.md) for the common connector
contract, capabilities and registry, and
[docs/scan-orchestrator.md](docs/scan-orchestrator.md) for the scan lifecycle, and
[docs/scan-tasks.md](docs/scan-tasks.md) for scan tasks, and
[docs/scan-task-coordination.md](docs/scan-task-coordination.md) for scan-to-task coordination, and
[docs/api.md](docs/api.md) for the scan and task REST API and its authentication.

## 9. Running the backend

```powershell
uv run uvicorn backend.api.main:app --reload
```

- API root: http://127.0.0.1:8000/
- Health check: http://127.0.0.1:8000/health (503 when PostgreSQL is down)
- Readiness (database reachable and migrated): http://127.0.0.1:8000/ready
- Interactive docs: http://127.0.0.1:8000/docs (not served in production)

For production, use `python -m backend.api` with `APP_ENV=production`; see
[docs/production-configuration.md](docs/production-configuration.md). To run the asset inventory
pilot on one computer, follow [docs/pilot-local-runbook.md](docs/pilot-local-runbook.md).

### Running backend tests

```powershell
uv run pytest                        # all tests; integration tests auto-skip if PostgreSQL is down
uv run pytest -m "not integration"   # unit tests only (no database needed)
uv run pytest -m integration         # integration tests (needs: docker compose up -d --wait)
```

Integration tests create and use a separate throwaway database, `discovery_test`, built from
the Alembic migrations. They never touch the `discovery` database. It is created on the server
of `DATABASE_URL`; to use another server, set the environment variable `TEST_DATABASE_URL`
(it is not read from `.env`). Its login needs `CREATEDB`, but should not be a superuser. The tests drop and recreate this database, so they refuse any
name that does not end with `_test`.

Tests that run the agent need a second, read-only login (`TEST_SOURCE_DATABASE_URL`), because the
agent refuses accounts that can write. Tests of row-level security need the logins of
`infrastructure/database/roles.sql`. **Without them these checks are skipped.** To run everything
the way CI does, with throwaway Docker containers (bash):

```bash
bash tests/start_test_databases.sh .env.testdb      # writes the settings (git-ignored)
set -a; . ./.env.testdb; set +a
uv run pytest -m integration
docker rm -f dpdpa-test-postgres dpdpa-test-mysql; rm .env.testdb
```

MySQL sampler integration tests need the optional MySQL test source (profile
`test-sources`) and `TEST_MYSQL_URL`; they are skipped otherwise. See
[docs/sampling-and-detection.md](docs/sampling-and-detection.md#tests).

Quality checks:

```powershell
uv run ruff check .
uv run ruff format --check .
uv run mypy
```

## 10. Running the frontend

```powershell
Set-Location console
npm run dev        # dev server at http://localhost:5173
npm run build      # production build into console/dist
```

## Security rules

- Never commit `.env` or real credentials. `.env.example` contains development placeholders only.
- Never use real personal data in code, tests, fixtures or docs. Use synthetic data in `tests/corpus/`.
- Raw personal data must stay inside the Scanner Agent's environment.
