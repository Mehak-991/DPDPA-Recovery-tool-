# DPDPA Data Discovery Tool

## 1. Project overview

The DPDPA Data Discovery Tool helps organisations comply with India's **Digital Personal Data
Protection Act, 2023 (DPDPA)**. It finds personal data across an organisation's data sources,
classifies it by sensitivity, keeps a data inventory, and supports privacy workflows such as data
principal rights requests, retention, and breach response.

> **Status:** Day 1, project foundation. Only the skeleton, configuration and a minimal API exist.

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
| Database       | PostgreSQL via SQLAlchemy + psycopg 3, migrations via Alembic |
| Cache / queue  | Redis (planned)                                             |
| Frontend       | React + TypeScript + Vite                                   |
| Quality        | pytest, pytest-asyncio, Ruff, mypy                          |
| Infrastructure | Docker / Docker Compose (planned)                           |

## 7. Repository structure

```
.
├── backend/              # Central Discovery Core (Python package)
│   ├── api/              #   FastAPI app (main.py) and routes
│   ├── common/           #   settings (config.py) and shared utilities
│   └── ...               #   connectors, orchestrator, store, risk, rights, ...
├── agent/                # Scanner Agent (Python package, runs in client env)
├── console/              # Web console (React + TypeScript + Vite)
├── infrastructure/
│   └── docker/           # Container and compose definitions (later)
├── tests/
│   ├── unit/
│   ├── integration/
│   └── corpus/           # SYNTHETIC test data only, never real personal data
├── docs/
├── scripts/
├── .env.example          # Development configuration template
├── pyproject.toml        # Python deps + Ruff / pytest / mypy config
└── uv.lock
```

## 8. Local setup

Prerequisites: Python 3.12, [uv](https://docs.astral.sh/uv/), Node.js 22+ LTS with npm, Git.
Docker Desktop is needed only later, for PostgreSQL and Redis.

```powershell
# Python environment (creates .venv and installs locked dependencies)
uv sync

# Local configuration
Copy-Item .env.example .env      # then adjust values locally; .env is git-ignored

# Frontend dependencies
Set-Location console
npm install
Set-Location ..
```

## 9. Running the backend

```powershell
uv run uvicorn backend.api.main:app --reload
```

- API root: http://127.0.0.1:8000/
- Health check: http://127.0.0.1:8000/health
- Interactive docs: http://127.0.0.1:8000/docs

Quality checks:

```powershell
uv run pytest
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
