"""Day 17: the deployment files (Dockerfiles, compose, systemd units) stay safe.

These are static checks of the files in the repository. They do not build images or
start services (see docs/agents.md, "Deployment", for what was verified and how).
"""

import re
import subprocess
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
DOCKER = REPO / "infrastructure" / "docker"
SYSTEMD = REPO / "infrastructure" / "systemd"
AGENT_DOCKERFILE = DOCKER / "agent.Dockerfile"
CORE_DOCKERFILE = DOCKER / "core.Dockerfile"
AGENT_COMPOSE = DOCKER / "agent.compose.yml"
AGENT_UNIT = SYSTEMD / "dpdpa-scanner-agent.service"
SCHEDULER_UNIT = SYSTEMD / "dpdpa-maintenance-scheduler.service"
DEPLOYMENT_FILES = [
    AGENT_DOCKERFILE,
    CORE_DOCKERFILE,
    AGENT_COMPOSE,
    DOCKER / "agent.env.example",
    AGENT_UNIT,
    SCHEDULER_UNIT,
    REPO / "docker-compose.yml",
    REPO / ".dockerignore",
]


def instructions(dockerfile: Path) -> list[tuple[str, str]]:
    """``(INSTRUCTION, arguments)`` of the final stage, continuation lines joined."""
    text = re.sub(r"\\\n", " ", dockerfile.read_text(encoding="utf-8"))
    lines = [
        ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    ]
    stages: list[list[tuple[str, str]]] = []
    for line in lines:
        word, _, rest = line.partition(" ")
        if word.upper() == "FROM":
            stages.append([])
        if stages:
            stages[-1].append((word.upper(), rest.strip()))
    return stages[-1]


def unit(path: Path) -> dict[str, dict[str, list[str]]]:
    """A systemd unit as section -> key -> values (keys may repeat)."""
    sections: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    current = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            continue
        key, _, value = line.partition("=")
        sections[current][key.strip()].append(value.strip())
    return sections


# --------------------------------------------------------------------------- images


@pytest.mark.parametrize("dockerfile", [AGENT_DOCKERFILE, CORE_DOCKERFILE])
def test_images_run_as_a_fixed_non_root_user(dockerfile: Path) -> None:
    final = instructions(dockerfile)
    users = [args for word, args in final if word == "USER"]
    assert users and re.fullmatch(r"[1-9]\d{3,}:[1-9]\d{3,}", users[-1])
    text = dockerfile.read_text(encoding="utf-8")
    assert "uv sync --frozen --no-dev" in text
    # The code is importable from any working directory (docker exec, -w overrides).
    assert "PYTHONPATH=/opt/dpdpa" in text


def test_agent_image_contains_only_agent_code() -> None:
    copies = [args for word, args in instructions(AGENT_DOCKERFILE) if word in ("COPY", "ADD")]
    sources = [args.split()[-2] for args in copies]
    assert sources == ["/opt/dpdpa/.venv", "agent"]
    assert not any(word == "ADD" for word, _ in instructions(AGENT_DOCKERFILE))
    final = dict(instructions(AGENT_DOCKERFILE))
    assert "--health-check" in final["HEALTHCHECK"]
    assert final["ENTRYPOINT"] == '["python", "-m", "agent.runtime"]'


def test_core_image_contains_no_agent_code() -> None:
    copies = [args for word, args in instructions(CORE_DOCKERFILE) if word in ("COPY", "ADD")]
    sources = [args.split()[-2] for args in copies]
    assert sources == ["/opt/dpdpa/.venv", "alembic.ini", "backend"]
    final = dict(instructions(CORE_DOCKERFILE))
    assert final["CMD"] == '["python", "-m", "backend.agent_gateway.maintenance", "--loop"]'


def test_core_image_defaults_are_production_safe() -> None:
    env = " ".join(args for word, args in instructions(CORE_DOCKERFILE) if word == "ENV").split()
    assert "APP_ENV=production" in env
    assert "UVICORN_PROXY_HEADERS=false" in env
    assert "APP_ENV=production" in unit(SCHEDULER_UNIT)["Service"]["Environment"]
    # The development stack opts out visibly, rather than the image being lax.
    scheduler = compose(REPO / "docker-compose.yml")["services"]["maintenance-scheduler"]
    assert scheduler["environment"]["APP_ENV"] == "${APP_ENV:-development}"


def test_build_context_excludes_secrets_and_everything_unneeded() -> None:
    lines = [
        ln.strip()
        for ln in (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    assert lines[0] == "*"  # allow-list
    allowed = {ln[1:].rstrip("/") for ln in lines if ln.startswith("!")}
    assert allowed == {"pyproject.toml", "uv.lock", "alembic.ini", "agent", "backend"}
    for pattern in ("**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*.crt", "**/*.local.json"):
        assert pattern in lines


def test_agent_settings_file_is_git_ignored() -> None:
    done = subprocess.run(
        ["git", "check-ignore", "-q", "infrastructure/docker/agent.env"],  # noqa: S607
        cwd=REPO,
        check=False,
    )
    assert done.returncode == 0


# --------------------------------------------------------------------------- compose


def compose(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data


def test_default_compose_services_are_unchanged_and_the_scheduler_is_opt_in() -> None:
    services = compose(REPO / "docker-compose.yml")["services"]
    default = sorted(name for name, svc in services.items() if not svc.get("profiles"))
    assert default == ["postgres", "redis"]
    scheduler = services["maintenance-scheduler"]
    assert scheduler["profiles"] == ["core-services"]
    assert scheduler["build"]["dockerfile"] == "infrastructure/docker/core.Dockerfile"
    assert "ports" not in scheduler
    assert scheduler["read_only"] is True and scheduler["cap_drop"] == ["ALL"]
    assert scheduler["security_opt"] == ["no-new-privileges:true"]
    assert "--health-check" in scheduler["healthcheck"]["test"]
    assert scheduler["depends_on"]["postgres"]["condition"] == "service_healthy"
    env = scheduler["environment"]
    assert env["DATABASE_URL"].startswith("postgresql+psycopg://")
    assert "${POSTGRES_PASSWORD:?" in env["DATABASE_URL"]  # interpolated, never a literal


def test_agent_compose_mounts_secrets_read_only_and_holds_none() -> None:
    data = compose(AGENT_COMPOSE)
    agent = data["services"]["scanner-agent"]
    assert set(agent["secrets"]) == {"client_cert", "client_key", "ca_bundle"}
    assert all(secret["file"].startswith("${") for secret in data["secrets"].values())
    assert agent["read_only"] is True and agent["cap_drop"] == ["ALL"]
    assert agent["security_opt"] == ["no-new-privileges:true"]
    # Every file mounted from the host is read-only. The only writable mount is the named
    # volume for the agent's private state (Day 20).
    binds = [v for v in agent["volumes"] if v["type"] == "bind"]
    assert binds and all(volume["read_only"] is True for volume in binds)
    assert [v for v in agent["volumes"] if v["type"] != "bind"] == [
        {"type": "volume", "source": "agent-state", "target": "/var/lib/dpdpa-agent"}
    ]
    assert agent["environment"]["DPDPA_AGENT_STATE_DIR"] == "/var/lib/dpdpa-agent"
    assert "ports" not in agent  # outbound only
    env = agent["environment"]
    assert env["DPDPA_AGENT_CLIENT_KEY"] == "/run/secrets/client_key"
    assert env["DPDPA_AGENT_STATUS_FILE"].startswith("/run/dpdpa/")
    assert agent["env_file"] == [{"path": "./agent.env", "required": True}]
    assert agent["stop_grace_period"] == "60s"


# --------------------------------------------------------------------------- systemd


def test_agent_unit_is_hardened_and_does_not_restart_on_fatal_codes() -> None:
    service = unit(AGENT_UNIT)["Service"]
    assert service["User"] == ["dpdpa-agent"]
    assert service["RestartPreventExitStatus"] == ["2 3"]
    assert service["Restart"] == ["on-failure"]
    assert service["ExecStart"] == ["/opt/dpdpa/.venv/bin/python -m agent.runtime"]
    assert "client.key:/etc/dpdpa/agent/client.key" in service["LoadCredential"]
    assert "DPDPA_AGENT_CLIENT_KEY=%d/client.key" in service["Environment"]
    assert int(service["TimeoutStopSec"][0]) > 30  # the default shutdown grace
    assert service["StateDirectory"] == ["dpdpa-agent"]  # persistent, private (Day 20)
    assert service["StateDirectoryMode"] == ["0700"]
    assert "DPDPA_AGENT_STATE_DIR=%S/dpdpa-agent" in service["Environment"]


def test_scheduler_unit_restarts_on_database_not_ready_only() -> None:
    service = unit(SCHEDULER_UNIT)["Service"]
    assert service["User"] == ["dpdpa-core"]
    assert service["RestartPreventExitStatus"] == ["2"]
    assert service["Restart"] == ["on-failure"]
    assert service["ExecStart"] == [
        "/opt/dpdpa/.venv/bin/python -m backend.agent_gateway.maintenance --loop"
    ]


@pytest.mark.parametrize("path", [AGENT_UNIT, SCHEDULER_UNIT])
def test_units_share_the_hardening_baseline(path: Path) -> None:
    service = unit(path)["Service"]
    expected = {
        "NoNewPrivileges": "yes",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "PrivateTmp": "yes",
        "CapabilityBoundingSet": "",
        "UMask": "0077",
        "RuntimeDirectoryMode": "0700",
        "KillSignal": "SIGTERM",
    }
    for key, value in expected.items():
        assert service[key] == [value], key
    assert service["User"] != ["root"]


# --------------------------------------------------------------------------- secrets / TLS

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(password|secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9/+]{8,}"),
    re.compile(r"postgres(?:ql)?(?:\+\w+)?://[^:\s$]+:[^@\s$]+@"),  # literal credentials
    re.compile(r"AKIA[0-9A-Z]{16}"),
]


@pytest.mark.parametrize("path", DEPLOYMENT_FILES, ids=lambda p: p.name)
def test_deployment_files_contain_no_secrets(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for pattern in SECRET_PATTERNS:
        assert not pattern.search(text), pattern.pattern


INSECURE_TLS = re.compile(
    r"CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context|verify\s*=\s*False"
    r"|PYTHONHTTPSVERIFY|--insecure|-k\b|sslmode=disable"
)


def test_no_insecure_tls_fallback_in_agent_runtime_or_deployment() -> None:
    files = [*sorted((REPO / "agent" / "runtime").glob("*.py")), *DEPLOYMENT_FILES]
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert not INSECURE_TLS.search(text), path.name


def test_the_secret_and_tls_scans_detect_what_they_look_for() -> None:
    samples = [
        "-----BEGIN PRIVATE KEY-----",
        "POSTGRES_PASSWORD=Sup3rS3cretValue",
        "DATABASE_URL: postgresql+psycopg://app:hunter22@db:5432/x",
        "aws AKIAABCDEFGHIJKLMNOP",
    ]
    for sample in samples:
        assert any(p.search(sample) for p in SECRET_PATTERNS), sample
    for sample in ("ssl.CERT_NONE", "ctx.check_hostname = False", "curl -k https://x"):
        assert INSECURE_TLS.search(sample), sample
