# syntax=docker/dockerfile:1
#
# Scanner Agent image (Day 17). Runs in the CLIENT environment, independently of the
# Core. Contains only agent/ and its locked dependencies: no Core code, no secrets.
#
#   docker build -f infrastructure/docker/agent.Dockerfile -t dpdpa-scanner-agent .
#
# Certificates, the private key and the sources file are mounted at run time (see
# infrastructure/docker/agent.compose.yml). TLS verification cannot be turned off.

ARG PYTHON_IMAGE=python:3.12-slim-bookworm
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.12

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/dpdpa/.venv
WORKDIR /opt/dpdpa
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

FROM ${PYTHON_IMAGE}
RUN groupadd --system --gid 10001 dpdpa \
 && useradd --system --uid 10001 --gid dpdpa --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin dpdpa \
 && install -d -o dpdpa -g dpdpa -m 0700 /run/dpdpa /var/lib/dpdpa-agent
COPY --from=build /opt/dpdpa/.venv /opt/dpdpa/.venv
COPY agent /opt/dpdpa/agent
ENV PATH=/opt/dpdpa/.venv/bin:$PATH \
    PYTHONPATH=/opt/dpdpa \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DPDPA_AGENT_STATUS_FILE=/run/dpdpa/agent-status.json \
    DPDPA_AGENT_STATE_DIR=/var/lib/dpdpa-agent \
    DPDPA_AGENT_LOG_FORMAT=json
WORKDIR /opt/dpdpa
USER 10001:10001
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-m", "agent.runtime", "--health-check"]
ENTRYPOINT ["python", "-m", "agent.runtime"]
