# syntax=docker/dockerfile:1
#
# Central Discovery Core image (Day 17). Contains backend/, the Alembic migrations and
# the locked dependencies: no agent code, no secrets. The default command runs the
# maintenance scheduler; the same image can run migrations or the API:
#
#   docker build -f infrastructure/docker/core.Dockerfile -t dpdpa-core .
#   docker run ... dpdpa-core                                   # scheduler (--loop)
#   docker run ... dpdpa-core alembic upgrade head              # migrations
#   docker run ... dpdpa-core python -m backend.api --host 0.0.0.0  # API (behind the mTLS proxy)
#
# DATABASE_URL and other settings come from the environment at run time. The image
# defaults to APP_ENV=production, which refuses unsafe settings (Day 19, see
# docs/production-configuration.md); local compose services override it.
# UVICORN_PROXY_HEADERS covers anyone who starts `uvicorn` directly in this image:
# proxy headers stay off unless switched on explicitly.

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
RUN groupadd --system --gid 10002 dpdpa-core \
 && useradd --system --uid 10002 --gid dpdpa-core --no-create-home --home-dir /nonexistent \
        --shell /usr/sbin/nologin dpdpa-core \
 && install -d -o dpdpa-core -g dpdpa-core -m 0700 /run/dpdpa
COPY --from=build /opt/dpdpa/.venv /opt/dpdpa/.venv
COPY alembic.ini /opt/dpdpa/alembic.ini
COPY backend /opt/dpdpa/backend
ENV PATH=/opt/dpdpa/.venv/bin:$PATH \
    PYTHONPATH=/opt/dpdpa \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    UVICORN_PROXY_HEADERS=false
WORKDIR /opt/dpdpa
USER 10002:10002
STOPSIGNAL SIGTERM
CMD ["python", "-m", "backend.agent_gateway.maintenance", "--loop"]
