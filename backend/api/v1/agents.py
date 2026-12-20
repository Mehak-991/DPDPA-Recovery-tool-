"""v1 agent administration endpoints (``/api/v1/agents``), for human operators.

These endpoints manage the agent registry on behalf of OIDC-authenticated users of the
tenant in the token. They are **not** used by agents: agent authentication is
certificate-based (see ``backend.agent_registry.authentication``) and agents use the
separate ``/api/v1/agent`` channel.

Each agent response carries ``health`` and ``health_reason``, computed live from the
server-recorded ``last_seen_at`` (Day 14). Health is an observation, separate from the
operator-controlled registration and operational status.

Scopes:

* ``agents:read``: list and get;
* ``agents:write``: register and deactivate;
* ``agents:approve``: approve, activate and revoke.

Approval also follows the four-eyes rule: the approver must be a different user from
the registrant.
"""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path, Query, Response, status
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session, sessionmaker

from backend.agent_gateway.health import HealthThresholds, evaluate_health
from backend.agent_registry.certificates import MAX_PEM_BYTES
from backend.agent_registry.service import AgentRegistryService, AgentView
from backend.api.auth import (
    SCOPE_AGENTS_APPROVE,
    SCOPE_AGENTS_READ,
    SCOPE_AGENTS_WRITE,
    Principal,
    require_scope,
)
from backend.api.errors import ErrorResponse
from backend.api.v1.schemas import PageInfo
from backend.common.config import get_settings
from backend.orchestrator.pagination import DEFAULT_PAGE_SIZE, MAX_OFFSET, MAX_PAGE_SIZE
from backend.store.database import get_session_factory
from backend.store.models.agent import DESCRIPTION_MAX_LENGTH, NAME_MAX_LENGTH
from backend.store.models.enums import (
    AgentHealth,
    AgentHealthReason,
    AgentOperationalStatus,
    AgentRegistrationStatus,
    AgentRevocationReason,
)

API_V1_PREFIX = "/api/v1"
_AGENT_ID = "5b7e2f90-3c1d-4a8e-b6f4-9d2c0e1a7b33"
_FINGERPRINT = "3f2a9c1b04d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f"

# --------------------------------------------------------------------------- schemas


class RegisterAgentRequest(BaseModel):
    """Register an agent by its **public** client certificate (PEM). Never send the
    private key: any input containing private key material is rejected."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        json_schema_extra={
            "examples": [
                {
                    "name": "mumbai-dc-scanner-01",
                    "description": "Scanner in the Mumbai data centre",
                    "certificate_pem": "-----BEGIN CERTIFICATE-----\nMIIB...\n"
                    "-----END CERTIFICATE-----\n",
                }
            ]
        },
    )

    name: str = Field(
        min_length=1,
        max_length=NAME_MAX_LENGTH,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$",
        description="Unique within the tenant.",
    )
    description: str | None = Field(default=None, max_length=DESCRIPTION_MAX_LENGTH)
    certificate_pem: str = Field(
        min_length=1,
        max_length=MAX_PEM_BYTES,
        description="The agent's public X.509 client certificate, one PEM block.",
    )


class RevokeAgentRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid", frozen=True, json_schema_extra={"examples": [{"reason": "decommissioned"}]}
    )

    reason: AgentRevocationReason


def _health_thresholds() -> HealthThresholds:
    settings = get_settings()
    return HealthThresholds.from_seconds(
        settings.agent_heartbeat_interval_seconds,
        settings.agent_inactive_after_seconds,
        settings.agent_unreachable_after_seconds,
    )


class AgentResponse(BaseModel):
    """Safe agent metadata: identifiers, statuses, public certificate facts, times."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": _AGENT_ID,
                    "name": "mumbai-dc-scanner-01",
                    "description": "Scanner in the Mumbai data centre",
                    "registration_status": "approved",
                    "operational_status": "active",
                    "cert_fingerprint_sha256": _FINGERPRINT,
                    "cert_serial": "4d2a91f0c3",
                    "cert_not_before": "2026-12-01T00:00:00Z",
                    "cert_not_after": "2027-12-01T00:00:00Z",
                    "registered_at": "2026-12-17T09:00:00Z",
                    "approved_at": "2026-12-17T09:05:00Z",
                    "activated_at": "2026-12-17T09:06:00Z",
                    "deactivated_at": None,
                    "revoked_at": None,
                    "revocation_reason": None,
                    "last_seen_at": "2026-12-17T09:07:00Z",
                    "health": "active",
                    "health_reason": "heartbeat_ok",
                    "created_at": "2026-12-17T09:00:00Z",
                    "updated_at": "2026-12-17T09:06:00Z",
                }
            ]
        }
    )

    id: uuid.UUID
    name: str
    description: str | None
    registration_status: AgentRegistrationStatus
    operational_status: AgentOperationalStatus
    cert_fingerprint_sha256: str = Field(description="SHA-256 of the DER certificate.")
    cert_serial: str
    cert_not_before: AwareDatetime
    cert_not_after: AwareDatetime
    registered_at: AwareDatetime
    approved_at: AwareDatetime | None
    activated_at: AwareDatetime | None
    deactivated_at: AwareDatetime | None
    revoked_at: AwareDatetime | None
    revocation_reason: AgentRevocationReason | None
    last_seen_at: AwareDatetime | None
    health: AgentHealth = Field(
        description="Operational health computed now from server-side last_seen_at."
    )
    health_reason: AgentHealthReason
    created_at: AwareDatetime
    updated_at: AwareDatetime

    @classmethod
    def from_view(
        cls,
        view: AgentView,
        *,
        now: datetime | None = None,
        thresholds: HealthThresholds | None = None,
    ) -> "AgentResponse":
        assessment = evaluate_health(
            view.registration_status,
            view.operational_status,
            view.last_seen_at,
            now or datetime.now(UTC),
            thresholds or _health_thresholds(),
        )
        return cls(
            id=view.agent_id,
            name=view.name,
            description=view.description,
            registration_status=view.registration_status,
            operational_status=view.operational_status,
            cert_fingerprint_sha256=view.cert_fingerprint_sha256,
            cert_serial=view.cert_serial,
            cert_not_before=view.cert_not_before,
            cert_not_after=view.cert_not_after,
            registered_at=view.registered_at,
            approved_at=view.approved_at,
            activated_at=view.activated_at,
            deactivated_at=view.deactivated_at,
            revoked_at=view.revoked_at,
            revocation_reason=view.revocation_reason,
            last_seen_at=view.last_seen_at,
            health=assessment.health,
            health_reason=assessment.reason,
            created_at=view.created_at,
            updated_at=view.updated_at,
        )


class AgentActionResponse(BaseModel):
    """Result of a lifecycle operation. ``changed`` is false for an idempotent repeat."""

    agent: AgentResponse
    changed: bool


class AgentPage(PageInfo):
    items: list[AgentResponse]


# --------------------------------------------------------------------------- routes


def get_agent_registry(
    session_factory: Annotated[sessionmaker[Session], Depends(get_session_factory)],
) -> AgentRegistryService:
    return AgentRegistryService(session_factory)


Registry = Annotated[AgentRegistryService, Depends(get_agent_registry)]
AgentsReader = Annotated[Principal, Depends(require_scope(SCOPE_AGENTS_READ))]
AgentsWriter = Annotated[Principal, Depends(require_scope(SCOPE_AGENTS_WRITE))]
AgentsApprover = Annotated[Principal, Depends(require_scope(SCOPE_AGENTS_APPROVE))]
AgentId = Annotated[uuid.UUID, Path(description="Agent id (UUID).")]


def _errors(*codes: int) -> dict[int | str, dict[str, Any]]:
    descriptions = {
        400: "Invalid input or unusable certificate (expired, CA, weak key, private key).",
        401: "Missing, invalid or expired access token.",
        403: "Missing scope or tenant, or the four-eyes rule (approver = registrant).",
        404: "Not found, or not accessible to the caller's tenant.",
        409: "Duplicate identity or name, or the lifecycle transition is not allowed.",
        422: "Request validation failed.",
        503: "Temporarily unavailable; nothing was changed.",
    }
    return {c: {"model": ErrorResponse, "description": descriptions[c]} for c in codes}


def _action(view: AgentView) -> AgentActionResponse:
    return AgentActionResponse(agent=AgentResponse.from_view(view), changed=view.changed)


router = APIRouter(prefix=f"{API_V1_PREFIX}/agents", tags=["agents"])


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=AgentResponse,
    summary="Register an agent",
    description=(
        "Register a Scanner Agent of the caller's tenant by its public client "
        "certificate. The agent starts `pending`/`inactive` and cannot authenticate "
        "until approved (by a different user) and activated. A certificate can be "
        "registered only once, across all tenants and including revoked agents. "
        "Requires `agents:write`."
    ),
    responses=_errors(400, 401, 403, 409, 422, 503),
)
def register_agent(
    body: RegisterAgentRequest, principal: AgentsWriter, registry: Registry, response: Response
) -> AgentResponse:
    view = registry.register_agent(
        tenant_id=principal.tenant_id,
        name=body.name,
        description=body.description,
        certificate_pem=body.certificate_pem,
        actor=principal.actor,
    )
    response.headers["Location"] = f"{API_V1_PREFIX}/agents/{view.agent_id}"
    return AgentResponse.from_view(view)


@router.get(
    "",
    response_model=AgentPage,
    summary="List agents",
    description=(
        "Agents of the caller's tenant, newest first. Filter by one or more "
        "`registration_status` and `operational_status` values (repeat the "
        "parameter). Requires `agents:read`."
    ),
    responses=_errors(401, 403, 422, 503),
)
def list_agents(
    principal: AgentsReader,
    registry: Registry,
    registration_status: Annotated[list[AgentRegistrationStatus] | None, Query()] = None,
    operational_status: Annotated[list[AgentOperationalStatus] | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
) -> AgentPage:
    page = registry.list_agents(
        tenant_id=principal.tenant_id,
        registration_statuses=registration_status,
        operational_statuses=operational_status,
        limit=limit,
        offset=offset,
    )
    return AgentPage(
        items=[AgentResponse.from_view(v) for v in page.items],
        total=page.total,
        limit=page.limit,
        offset=page.offset,
    )


@router.get(
    "/{agent_id}",
    response_model=AgentResponse,
    summary="Get an agent",
    description="Requires `agents:read`.",
    responses=_errors(401, 403, 404, 422, 503),
)
def get_agent(agent_id: AgentId, principal: AgentsReader, registry: Registry) -> AgentResponse:
    return AgentResponse.from_view(registry.get_agent(agent_id, tenant_id=principal.tenant_id))


@router.post(
    "/{agent_id}/approve",
    response_model=AgentActionResponse,
    summary="Approve an agent",
    description=(
        "`pending → approved`. The approver must not be the user who registered the "
        "agent (`403 four_eyes_required`). Repeating it is a no-op. Requires "
        "`agents:approve`."
    ),
    responses=_errors(401, 403, 404, 409, 422, 503),
)
def approve_agent(
    agent_id: AgentId, principal: AgentsApprover, registry: Registry
) -> AgentActionResponse:
    return _action(
        registry.approve_agent(agent_id, tenant_id=principal.tenant_id, actor=principal.actor)
    )


@router.post(
    "/{agent_id}/activate",
    response_model=AgentActionResponse,
    summary="Activate an agent",
    description=(
        "`approved/inactive → approved/active`; the agent may then authenticate. The "
        "certificate must be within its validity window. Requires `agents:approve`."
    ),
    responses=_errors(401, 403, 404, 409, 422, 503),
)
def activate_agent(
    agent_id: AgentId, principal: AgentsApprover, registry: Registry
) -> AgentActionResponse:
    return _action(
        registry.activate_agent(agent_id, tenant_id=principal.tenant_id, actor=principal.actor)
    )


@router.post(
    "/{agent_id}/deactivate",
    response_model=AgentActionResponse,
    summary="Deactivate an agent",
    description=(
        "`approved/active → approved/inactive`; authentication stops until it is "
        "activated again. Requires `agents:write`."
    ),
    responses=_errors(401, 403, 404, 409, 422, 503),
)
def deactivate_agent(
    agent_id: AgentId, principal: AgentsWriter, registry: Registry
) -> AgentActionResponse:
    return _action(
        registry.deactivate_agent(agent_id, tenant_id=principal.tenant_id, actor=principal.actor)
    )


@router.post(
    "/{agent_id}/revoke",
    response_model=AgentActionResponse,
    summary="Revoke an agent",
    description=(
        "Revoke permanently with a predefined reason. A revoked agent can never "
        "authenticate again, and its certificate can never be registered again. "
        "Requires `agents:approve`."
    ),
    responses=_errors(401, 403, 404, 409, 422, 503),
)
def revoke_agent(
    agent_id: AgentId, body: RevokeAgentRequest, principal: AgentsApprover, registry: Registry
) -> AgentActionResponse:
    return _action(
        registry.revoke_agent(
            agent_id, tenant_id=principal.tenant_id, actor=principal.actor, reason=body.reason
        )
    )
