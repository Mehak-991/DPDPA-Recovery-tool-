"""Authentication and tenant context for the Core API: OIDC / JWT bearer tokens.

Users authenticate with an external identity provider (Keycloak, Azure AD, Auth0, ...),
which issues signed JWT access tokens. This module only **verifies** them; it never
issues tokens, stores passwords or offers a development bypass.

Verification (all mandatory):

* ``Authorization: Bearer <token>`` is required, otherwise ``401``.
* The signature is checked with the provider's key (JWKS endpoint, cached, or one
  configured PEM public key). Only asymmetric algorithms are accepted, so ``none`` and
  shared-secret ``HS*`` tokens are always rejected.
* ``iss``, ``aud``, ``exp``, ``iat`` and ``sub`` are required; issuer and audience must
  match the settings. Clock skew tolerance is ``auth_leeway_seconds``.
* The **tenant** comes only from the signed ``auth_tenant_claim`` claim (a UUID). It is
  never read from the URL, query or body. The tenant must exist, otherwise ``403``.
* **Scopes** come from ``scope`` (space-separated) or ``scp`` (list or string).
  Endpoints require ``scans:read``, ``scans:write``, ``tasks:read``, ``tasks:write``,
  ``agents:read``, ``agents:write``, ``agents:approve`` or ``assets:read``, otherwise
  ``403``.

This module authenticates **human operators only**. Scanner Agents authenticate with
client certificates (mutual TLS) through ``backend.agent_registry.authentication``;
the two mechanisms share nothing.

When the issuer, audience or key settings are missing, protected endpoints answer
``503 authentication_not_configured``: the API fails closed.

Error messages are generic and never include the token, its claims or the library's
error text.
"""

import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Annotated, Any, Final

import jwt
from fastapi import Depends, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session, sessionmaker

from backend.api.errors import ApiError
from backend.common.config import Settings, get_settings
from backend.store import tenancy
from backend.store.database import get_session_factory
from backend.store.models import Tenant

SCOPE_SCANS_READ: Final = "scans:read"
SCOPE_SCANS_WRITE: Final = "scans:write"
SCOPE_TASKS_READ: Final = "tasks:read"
SCOPE_TASKS_WRITE: Final = "tasks:write"
SCOPE_AGENTS_READ: Final = "agents:read"
SCOPE_AGENTS_WRITE: Final = "agents:write"
SCOPE_AGENTS_APPROVE: Final = "agents:approve"
SCOPE_ASSETS_READ: Final = "assets:read"

ASYMMETRIC_ALGORITHMS: Final = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
REQUIRED_CLAIMS: Final = ("exp", "iat", "sub", "iss", "aud")
# The audit actor is "user:<sub>" and must satisfy the orchestrator's actor format.
_SUBJECT_RE: Final = re.compile(r"[A-Za-z0-9_.:@+-]{1,200}", re.ASCII)
_WWW_AUTHENTICATE: Final = {"WWW-Authenticate": 'Bearer realm="dpdpa-core"'}

bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="BearerAuth",
    description="OIDC access token (JWT) from the configured identity provider.",
)


@dataclass(frozen=True, slots=True)
class Principal:
    """The authenticated caller, as established by a verified token."""

    subject: str
    tenant_id: uuid.UUID
    scopes: frozenset[str]

    @property
    def actor(self) -> str:
        """Audit-log actor for this caller."""
        return f"user:{self.subject}"


def _unauthenticated(message: str = "Authentication required") -> ApiError:
    return ApiError(
        status.HTTP_401_UNAUTHORIZED, "unauthenticated", message, headers=_WWW_AUTHENTICATE
    )


def _invalid_token() -> ApiError:
    return ApiError(
        status.HTTP_401_UNAUTHORIZED,
        "invalid_token",
        "The access token is invalid or expired",
        headers=_WWW_AUTHENTICATE,
    )


def _scopes(claims: dict[str, Any]) -> frozenset[str]:
    found: set[str] = set()
    for name in ("scope", "scp"):
        value = claims.get(name)
        if isinstance(value, str):
            found.update(value.split())
        elif isinstance(value, list):
            found.update(v for v in value if isinstance(v, str))
    return frozenset(found)


class TokenVerifier:
    """Verifies access tokens against the configured identity provider."""

    def __init__(self, settings: Settings) -> None:
        algorithms = list(settings.auth_algorithms)
        if (
            not settings.auth_issuer
            or not settings.auth_audience
            or not (settings.auth_jwks_url or settings.auth_public_key)
            or not algorithms
            or not set(algorithms) <= ASYMMETRIC_ALGORITHMS
        ):
            raise ValueError("authentication settings are incomplete or not allowed")
        self._issuer = settings.auth_issuer
        self._audience = settings.auth_audience
        self._algorithms = algorithms
        self._tenant_claim = settings.auth_tenant_claim
        self._leeway = settings.auth_leeway_seconds
        self._public_key = settings.auth_public_key
        self._jwks = (
            jwt.PyJWKClient(settings.auth_jwks_url, cache_keys=True, lifespan=300, timeout=5)
            if settings.auth_jwks_url
            else None
        )

    def _signing_key(self, token: str) -> Any:
        if self._jwks is None:
            return self._public_key
        try:
            return self._jwks.get_signing_key_from_jwt(token).key
        except jwt.PyJWKClientConnectionError:
            raise ApiError(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "authentication_unavailable",
                "The identity provider could not be reached; retry later",
            ) from None
        except (jwt.PyJWKClientError, jwt.InvalidTokenError):
            raise _invalid_token() from None

    def verify(self, token: str) -> Principal:
        """Return the principal for a valid token, or raise a ``401`` :class:`ApiError`."""
        key = self._signing_key(token)
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=self._algorithms,
                audience=self._audience,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": list(REQUIRED_CLAIMS)},
            )
        except (jwt.InvalidTokenError, ValueError, TypeError):
            raise _invalid_token() from None
        subject = claims.get("sub")
        if not isinstance(subject, str) or not _SUBJECT_RE.fullmatch(subject):
            raise _invalid_token()
        try:
            tenant_id = uuid.UUID(str(claims.get(self._tenant_claim)))
        except ValueError:
            raise _invalid_token() from None
        return Principal(subject=subject, tenant_id=tenant_id, scopes=_scopes(claims))


@lru_cache
def _cached_verifier() -> TokenVerifier:
    return TokenVerifier(get_settings())


def get_token_verifier() -> TokenVerifier | None:
    """The configured verifier, or ``None`` when authentication is not configured."""
    try:
        return _cached_verifier()
    except ValueError:
        return None


def get_session_factory_provider() -> Callable[[], sessionmaker[Session]]:
    """The session factory is obtained lazily, only after the token has been verified,
    so unauthenticated requests never touch (or depend on) the database."""
    return get_session_factory


def get_principal(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    verifier: Annotated[TokenVerifier | None, Depends(get_token_verifier)],
    session_factory_provider: Annotated[
        Callable[[], sessionmaker[Session]], Depends(get_session_factory_provider)
    ],
) -> Principal:
    """Authenticate the request and establish its tenant."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthenticated()
    if verifier is None:
        raise ApiError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "authentication_not_configured",
            "Authentication is not configured on this server",
        )
    principal = verifier.verify(credentials.credentials)
    with session_factory_provider()() as session:
        tenancy.begin(session, principal.tenant_id)
        if session.get(Tenant, principal.tenant_id) is None:
            raise ApiError(
                status.HTTP_403_FORBIDDEN,
                "tenant_not_provisioned",
                "The authenticated tenant is not provisioned",
            )
    return principal


def require_scope(scope: str) -> Callable[..., Principal]:
    """Dependency factory: an authenticated principal holding ``scope``."""

    def dependency(principal: Annotated[Principal, Depends(get_principal)]) -> Principal:
        if scope not in principal.scopes:
            raise ApiError(
                status.HTTP_403_FORBIDDEN,
                "insufficient_scope",
                f"This operation requires the {scope} scope",
            )
        return principal

    dependency.__name__ = f"require_{scope.replace(':', '_')}"
    return dependency
