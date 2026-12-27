"""Assemble a runtime from configuration: transport, client, credentials, handlers.

:func:`startup_checks` (Day 17) runs before anything else: the configured files exist,
have safe permissions (POSIX) and the client certificate is currently valid.
"""

from datetime import datetime
from typing import Final

from agent.runtime.certificates import check_client_certificate
from agent.runtime.config import AgentRuntimeConfig
from agent.runtime.core_client import CoreClient
from agent.runtime.credentials import (
    CredentialUnavailableError,
    LocalSourceMaterialProvider,
    SourceMaterialProvider,
    UnconfiguredSourceMaterialProvider,
)
from agent.runtime.discover import DiscoverAssetsHandler
from agent.runtime.engine import AgentRuntime, RuntimeObserver
from agent.runtime.errors import RuntimeConfigurationError
from agent.runtime.handlers import TaskHandlerRegistry
from agent.runtime.transport import MtlsTransport, build_tls_context

PILOT_SOURCE_TYPES: Final = frozenset({"postgresql", "mysql"})
"""Sources whose inventory the Core accepts (Day 20). S3 is not part of the pilot: its
tasks fail with ``source_type_not_enabled`` before anything is contacted."""


def build_handlers(
    config: AgentRuntimeConfig, materials: SourceMaterialProvider
) -> TaskHandlerRegistry:
    """The closed set of handlers this agent runs (Day 15: ``discover_assets``)."""
    registry = TaskHandlerRegistry()
    registry.register(
        DiscoverAssetsHandler(
            materials,
            max_assets=config.max_assets,
            state_dir=config.state_dir,
            source_types=PILOT_SOURCE_TYPES,
        )
    )
    return registry


def build_materials(config: AgentRuntimeConfig) -> SourceMaterialProvider:
    if config.sources_file is None:
        return UnconfiguredSourceMaterialProvider()
    try:
        return LocalSourceMaterialProvider(config.sources_file)
    except CredentialUnavailableError as exc:
        raise RuntimeConfigurationError(
            f"DPDPA_AGENT_SOURCES_FILE is not usable ({exc.reason})"
        ) from None


def startup_checks(config: AgentRuntimeConfig) -> datetime:
    """Fail closed on missing or unsafe files; returns the certificate's ``notAfter``."""
    config.check_files()
    config.check_permissions()
    return check_client_certificate(config.client_cert)


def build_runtime(
    config: AgentRuntimeConfig,
    *,
    observer: RuntimeObserver | None = None,
    checked: bool = False,
) -> AgentRuntime:
    """``checked``: the caller has just run :func:`startup_checks` itself."""
    if not checked:
        startup_checks(config)
    context = build_tls_context(config.client_cert, config.client_key, config.ca_bundle)
    transport = MtlsTransport(config.core_url, context, timeout=config.request_timeout_seconds)
    materials = build_materials(config)
    return AgentRuntime(
        CoreClient(transport),
        build_handlers(config, materials),
        lease_seconds=config.lease_seconds,
        poll_seconds=config.poll_seconds,
        shutdown_grace_seconds=config.shutdown_grace_seconds,
        observer=observer,
    )
