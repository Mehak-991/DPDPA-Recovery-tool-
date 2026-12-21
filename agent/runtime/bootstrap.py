"""Assemble a runtime from configuration: transport, client, credentials, handlers."""

from agent.runtime.config import AgentRuntimeConfig
from agent.runtime.core_client import CoreClient
from agent.runtime.credentials import (
    CredentialUnavailableError,
    LocalSourceMaterialProvider,
    SourceMaterialProvider,
    UnconfiguredSourceMaterialProvider,
)
from agent.runtime.discover import DiscoverAssetsHandler
from agent.runtime.engine import AgentRuntime
from agent.runtime.errors import RuntimeConfigurationError
from agent.runtime.handlers import TaskHandlerRegistry
from agent.runtime.transport import MtlsTransport, build_tls_context


def build_handlers(
    config: AgentRuntimeConfig, materials: SourceMaterialProvider
) -> TaskHandlerRegistry:
    """The closed set of handlers this agent runs (Day 15: ``discover_assets``)."""
    registry = TaskHandlerRegistry()
    registry.register(
        DiscoverAssetsHandler(materials, max_assets=config.max_assets, state_dir=config.state_dir)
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


def build_runtime(config: AgentRuntimeConfig) -> AgentRuntime:
    config.check_files()
    context = build_tls_context(config.client_cert, config.client_key, config.ca_bundle)
    transport = MtlsTransport(config.core_url, context, timeout=config.request_timeout_seconds)
    materials = build_materials(config)
    return AgentRuntime(
        CoreClient(transport),
        build_handlers(config, materials),
        lease_seconds=config.lease_seconds,
        poll_seconds=config.poll_seconds,
        shutdown_grace_seconds=config.shutdown_grace_seconds,
    )
