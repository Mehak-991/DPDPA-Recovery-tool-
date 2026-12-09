"""Connector contract, capability model, registry and error tests (no live services).

All data SYNTHETIC. S3 uses the existing Stubber-based helpers (no network, no
credentials); database adapters use engines that are never connected, or an
unroutable TEST-NET address.
"""

import json
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, ClassVar

import pytest
from sqlalchemy import create_engine

from agent.connectors.contract import (
    AssetKind,
    AssetRef,
    BaseConnector,
    Capability,
    ConnectionState,
    ConnectorCapabilities,
    SampleBatch,
)
from agent.connectors.database import DatabaseConnectorConfig, MySQLConnector, PostgresConnector
from agent.connectors.errors import (
    ERROR_FOR_CATEGORY,
    ConnectorConfigurationError,
    ConnectorError,
    DuplicateConnectorError,
    ErrorCategory,
    UnknownConnectorTypeError,
    UnsupportedOperationError,
)
from agent.connectors.registry import (
    BUILTIN_SPECS,
    ConnectorRegistry,
    ConnectorSpec,
    build_default_registry,
)
from agent.connectors.s3 import S3ConnectorConfig
from agent.connectors.s3_adapter import S3SourceConnector
from tests.unit.s3_stubs import BUCKET, raw_client

REPO_ROOT = Path(__file__).resolve().parents[2]
SECRET_PW = "zz-sentinel-db-password"  # noqa: S105 - fake sentinel
UNREACHABLE_PG = f"postgresql+psycopg://scanner:{SECRET_PW}@192.0.2.1:5432/nowhere"
UNREACHABLE_MY = f"mysql+pymysql://scanner:{SECRET_PW}@192.0.2.1:3306/nowhere"


@pytest.fixture
def registry() -> ConnectorRegistry:
    return build_default_registry()


# --------------------------------------------------------------------------- capabilities

EXPECTED_MATRIX = {
    "mysql": {"test_connection", "list_assets", "get_schema", "sample"},
    "postgresql": {"test_connection", "list_assets", "get_schema", "sample"},
    "s3": {
        "test_connection",
        "list_assets",
        "get_schema",
        "sample",
        "stream",
        "incremental",
        "security_posture",
    },
}


def test_builtin_types_registered(registry: ConnectorRegistry) -> None:
    assert registry.list_types() == ["mysql", "postgresql", "s3"]
    assert [s.source_type for s in BUILTIN_SPECS] == ["postgresql", "mysql", "s3"]


def test_capability_matrix_reflects_real_implementations(registry: ConnectorRegistry) -> None:
    matrix = registry.capability_matrix()
    assert set(matrix) == set(EXPECTED_MATRIX)
    for source, supported in EXPECTED_MATRIX.items():
        assert {k for k, v in matrix[source].items() if v} == supported, source
        assert list(matrix[source]) == [c.value for c in Capability]  # stable order


def test_capability_discovery(registry: ConnectorRegistry) -> None:
    pg = registry.capabilities("postgresql")
    assert pg.supports(Capability.SAMPLE)
    assert not pg.supports(Capability.STREAM)
    assert not pg.supports(Capability.INCREMENTAL)
    assert not pg.supports(Capability.SECURITY_POSTURE)
    assert registry.supporting(Capability.SECURITY_POSTURE) == ["s3"]
    assert registry.supporting(Capability.SAMPLE) == ["mysql", "postgresql", "s3"]


# --------------------------------------------------------------------------- registry


def test_retrieval_is_case_insensitive(registry: ConnectorRegistry) -> None:
    spec = registry.get(" PostgreSQL ")
    assert spec.connector_class is PostgresConnector
    assert spec.config_type is DatabaseConnectorConfig
    assert registry.is_registered("S3") and not registry.is_registered("oracle")


@pytest.mark.parametrize("bad", ["oracle", "", "s3; rm -rf /", None, 42])
def test_unknown_connector_type(registry: ConnectorRegistry, bad: Any) -> None:
    with pytest.raises(UnknownConnectorTypeError) as exc_info:
        registry.get(bad)
    err = exc_info.value
    assert err.category is ErrorCategory.CONFIGURATION
    assert "supported: mysql, postgresql, s3" in str(err)
    with pytest.raises(UnknownConnectorTypeError):
        registry.create(bad, object())


def test_duplicate_registration_rejected(registry: ConnectorRegistry) -> None:
    with pytest.raises(DuplicateConnectorError, match="already registered for 's3'"):
        registry.register(BUILTIN_SPECS[2])
    assert registry.list_types() == ["mysql", "postgresql", "s3"]  # unchanged


def test_registries_are_independent() -> None:
    a, b = build_default_registry(), build_default_registry()
    assert a is not b and a.list_types() == b.list_types()


class _FakeConnector(BaseConnector):
    source_type: ClassVar[str] = "fake"
    capabilities: ClassVar[ConnectorCapabilities] = ConnectorCapabilities.of(
        Capability.TEST_CONNECTION
    )

    def __init__(self, config: dict[str, str]) -> None:
        self.config = config

    def test_connection(self) -> Any:
        return "ok"


def test_register_and_create_a_new_connector_type() -> None:
    registry = build_default_registry(
        {"fake": ConnectorSpec("fake", _FakeConnector, dict, "test double")}
    )
    assert "fake" in registry.list_types()
    connector = registry.create("fake", {"x": "y"})
    assert isinstance(connector, _FakeConnector) and connector.test_connection() == "ok"
    with pytest.raises(UnsupportedOperationError):
        connector.list_assets()


def test_capabilities_must_match_implemented_operations() -> None:
    class Overclaims(_FakeConnector):
        source_type: ClassVar[str] = "overclaims"
        capabilities: ClassVar[ConnectorCapabilities] = ConnectorCapabilities.of(
            Capability.TEST_CONNECTION, Capability.STREAM
        )

    class Underclaims(_FakeConnector):
        source_type: ClassVar[str] = "underclaims"
        capabilities: ClassVar[ConnectorCapabilities] = ConnectorCapabilities.of()

    registry = ConnectorRegistry()
    with pytest.raises(ConnectorConfigurationError, match="declared but missing: \\['stream'\\]"):
        registry.register(ConnectorSpec("overclaims", Overclaims, dict, ""))
    with pytest.raises(
        ConnectorConfigurationError, match="implemented but undeclared: \\['test_connection'\\]"
    ):
        registry.register(ConnectorSpec("underclaims", Underclaims, dict, ""))


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        (ConnectorSpec("Fake", _FakeConnector, dict, ""), "lower-case"),
        (ConnectorSpec("other", _FakeConnector, dict, ""), "does not match"),
        (ConnectorSpec("fake", dict, dict, ""), "subclass BaseConnector"),  # type: ignore[arg-type]
    ],
)
def test_inconsistent_specs_rejected(spec: ConnectorSpec, message: str) -> None:
    with pytest.raises(ConnectorConfigurationError, match=message):
        ConnectorRegistry().register(spec)


# --------------------------------------------------------------------------- creation


def test_create_database_connectors_without_connecting(registry: ConnectorRegistry) -> None:
    engine = create_engine(UNREACHABLE_PG)
    connector = registry.create("postgresql", DatabaseConnectorConfig(), engine=engine)
    assert isinstance(connector, PostgresConnector)
    assert engine.pool.checkedout() == 0  # type: ignore[attr-defined]
    assert SECRET_PW not in repr(connector) and "192.0.2.1" not in repr(connector)
    mysql = registry.create(
        "mysql", DatabaseConnectorConfig(), engine=create_engine(UNREACHABLE_MY)
    )
    assert isinstance(mysql, MySQLConnector)


def test_create_s3_connector_with_injected_client(registry: ConnectorRegistry) -> None:
    connector = registry.create("s3", S3ConnectorConfig(bucket=BUCKET), client=raw_client())
    assert isinstance(connector, S3SourceConnector)


@pytest.mark.parametrize(
    ("source", "config", "deps", "message"),
    [
        ("postgresql", DatabaseConnectorConfig(), {}, "missing: \\['engine'\\]"),
        (
            "postgresql",
            S3ConnectorConfig(bucket=BUCKET),
            {"engine": object()},
            "DatabaseConnectorConfig",
        ),
        ("s3", DatabaseConnectorConfig(), {}, "S3ConnectorConfig"),
        (
            "s3",
            S3ConnectorConfig(bucket=BUCKET),
            {"engine": object()},
            "unexpected: \\['engine'\\]",
        ),
    ],
)
def test_create_validates_config_and_dependencies(
    registry: ConnectorRegistry, source: str, config: Any, deps: dict[str, Any], message: str
) -> None:
    with pytest.raises(ConnectorConfigurationError, match=message):
        registry.create(source, config, **deps)


def test_wrong_dialect_is_a_configuration_error(registry: ConnectorRegistry) -> None:
    with pytest.raises(ConnectorConfigurationError, match="configuration is invalid") as exc_info:
        registry.create("mysql", DatabaseConnectorConfig(), engine=create_engine("sqlite://"))
    assert exc_info.value.cause_type == "UnsupportedDialectError"
    with pytest.raises(ConnectorConfigurationError):
        registry.create(
            "postgresql",
            DatabaseConnectorConfig(max_rows=5000),
            engine=create_engine(UNREACHABLE_PG),
        )


# --------------------------------------------------------------------------- unsupported


@pytest.mark.parametrize("source", ["postgresql", "mysql"])
def test_unsupported_capabilities_raise(registry: ConnectorRegistry, source: str) -> None:
    url = UNREACHABLE_PG if source == "postgresql" else UNREACHABLE_MY
    connector = registry.create(source, DatabaseConnectorConfig(), engine=create_engine(url))
    with pytest.raises(
        UnsupportedOperationError, match=f"{source} connector does not support stream"
    ) as e:
        list(connector.stream([]))
    assert e.value.category is ErrorCategory.UNSUPPORTED_OPERATION
    with pytest.raises(UnsupportedOperationError, match="security_posture"):
        connector.security_posture()
    assert not hasattr(connector, "plan_incremental")


def test_foreign_asset_rejected(registry: ConnectorRegistry) -> None:
    pg = registry.create(
        "postgresql", DatabaseConnectorConfig(), engine=create_engine(UNREACHABLE_PG)
    )
    s3_asset = AssetRef("s3", "obj:abc.csv", AssetKind.OBJECT, "x.csv")
    with pytest.raises(ConnectorConfigurationError, match="does not belong"):
        pg.sample(s3_asset)


# --------------------------------------------------------------------------- errors


def test_error_hierarchy_categories() -> None:
    assert set(ERROR_FOR_CATEGORY) == set(ErrorCategory)
    for category, cls in ERROR_FOR_CATEGORY.items():
        assert issubclass(cls, ConnectorError)
        assert cls.category is category
    assert issubclass(UnsupportedOperationError, NotImplementedError)
    assert issubclass(ConnectorConfigurationError, ValueError)


@pytest.mark.parametrize("url", [UNREACHABLE_PG, UNREACHABLE_MY])
def test_unreachable_database_is_reported_without_secrets(url: str) -> None:
    source = "postgresql" if url.startswith("postgresql") else "mysql"
    engine = create_engine(url, connect_args={"connect_timeout": 1})
    connector = build_default_registry().create(source, DatabaseConnectorConfig(), engine=engine)
    check = connector.test_connection()
    assert not check.ok and check.state is ConnectionState.UNREACHABLE
    with pytest.raises(ConnectorError) as exc_info:
        connector.list_assets()
    err = exc_info.value
    assert err.category is ErrorCategory.CONNECTION
    text = str(err) + repr(err) + json.dumps(check.details) + check.message
    for secret in (SECRET_PW, "192.0.2.1", "scanner", "nowhere", url):
        assert secret not in text
    assert err.__cause__ is None and err.__suppress_context__
    assert err.cause_type  # original class kept for debugging


# --------------------------------------------------------------------------- import safety


def test_importing_and_building_registry_creates_no_connections() -> None:
    """Fresh interpreter: any socket connect, engine or AWS client creation fails loudly."""
    script = textwrap.dedent(
        """
        import socket, sqlalchemy, boto3, botocore.session

        def forbidden(*args, **kwargs):
            raise AssertionError("external resource created during import")

        socket.socket.connect = forbidden
        socket.create_connection = forbidden
        sqlalchemy.create_engine = forbidden
        boto3.client = forbidden
        boto3.session.Session.client = forbidden
        botocore.session.Session.create_client = forbidden

        import agent.connectors.registry as registry_module
        registry = registry_module.build_default_registry()
        registry.capability_matrix()
        print("OK", ",".join(registry.list_types()))
        """
    )
    result = subprocess.run(  # noqa: S603 - fixed interpreter and inline script
        [sys.executable, "-c", script], cwd=REPO_ROOT, capture_output=True, text=True, timeout=120
    )
    assert result.returncode == 0, result.stderr[-2000:]
    assert result.stdout.strip() == "OK mysql,postgresql,s3"


def test_sample_batch_and_asset_repr_hide_values() -> None:
    asset = AssetRef("s3", "obj:abc.csv", AssetKind.OBJECT, "9876543210.csv", native="key")
    batch = SampleBatch(asset, ("email",), [("a@example.com",)], "ok", "m", 10, False, True)  # type: ignore[arg-type]
    text = repr(batch) + repr(asset)
    assert "9876543210" not in text and "a@example.com" not in text and "key" not in repr(asset)


# --------------------------------------------------------------------------- driver mapping


class _FakePgError(Exception):
    sqlstate = None


@pytest.mark.parametrize(
    ("message", "category", "code"),
    [
        (
            'FATAL:  password authentication failed for user "x"',
            ErrorCategory.AUTHENTICATION,
            "libpq:authentication_failed",
        ),
        ("fe_sendauth: no password supplied", ErrorCategory.AUTHENTICATION, "libpq:no_password"),
        ('FATAL:  role "ghost" does not exist', ErrorCategory.AUTHENTICATION, "libpq:role_unknown"),
        (
            "FATAL:  no pg_hba.conf entry for host",
            ErrorCategory.AUTHENTICATION,
            "libpq:hba_rejected",
        ),
        (
            'FATAL:  database "nope" does not exist',
            ErrorCategory.NOT_FOUND,
            "libpq:database_missing",
        ),
        (
            'FATAL:  permission denied for database "x"',
            ErrorCategory.AUTHORIZATION,
            "libpq:connect_denied",
        ),
        ("connection timeout expired", ErrorCategory.CONNECTION, None),
        ("FATAL:  la autenticación falló", ErrorCategory.CONNECTION, None),  # non-English
    ],
)
def test_postgres_connection_time_errors_classified(
    message: str, category: ErrorCategory, code: str | None
) -> None:
    from sqlalchemy.exc import OperationalError

    from agent.connectors.database import _dbapi_category

    exc = OperationalError("SELECT 1", {}, _FakePgError(message))
    assert _dbapi_category(exc, "postgresql") == (category, code)


@pytest.mark.parametrize(
    ("errno", "category"),
    [
        (1045, ErrorCategory.AUTHENTICATION),
        (1044, ErrorCategory.AUTHORIZATION),
        (1049, ErrorCategory.NOT_FOUND),
        (1146, ErrorCategory.NOT_FOUND),
        (2003, ErrorCategory.CONNECTION),
        (3024, None),  # statement timeout: falls back to the operation category
    ],
)
def test_mysql_errors_classified(errno: int, category: ErrorCategory | None) -> None:
    from sqlalchemy.exc import OperationalError

    from agent.connectors.database import _dbapi_category

    exc = OperationalError("SELECT 1", {}, Exception(errno, "synthetic message"))
    assert _dbapi_category(exc, "mysql") == (category, str(errno))
