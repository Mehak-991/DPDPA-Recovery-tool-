"""PostgreSQL and MySQL adapters over the existing read-only samplers.

The established samplers (``agent.extractor.sampler``) are **wrapped, not changed**:
``sample()`` delegates to ``PostgresSampler`` / ``MySQLSampler`` with identical
behaviour (Bernoulli sampling and primary-key ranges, 1,000-row hard cap, read-only
transactions, statement timeouts).

The samplers had no connection test, asset discovery or schema discovery. These
adapters add them as small catalog reads that use **the sampler's own read-only
transaction setup** (``_begin_read_only``: a ``READ ONLY`` transaction with a statement
timeout) and are always rolled back. They issue only catalog ``SELECT`` / ``SHOW``
statements through SQLAlchemy's inspector.

Two protections of the client's database (Day 25): an account that could change data is
refused before anything else is read (:mod:`agent.connectors.account`), and callers limit
the query rate by attaching a :class:`~agent.connectors.throttle.QueryThrottle` to the engine.

Not supported (no existing implementation; declared in ``capabilities``): streaming,
incremental change detection and security posture.

Engines are an explicit dependency: the adapter never builds a connection string and
never reads credentials.
"""

import logging
import re
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from sqlalchemy import Connection, Engine, Inspector, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import DBAPIError, OperationalError, SQLAlchemyError
from sqlalchemy.types import Integer

from agent.connectors import account
from agent.connectors.contract import (
    AssetKind,
    AssetRef,
    AssetSchema,
    BaseConnector,
    Capability,
    ConnectionCheck,
    ConnectionState,
    ConnectorCapabilities,
    FieldInfo,
    ResultStatus,
    SampleBatch,
)
from agent.connectors.errors import (
    ConnectorConfigurationError,
    ConnectorError,
    ErrorCategory,
    make_error,
)
from agent.extractor.errors import (
    ColumnNotFoundError,
    InvalidIdentifierError,
    MissingPrimaryKeyError,
    SampleLimitError,
    SamplingError,
    SamplingQueryError,
    TableNotFoundError,
    UnsupportedDialectError,
    UnsupportedPrimaryKeyError,
)
from agent.extractor.sampler import (
    DEFAULT_STATEMENT_TIMEOUT_MS,
    HARD_MAX_SAMPLE_ROWS,
    MySQLSampler,
    PostgresSampler,
    SampleResult,
    TableSampler,
    _safe_rollback,
)

logger = logging.getLogger(__name__)

WRITE_ACCESS: Final = "write_access"
"""``cause_code`` of the error for an account that is not read-only."""

DATABASE_CAPABILITIES = ConnectorCapabilities.of(
    Capability.TEST_CONNECTION,
    Capability.LIST_ASSETS,
    Capability.GET_SCHEMA,
    Capability.SAMPLE,
)

# PostgreSQL SQLSTATE codes / classes → category.
_PG_SQLSTATE: dict[str, ErrorCategory] = {
    "28P01": ErrorCategory.AUTHENTICATION,  # invalid_password
    "28000": ErrorCategory.AUTHENTICATION,  # invalid_authorization_specification
    "42501": ErrorCategory.AUTHORIZATION,  # insufficient_privilege
    "3D000": ErrorCategory.NOT_FOUND,  # invalid_catalog_name (database)
    "3F000": ErrorCategory.NOT_FOUND,  # invalid_schema_name
    "42P01": ErrorCategory.NOT_FOUND,  # undefined_table
    "42703": ErrorCategory.NOT_FOUND,  # undefined_column
}
# psycopg 3 connection-time failures carry no SQLSTATE: (pattern, category, code).
# Matches English libpq / server messages; anything else falls back to CONNECTION.
_LIBPQ_MARKERS: tuple[tuple[re.Pattern[str], ErrorCategory, str], ...] = (
    (
        re.compile(r"password authentication failed"),
        ErrorCategory.AUTHENTICATION,
        "libpq:authentication_failed",
    ),
    (re.compile(r"no password supplied"), ErrorCategory.AUTHENTICATION, "libpq:no_password"),
    (
        re.compile(r"\bauthentication failed\b"),
        ErrorCategory.AUTHENTICATION,
        "libpq:authentication_failed",
    ),
    (re.compile(r"pg_hba\.conf"), ErrorCategory.AUTHENTICATION, "libpq:hba_rejected"),
    (
        re.compile(r'\brole "[^"]*" does not exist'),
        ErrorCategory.AUTHENTICATION,
        "libpq:role_unknown",
    ),
    (
        re.compile(r'\bdatabase "[^"]*" does not exist'),
        ErrorCategory.NOT_FOUND,
        "libpq:database_missing",
    ),
    (
        re.compile(r"permission denied for database"),
        ErrorCategory.AUTHORIZATION,
        "libpq:connect_denied",
    ),
)
# MySQL / MariaDB error numbers → category.
_MYSQL_ERRNO: dict[int, ErrorCategory] = {
    1045: ErrorCategory.AUTHENTICATION,  # access denied for user (bad password)
    1044: ErrorCategory.AUTHORIZATION,  # access denied to database
    1142: ErrorCategory.AUTHORIZATION,  # command denied to user
    1143: ErrorCategory.AUTHORIZATION,  # column access denied
    1227: ErrorCategory.AUTHORIZATION,  # access denied (privilege)
    1049: ErrorCategory.NOT_FOUND,  # unknown database
    1146: ErrorCategory.NOT_FOUND,  # table doesn't exist
    1054: ErrorCategory.NOT_FOUND,  # unknown column
    2002: ErrorCategory.CONNECTION,
    2003: ErrorCategory.CONNECTION,
    2005: ErrorCategory.CONNECTION,
    2006: ErrorCategory.CONNECTION,
    2013: ErrorCategory.CONNECTION,
}
_STATE_FOR_CATEGORY: dict[ErrorCategory, ConnectionState] = {
    ErrorCategory.AUTHENTICATION: ConnectionState.AUTHENTICATION_FAILED,
    ErrorCategory.AUTHORIZATION: ConnectionState.ACCESS_DENIED,
    ErrorCategory.NOT_FOUND: ConnectionState.NOT_FOUND,
    ErrorCategory.CONNECTION: ConnectionState.UNREACHABLE,
}
_CONNECTION_MESSAGES: dict[ConnectionState, str] = {
    ConnectionState.OK: "Database is reachable (read-only check)",
    ConnectionState.AUTHENTICATION_FAILED: "Database rejected the credentials",
    ConnectionState.ACCESS_DENIED: "Database user lacks the required read permission",
    ConnectionState.NOT_FOUND: "Database does not exist or is not visible",
    ConnectionState.UNREACHABLE: "Database could not be reached (network or timeout)",
    ConnectionState.WRITE_ACCESS: "Database user can change data; use a read-only user",
    ConnectionState.ERROR: "Database check failed",
}


@dataclass(frozen=True, slots=True)
class DatabaseConnectorConfig:
    """Sampling limits and discovery scope. Contains no credentials or URLs."""

    schemas: tuple[str, ...] | None = None
    """Schemas (PostgreSQL) / databases (MySQL) to list; ``None`` = the default one."""
    max_rows: int = HARD_MAX_SAMPLE_ROWS
    statement_timeout_ms: int = DEFAULT_STATEMENT_TIMEOUT_MS
    seed: int | None = None
    """PostgreSQL only: ``REPEATABLE`` seed for reproducible samples."""
    chunks: int = 10
    """MySQL only: number of primary-key ranges."""


def _dbapi_category(exc: DBAPIError, dialect: str) -> tuple[ErrorCategory | None, str | None]:
    """Category and normalised code from a driver error, or ``(None, code)``."""
    orig = exc.orig
    if dialect == "postgresql":
        sqlstate = getattr(orig, "sqlstate", None)
        if isinstance(sqlstate, str) and sqlstate:
            if sqlstate in _PG_SQLSTATE:
                return _PG_SQLSTATE[sqlstate], sqlstate
            if sqlstate.startswith("08"):
                return ErrorCategory.CONNECTION, sqlstate
            return None, sqlstate
        # No SQLSTATE. psycopg 3 attaches none to connection-time failures (libpq fails
        # before a result exists), so classify by libpq/server message markers. The
        # message itself (it names the user/database) is never copied anywhere.
        if isinstance(exc, OperationalError):
            message = str(orig).lower()
            for pattern, category, code in _LIBPQ_MARKERS:
                if pattern.search(message):
                    return category, code
            # Refused, DNS, timeout, or a non-English server message: safe default.
            return ErrorCategory.CONNECTION, None
        return None, None
    args = getattr(orig, "args", ())
    errno = args[0] if args and isinstance(args[0], int) else None
    if errno is not None:
        return _MYSQL_ERRNO.get(errno), str(errno)
    return None, None


_DATABASE_KINDS: Final = frozenset({AssetKind.TABLE, AssetKind.VIEW})
_VIEW_NOTE: Final = "views are not sampled: their rows belong to other tables"


class DatabaseConnector(BaseConnector):
    """Shared adapter logic. Subclasses pick the sampler and the source type."""

    capabilities: ClassVar[ConnectorCapabilities] = DATABASE_CAPABILITIES
    sampler_class: ClassVar[type[TableSampler]]

    def __init__(self, config: DatabaseConnectorConfig, *, engine: Engine) -> None:
        if not isinstance(config, DatabaseConnectorConfig):
            raise ConnectorConfigurationError(
                "config must be a DatabaseConnectorConfig", source_type=self.source_type
            )
        self.config = config
        self._engine = engine
        self._account_checked = False
        try:
            self._sampler = self._build_sampler(engine, config)
        except (SamplingError, ValueError) as exc:
            raise ConnectorConfigurationError(
                f"{self.source_type} connector configuration is invalid: {exc}",
                source_type=self.source_type,
                cause_type=type(exc).__name__,
            ) from None

    def _build_sampler(self, engine: Engine, config: DatabaseConnectorConfig) -> TableSampler:
        raise NotImplementedError  # pragma: no cover - subclasses implement

    def _account_can_write(self, conn: Connection) -> bool:
        raise NotImplementedError  # pragma: no cover - subclasses implement

    def __repr__(self) -> str:  # never show the engine (URL contains the user/host)
        return f"{type(self).__name__}()"

    # ------------------------------------------------------------------ errors

    def _translate(self, exc: BaseException, operation: ErrorCategory) -> ConnectorError:
        """Map a native error to a common, secret-free :class:`ConnectorError`."""
        st = self.source_type
        if isinstance(exc, ConnectorError):
            return exc
        if isinstance(exc, (InvalidIdentifierError, SampleLimitError, UnsupportedDialectError)):
            category, detail = ErrorCategory.CONFIGURATION, str(exc)
        elif isinstance(exc, (TableNotFoundError, ColumnNotFoundError)):
            category, detail = ErrorCategory.NOT_FOUND, str(exc)
        elif isinstance(exc, (MissingPrimaryKeyError, UnsupportedPrimaryKeyError)):
            category, detail = ErrorCategory.SAMPLING, str(exc)
        elif isinstance(exc, SamplingQueryError):
            # Already value-free; its driver exception was deliberately not chained.
            category, detail = operation, str(exc)
            return make_error(
                category,
                f"{st} {operation.value} failed: {detail}",
                source_type=st,
                cause_type=exc.cause_type,
            )
        elif isinstance(exc, SamplingError):
            category, detail = operation, str(exc)
        elif isinstance(exc, DBAPIError):
            mapped, code = _dbapi_category(exc, self._sampler.dialect)
            category = mapped or operation
            return make_error(
                category,
                f"{st} {operation.value} failed ({category.value})",
                source_type=st,
                cause_type=type(exc.orig).__name__,
                cause_code=code,
            )
        elif isinstance(exc, SQLAlchemyError):
            category, detail = operation, ""
        else:  # pragma: no cover - only project/SQLAlchemy errors are caught
            category, detail = operation, ""
        message = f"{st} {operation.value} failed" + (f": {detail}" if detail else "")
        return make_error(category, message, source_type=st, cause_type=type(exc).__name__)

    # ------------------------------------------------------------------ helpers

    @contextmanager
    def _read_only(self) -> Iterator[Connection]:
        """Catalog access inside the sampler's read-only transaction; always rolled back.

        The first use checks the account, so no operation can skip the check."""
        with self._engine.connect() as conn:
            try:
                self._sampler._begin_read_only(conn)
                if not self._account_checked:
                    if self._account_can_write(conn):
                        raise make_error(
                            ErrorCategory.AUTHORIZATION,
                            f"{self.source_type} account can change data; "
                            "a read-only account is required",
                            source_type=self.source_type,
                            cause_code=WRITE_ACCESS,
                        )
                    self._account_checked = True
                yield conn
            finally:
                _safe_rollback(conn)

    def _locate(self, asset: AssetRef) -> tuple[str | None, str]:
        if asset.source_type != self.source_type or asset.kind not in _DATABASE_KINDS:
            raise ConnectorConfigurationError(
                f"asset {asset.asset_id} does not belong to this {self.source_type} connector",
                source_type=self.source_type,
            )
        if isinstance(asset.native, tuple) and len(asset.native) == 2:
            schema, table = asset.native
            return schema, table
        return asset.container, asset.name

    def _asset(self, schema: str | None, table: str, kind: AssetKind = AssetKind.TABLE) -> AssetRef:
        return AssetRef(
            source_type=self.source_type,
            asset_id=f"{schema}.{table}" if schema else table,
            kind=kind,
            name=table,
            container=schema,
            native=(schema, table),
        )

    # ------------------------------------------------------------------ operations

    def test_connection(self) -> ConnectionCheck:
        """Open a read-only transaction and run ``SELECT 1``. Never raises."""
        try:
            with self._read_only() as conn:
                conn.execute(text("SELECT 1")).scalar_one()
                version = conn.dialect.server_version_info
        except (SQLAlchemyError, SamplingError, ConnectorError) as exc:
            error = self._translate(exc, ErrorCategory.CONNECTION)
            state = _STATE_FOR_CATEGORY.get(error.category, ConnectionState.ERROR)
            if error.cause_code == WRITE_ACCESS:
                state = ConnectionState.WRITE_ACCESS
            logger.info("%s connection test failed: %s", self.source_type, error.category.value)
            return ConnectionCheck(self.source_type, False, state, _CONNECTION_MESSAGES[state])
        details: dict[str, str] = {"dialect": self._sampler.dialect}
        if version:
            details["server_version"] = ".".join(str(v) for v in version[:2])
        return ConnectionCheck(
            self.source_type,
            True,
            ConnectionState.OK,
            _CONNECTION_MESSAGES[ConnectionState.OK],
            details,
        )

    def list_assets(self, *, limit: int | None = None) -> list[AssetRef]:
        """Tables, views and materialised views in the configured schemas, by name.
        Views have their own kind, so that they are not counted as data of their own."""
        assets: list[AssetRef] = []
        try:
            with self._read_only() as conn:
                insp = sa_inspect(conn)
                schemas = self.config.schemas or (insp.default_schema_name,)
                for schema in schemas:
                    kinds = dict.fromkeys(self._view_names(insp, schema), AssetKind.VIEW)
                    kinds.update(
                        dict.fromkeys(insp.get_table_names(schema=schema), AssetKind.TABLE)
                    )
                    for name in sorted(kinds):
                        if limit is not None and len(assets) >= limit:
                            return assets
                        assets.append(self._asset(schema, name, kinds[name]))
        except (SQLAlchemyError, SamplingError) as exc:
            raise self._translate(exc, ErrorCategory.ASSET_DISCOVERY) from None
        logger.info("Discovered %d %s table(s) and view(s)", len(assets), self.source_type)
        return assets

    def _view_names(self, insp: Inspector, schema: str | None) -> list[str]:
        return insp.get_view_names(schema=schema)

    def get_schema(self, asset: AssetRef) -> AssetSchema:
        schema, table = self._locate(asset)
        try:
            with self._read_only() as conn:
                insp = sa_inspect(conn)
                if not insp.has_table(table, schema=schema):
                    raise TableNotFoundError(
                        f"Table {asset.asset_id} does not exist or is not accessible"
                    )
                columns = insp.get_columns(table, schema=schema)
                pk = tuple(
                    insp.get_pk_constraint(table, schema=schema).get("constrained_columns") or ()
                )
        except (SQLAlchemyError, SamplingError) as exc:
            raise self._translate(exc, ErrorCategory.SCHEMA_DISCOVERY) from None
        fields = tuple(
            FieldInfo(
                name=c["name"],
                data_type=_type_name(c["type"]),
                nullable=c.get("nullable"),
                primary_key=c["name"] in pk,
            )
            for c in columns
        )
        sampleable, notes = (
            (False, (_VIEW_NOTE,))
            if asset.kind is AssetKind.VIEW
            else self._sampleability(columns, pk)
        )
        return AssetSchema(asset=asset, fields=fields, sampleable=sampleable, notes=notes)

    def _sampleability(
        self, columns: list[Any], pk: tuple[str, ...]
    ) -> tuple[bool, tuple[str, ...]]:
        return True, ()

    def sample(self, asset: AssetRef, *, columns: Iterable[str] | None = None) -> SampleBatch:
        schema, table = self._locate(asset)
        if asset.kind is AssetKind.VIEW:
            raise make_error(
                ErrorCategory.UNSUPPORTED_OPERATION,
                f"{self.source_type} {_VIEW_NOTE}",
                source_type=self.source_type,
            )
        try:
            if not self._account_checked:
                with self._read_only():
                    pass
            result = self._sampler.sample(
                table, schema=schema, columns=list(columns) if columns is not None else None
            )
        except (SQLAlchemyError, SamplingError) as exc:
            raise self._translate(exc, ErrorCategory.SAMPLING) from None
        return _batch(asset, result)


def _type_name(sa_type: Any) -> str:
    try:
        return str(sa_type)
    except Exception:  # some dialect-specific types cannot compile without a dialect
        return type(sa_type).__name__


def _batch(asset: AssetRef, result: SampleResult) -> SampleBatch:
    limited = result.row_count >= result.row_limit
    if result.table_empty:
        complete: bool | None = True
    elif result.method.endswith("_full") and not limited:
        complete = True
    else:
        complete = None  # probabilistic / range sample: share of the table unknown
    return SampleBatch(
        asset=asset,
        columns=result.columns,
        rows=result.rows,
        status=ResultStatus.EMPTY if result.table_empty else ResultStatus.OK,
        method=result.method,
        row_limit=result.row_limit,
        limited=limited,
        complete=complete,
    )


class PostgresConnector(DatabaseConnector):
    source_type: ClassVar[str] = "postgresql"
    sampler_class = PostgresSampler

    def _build_sampler(self, engine: Engine, config: DatabaseConnectorConfig) -> TableSampler:
        return PostgresSampler(
            engine,
            max_rows=config.max_rows,
            statement_timeout_ms=config.statement_timeout_ms,
            seed=config.seed,
        )

    def _account_can_write(self, conn: Connection) -> bool:
        return account.postgres_can_write(conn)

    def _view_names(self, insp: Inspector, schema: str | None) -> list[str]:
        return [
            *insp.get_view_names(schema=schema),
            *insp.get_materialized_view_names(schema=schema),
        ]


class MySQLConnector(DatabaseConnector):
    source_type: ClassVar[str] = "mysql"
    sampler_class = MySQLSampler

    def _build_sampler(self, engine: Engine, config: DatabaseConnectorConfig) -> TableSampler:
        return MySQLSampler(
            engine,
            max_rows=config.max_rows,
            statement_timeout_ms=config.statement_timeout_ms,
            chunks=config.chunks,
        )

    def _account_can_write(self, conn: Connection) -> bool:
        return account.mysql_can_write(conn)

    def _sampleability(
        self, columns: list[Any], pk: tuple[str, ...]
    ) -> tuple[bool, tuple[str, ...]]:
        """MySQL range sampling needs a single-column integer primary key."""
        if not pk:
            return False, ("no primary key: primary-key range sampling is not possible",)
        integer = {c["name"] for c in columns if isinstance(c["type"], Integer)}
        if len(pk) != 1 or pk[0] not in integer:
            return False, ("range sampling needs a single-column integer primary key",)
        return True, ()
