# Connector architecture (Scanner Agent)

`agent/connectors/` defines one contract for every data source the Scanner Agent reads,
a programmatic **capability model**, an explicit **registry**, and a common **error
hierarchy**. The existing implementations are integrated through thin **adapters**:
the PostgreSQL/MySQL samplers (`agent/extractor/sampler.py`) and the S3 connector
(`agent/connectors/s3/`). Neither is rewritten.

## Why a common architecture

Until Day 7 the three sources had unrelated interfaces:

| Aspect              | PostgreSQL / MySQL samplers                 | S3 connector                         |
| ------------------- | ------------------------------------------- | ------------------------------------ |
| Connection test     | none                                        | `test_connection()` → `ConnectionResult` |
| Asset discovery     | none (catalog lookup only inside `sample`)  | `list_assets()` → `S3ObjectAsset`    |
| Schema discovery    | none public (private `_describe_table`)     | `get_schema()` → `ObjectSchema`      |
| Sampling            | `sample(table, schema, columns)` → `SampleResult` | `sample(asset)` → `ObjectSample` |
| Streaming           | none                                        | `stream(assets)`                     |
| Incremental / posture | none                                      | yes                                  |
| Errors              | `SamplingError` hierarchy                   | `S3ConnectorError` hierarchy         |
| Limits              | 1,000-row cap                               | byte cap (5 MiB) + row cap           |

The coming scan orchestration needs to drive any source the same way: discover assets,
read their schema, sample them, feed the classifier, and handle failures by category,
without per-source branches.

## Contract (`contract.py`)

`BaseConnector` is a small abstract base. **Every operation has a default that raises
`UnsupportedOperationError`**, so a connector overrides only what its source supports
and declares exactly those operations in `capabilities`. No connector is forced to fake
an operation.

| Operation                         | Returns                | Notes                                         |
| --------------------------------- | ---------------------- | --------------------------------------------- |
| `test_connection()`               | `ConnectionCheck`      | never raises; `state` + generic safe `message` |
| `list_assets(*, limit=None)`      | `list[AssetRef]`       | metadata only, no content                     |
| `get_schema(asset)`               | `AssetSchema`          | field names/types, `sampleable`, notes; never values |
| `sample(asset, *, columns=None)`  | `SampleBatch`          | bounded, in memory; classifier-ready          |
| `stream(assets)`                  | `Iterator[SampleBatch]`| one asset at a time                           |
| `security_posture()`              | source-specific object | e.g. S3 `BucketSecurityPosture`               |

Common models:

* **`ConnectionCheck`:** `ok`, `state` (`ok`, `authentication_failed`, `access_denied`,
  `not_found`, `unreachable`, `error`), `message`, and `details` (safe facts only, such
  as dialect, server version or region; never hosts, users or secrets).
* **`AssetRef`:** `source_type`, `asset_id`, `kind` (`table` / `object`), `container`
  (schema or bucket), size, ETag, last-modified, and `native` (the adapter's own object).
  * `asset_id` is always **log-safe**: `schema.table`, or an S3 `key_ref` fingerprint.
  * `name` and `native` are excluded from `repr()`, because file names and object keys
    can contain personal data.
* **`AssetSchema`:** `fields` (`FieldInfo`: name, type, nullable, primary key),
  `status`, `format`, `sampleable` (for example, MySQL tables without a single integer
  primary key) and value-free `notes`.
* **`SampleBatch`:** `columns`, `rows` (excluded from `repr()`), `status` (`ok`,
  `partial`, `truncated_unparseable`, `malformed`, `empty`, `unsupported`), `method`
  and `row_limit`, plus two flags:
  * **`limited`:** a row or byte cap stopped reading.
  * **`complete`:** `True` means the whole asset was read and `False` means only part of
    it. `None` means it can't be known; a probabilistic database sample covers an
    unknown share of the table, so this is stated rather than guessed.

`SampleBatch.rows` / `.columns` go straight to `agent.classifier.findings.build_findings`.

## Capability model

`Capability` enum: `test_connection`, `list_assets`, `get_schema`, `sample`, `stream`,
`incremental`, `security_posture`.

* **Declaration:** each connector class declares `ConnectorCapabilities` (a frozen set).
* **Querying:** `registry.capabilities(type)`, `registry.capability_matrix()`,
  `registry.supporting(capability)` and `connector.supports(capability)`.
* **Enforced honesty:** the registry refuses a connector whose declared capabilities
  don't match the operations it actually overrides.

Actual capabilities, from the implementations as they exist:

| Capability            | PostgreSQL | MySQL | S3  | Basis                                               |
| --------------------- | :--------: | :---: | :-: | --------------------------------------------------- |
| Connection test       | ✅ | ✅ | ✅ | DB: new read-only `SELECT 1`; S3: existing `HeadBucket` |
| Asset discovery       | ✅ | ✅ | ✅ | DB: new read-only catalog read (tables); S3: existing paginated listing |
| Schema discovery      | ✅ | ✅ | ✅ | DB: new read-only catalog read; S3: existing value-free parsing |
| Sampling              | ✅ | ✅ | ✅ | existing samplers / S3 bounded `GetObject`, unchanged |
| Streaming             | ❌ | ❌ | ✅ | only S3 had it; not invented for databases          |
| Incremental detection | ❌ | ❌ | ✅ | S3 ETag/last-modified + local HMAC snapshots        |
| Security posture      | ❌ | ❌ | ✅ | S3 region / encryption / public-access-block        |

## Registry (`registry.py`)

```python
from agent.connectors.registry import build_default_registry
from agent.connectors.database import DatabaseConnectorConfig

registry = build_default_registry()  # no connections, no clients
registry.list_types()  # ['mysql', 'postgresql', 's3']
registry.capability_matrix()  # {'mysql': {'test_connection': True, ...}, ...}
pg = registry.create("postgresql", DatabaseConnectorConfig(schemas=("public",)), engine=engine)
```

* **Explicit registration.** `BUILTIN_SPECS` names the three classes directly. There
  are no entry points, plugin discovery or dynamic imports, and no external code is
  executed.
* **No side effects.** Importing the module and building a registry create no engine,
  connection or AWS client. A test proves this in a fresh interpreter where any socket
  connect, `create_engine` or boto3 client creation raises.
* **`register(spec)`** rejects duplicates (`DuplicateConnectorError`), source-type
  mismatches, non-`BaseConnector` classes, and capability declarations that don't match
  the implemented operations.
* **`get(type)`** is case-insensitive. Unknown types raise `UnknownConnectorTypeError`,
  which lists the supported types.
* **`create(type, config, **dependencies)`** checks the config type and the dependency
  names, then constructs the connector:
  * PostgreSQL/MySQL need `engine` (an SQLAlchemy `Engine`).
  * S3 optionally takes `client` (for example a stubbed client) and `snapshot_store`.
* **Independent registries:** each `build_default_registry()` call returns a new,
  independent registry (no global mutable state).

## PostgreSQL and MySQL adapters (`database.py`)

`PostgresConnector` / `MySQLConnector`, configured by `DatabaseConnectorConfig`
(`schemas`, `max_rows`, `statement_timeout_ms`, `seed` for PostgreSQL, `chunks` for
MySQL). The config holds no credentials and no URL; the engine is passed in explicitly.

* **Sampling is pure delegation** to the unchanged `PostgresSampler` / `MySQLSampler`.
  Integration tests show the adapter returns exactly the same rows and method as the
  sampler called directly.
* **New catalog reads** (connection test, table listing, schema) run inside **the
  sampler's own read-only transaction setup** (`_begin_read_only`: PostgreSQL
  `postgresql_readonly` plus statement timeout; MySQL `START TRANSACTION READ ONLY`).
  They are always rolled back and issue only catalog `SELECT` / `SHOW` statements.
* **Read-only account required (Day 25).** The first use of a connector checks what the
  account may do (`account.py`). If it can change data, `test_connection` reports `write_access`
  and every other operation fails with `authorization` / `write_access`:
  * PostgreSQL: superuser, `CREATEROLE`, `pg_write_server_files`,
    `pg_execute_server_program`, or any right to insert, update, delete or truncate on
    any table or view, also through `PUBLIC`, a single column or a role it can switch to.
    `pg_read_all_data` is fine.
  * MySQL: any privilege beyond `SELECT`, `SHOW VIEW`, `REFERENCES` and a few that only show
    information. Rights of roles count even when the role is not active.
  * Not checked: a right to create new objects in PostgreSQL, and functions that write with
    their owner's rights.
* **Query rate limit (Day 25).** `QueryThrottle` (`throttle.py`) is attached to the engine by the
  caller. The agent keeps one per source.
* **Views and materialised views are listed as `view`** (Day 25), so they are not counted as
  tables. They have a schema but are not sampled: their rows belong to other tables.
* **MySQL `sampleable`:** `get_schema` flags a table as not sampleable, with a reason,
  when it lacks a single-column integer primary key.
* **`complete` flag:** `True` for empty tables and for MySQL/PostgreSQL "full" reads
  below the cap. `None` for probabilistic or range samples.
* **MySQL read-only caveat:** a `READ ONLY` transaction blocks data changes (error 1792)
  but not DDL, because MySQL implicitly commits before DDL. The adapters never issue
  DDL, and the database account must be read-only (`SELECT`, `SHOW VIEW` only).

## S3 adapter (`s3_adapter.py`)

`S3SourceConnector` wraps the existing `S3Connector` (`connector.native`). Everything
security-relevant is delegated unchanged:

* boto3's standard credential chain, or an injected client;
* the `ReadOnlyS3Client` operation allow-list;
* the byte cap and `cap_hit` (`SampleBatch.limited`), and the row cap;
* AWS SDK log redaction;
* security posture (returns the native `BucketSecurityPosture`, explicit
  `block_status`).

Adapter behaviour:

* **Assets:** `asset_id` is the object's `key_ref`; the real key is only in
  `AssetRef.native`.
* **Column selection** isn't supported for objects, so passing `columns` raises
  `UnsupportedOperationError`.
* **Streaming** goes one object at a time, with the same skip-if-deleted semantics, and
  each batch stays paired with its own asset.
* **Incremental:** with a `snapshot_store` dependency, `plan_incremental()` and
  `save_snapshot(assets)` use the local HMAC-keyed snapshot store. Without one, they
  raise a configuration error.

## Error handling (`errors.py`)

All adapters raise `ConnectorError` subclasses with a `category`:

| Category                | Class                           | Typical cause                               |
| ----------------------- | ------------------------------- | ------------------------------------------- |
| `configuration`         | `ConnectorConfigurationError`   | wrong config/dependency, bad identifier, unknown or duplicate type |
| `connection`            | `ConnectorConnectionError`      | unreachable, timeout, refused               |
| `authentication`        | `ConnectorAuthenticationError`  | bad password, unknown role, invalid AWS key or signature |
| `authorization`         | `ConnectorAuthorizationError`   | missing privilege, S3 `AccessDenied`        |
| `not_found`             | `ConnectorNotFoundError`        | database, table, column, bucket or object missing |
| `asset_discovery` / `schema_discovery` / `sampling` | … | operation failed for another reason |
| `unsupported_operation` | `UnsupportedOperationError`     | capability not offered                      |

How native errors are mapped:

* **The project's own errors** (sampler and S3 errors, already value-free): category
  from their type, and their message is kept as detail.
* **PostgreSQL driver errors:** by SQLSTATE (`28P01` / `28000` → authentication,
  `42501` → authorization, `3D000` / `42P01` / … → not found, `08xxx` → connection).
  psycopg 3 attaches **no SQLSTATE to connection-time failures**, so those are
  classified by libpq message markers (password or role authentication, `pg_hba.conf`,
  missing database, CONNECT denied). The message text is never copied, and the marker
  becomes `cause_code` (for example `libpq:authentication_failed`). Non-English server
  messages fall back to `connection`.
* **MySQL driver errors:** by error number (`1045` → authentication; `1044` / `1142` /
  `1143` / `1227` → authorization; `1049` / `1146` / `1054` → not found; `2002`–`2013` →
  connection).
* **Anything else:** the category of the operation that failed.

Secret safety:

* No raw driver or AWS message is ever placed in an error: these can contain the user,
  host, database name or request parameters.
* The original exception is **not chained** (`from None`). Its class and a normalised
  code are kept as `cause_type` / `cause_code`.
* Adapter `repr()` never shows the engine, which would contain the URL.
* Tests check real wrong-password and unknown-database errors against live PostgreSQL
  and MySQL for the absence of the password, user, host and database name.

## Adding a connector

1. Subclass `BaseConnector`; set `source_type` (lower-case) and `capabilities`.
2. Override only the operations the source supports; return the common models. Keep
   raw content out of `repr()`, make `asset_id` log-safe, and read only.
3. Translate native errors with `make_error(category, message, …)`. Never include raw
   third-party messages, credentials or values, and raise `from None`.
4. Add a `ConnectorSpec` (config type, required/optional dependencies) to
   `BUILTIN_SPECS`, or pass it to `build_default_registry(extra=…)`.
5. Tests:
   * the registry's capability check passes;
   * the unsupported operations raise `UnsupportedOperationError`;
   * errors map to the right categories without secrets;
   * no PII appears in logs or results (`tests/pii_sentinels.py`);
   * importing the module opens no connections.

## Security requirements (unchanged from Days 3–6, now uniform)

* **Read-only everywhere:**
  * databases: read-only transactions, plus a read-only account (checked);
  * S3: the operation allow-list, plus a read-only IAM policy.
* **Bounded reads:** 1,000 rows; the S3 byte cap.
* **Raw values stay in memory** and are excluded from `repr()`. They never reach logs,
  errors or the Core.
* **No credentials in configuration objects**: engines and boto3 clients are supplied
  by the caller or by the standard AWS chain.
* **Object keys appear only as `key_ref`**, and AWS SDK logs are redacted.

## Known limitations

* **No database streaming, incremental detection or posture.** These were not
  implemented before Day 7 and are not invented here; the capability flags say so.
* **Views are listed but not sampled.**
* **Schema types are dialect type names** (`TEXT`, `VARCHAR(100)`, …), not a unified
  type system.
* **libpq message classification is English-only**; other locales report connection
  failures as `connection`.
* **MySQL read-only transactions do not block DDL** (see above); rely on a read-only
  account.
* **The registry is in-process only**; there is no persistence of registered types or
  instances. Scan orchestration that drives it is future work.
