# Amazon S3 connector (Scanner Agent)

`agent/connectors/s3/` is a **read-only** connector that discovers objects in one S3
bucket (optionally under a prefix), reads a bounded prefix of supported files, parses
them in memory into the same `columns` / `rows` shape the database samplers produce,
and records bucket-level security posture. It runs inside the client environment. Raw
content never leaves the agent; like every other source, only classifier metadata does.

## Architecture

```
S3ConnectorConfig ──► create_s3_client() ──► ReadOnlyS3Client (allow-list proxy)
 (config.py)           (client.py: boto3                │
                        credential chain)               ▼
                                              S3Connector (connector.py)
   test_connection()    HeadBucket ──────────────► ConnectionResult
   list_assets()        ListObjectsV2 (paginated) ─► [S3ObjectAsset]   metadata only
   sample() / stream()  GetObject + Range ─► formats.parse_content ─► ObjectSample
   get_schema()         (same read) ──────────────► ObjectSchema       names/counts only
   security_posture()   GetBucketLocation / Encryption / PublicAccessBlock (posture.py)
   plan_incremental_scan()  ListObjectsV2 + change_detection.decide ──► ScanPlan
```

| Module               | Responsibility                                                     |
| -------------------- | ------------------------------------------------------------------ |
| `config.py`          | Bucket, prefix, region, profile, byte/row limits, timeouts. No credentials. |
| `client.py`          | boto3 client from the standard credential chain; `ReadOnlyS3Client` guard |
| `connector.py`       | The operations above; AWS error translation                        |
| `formats.py`         | CSV / JSON / JSON Lines / TXT parsing (pure functions)             |
| `change_detection.py`| ETag / last-modified incremental decisions (pure)                  |
| `posture.py`         | Region, default encryption, public access block (explicit status)  |
| `snapshot_store.py`  | Durable local, metadata-only incremental-scan snapshots            |
| `log_safety.py`      | SDK log redaction (holds under explicit DEBUG) + level default     |
| `models.py`          | Result types; `key_ref()` for log-safe object references           |
| `errors.py`          | `S3ConnectorError` hierarchy                                       |

The project had no shared connector interface before Day 6. The S3 connector follows
the conventions of the database samplers in `agent/extractor/`:

* **Dependency injection:** an engine there, a boto3 client here, which keeps it testable.
* **Structured errors:** a typed exception hierarchy whose messages never contain values.
* **Hidden raw content:** frozen result types that keep raw content out of `repr()`.
* **Double caps:** every limit is enforced in the request and again when the data is read.
* **Metadata-only logs.**

`ObjectSample.rows` / `.columns` plug straight into
`agent.classifier.findings.build_findings`.

## Credentials and configuration

No access key is ever passed in code or stored in configuration. boto3's standard
provider chain resolves credentials, in this order:

1. environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
   `AWS_SESSION_TOKEN`);
2. shared config and credentials files (`~/.aws/config`, `~/.aws/credentials`), with an
   optional named profile;
3. container credentials (ECS/EKS) and EC2 instance-profile IAM roles.

```python
from agent.connectors.s3 import S3Connector, S3ConnectorConfig

config = S3ConnectorConfig(
    bucket="example-bucket", prefix="exports/", region="ap-south-1", profile="scanner-readonly"
)  # or S3ConnectorConfig.from_env()
connector = S3Connector(config)
```

`S3ConnectorConfig.from_env()` reads `S3_BUCKET`, `S3_PREFIX`, `S3_MAX_OBJECT_BYTES`,
`S3_MAX_ROWS`, `AWS_REGION` / `AWS_DEFAULT_REGION` and `AWS_PROFILE`. It never reads
credential variables; those are left to boto3. Client timeouts default to connect 10 s,
read 30 s, and 3 attempts in standard retry mode.

## Required AWS permissions (read-only)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation",
                 "s3:GetEncryptionConfiguration", "s3:GetBucketPublicAccessBlock"],
      "Resource": "arn:aws:s3:::example-bucket" },
    { "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::example-bucket/exports/*" }
  ]
}
```

`HeadBucket` (connection test) requires `s3:ListBucket`. If objects use SSE-KMS, the
role also needs `kms:Decrypt` on that key. **Do not grant write permissions.**

In addition to IAM, the code only uses an allow-list of read operations. They are
`HeadBucket`, `ListObjectsV2`, `GetObject`, `HeadObject`, `GetBucketLocation`,
`GetBucketEncryption` and `GetPublicAccessBlock`. Any other client attribute (such as
`put_object`, `delete_object`, `copy_object` or `upload_file`) raises
`S3ReadOnlyViolationError`.

## Discovery: `list_assets()`

`ListObjectsV2` with the paginator (`page_size`, default 1000), so buckets of any size
are handled. Each `S3ObjectAsset` records:

| Field           | Source / notes                                                       |
| --------------- | -------------------------------------------------------------------- |
| `bucket`        | configuration                                                        |
| `key`           | object key; **hidden from `repr()`**; logs use `key_ref` instead     |
| `file_name`     | last path segment                                                    |
| `file_extension`| lower-case, without the dot (`""` when none)                         |
| `size_bytes`    | `Size`                                                               |
| `etag`          | `ETag` with quotes stripped; an opaque change identifier             |
| `last_modified` | `LastModified`, timezone-aware UTC                                   |
| `content_type`  | not returned by `ListObjectsV2`; filled from `GetObject` when sampled |
| `storage_class` | `StorageClass`                                                       |

Zero-byte "folder" markers (keys ending in `/`) are skipped. No content is downloaded.

## Supported formats and schema: `get_schema()` / `sample()`

| Extension               | Format     | Columns                                    |
| ----------------------- | ---------- | ------------------------------------------ |
| `.csv`                  | CSV        | header row (delimiter sniffed: `, ; \t |`) |
| `.json`                 | JSON       | flattened field paths (`customer.email`, `phones[]`) |
| `.jsonl`, `.ndjson`     | JSON Lines | flattened field paths across records       |
| `.txt`                  | text       | `("line",)`, one row per non-empty line    |
| anything else           | unsupported | not downloaded; status `unsupported`      |

`ObjectSchema` holds format, parse status, columns, record count, bytes read, object
size, `cap_hit`, `row_cap_hit`, content type, UTF-8 decode problems and value-free notes.
**It never contains values:**

* **CSV header heuristic.** A CSV header row is used only if no cell "looks like a
  value": at least half digits, an `@`, 4+ consecutive digits, an upper-case code of
  8+ characters, or any detector match. Otherwise the file is treated as headerless
  (`column_1` …) and the first row is kept as data.
* **JSON keys.** Value-like JSON keys become `*` in field paths (a document keyed by
  phone numbers gives `*.email`).
* **Over-masking.** The heuristic is deliberately broad, so names like `revenue_2024`
  are masked too. That costs a column name, never a value.

Parse statuses: `ok`, `partial` (cut by the byte limit; only complete records used),
`truncated_unparseable` (a single JSON document cut by the limit; **not parsed**),
`malformed` (records before the error kept and reported), `empty`, `unsupported`.
Malformed CSV and JSON never raise; they are reported in the schema. Bad JSON Lines are
skipped and counted. Invalid UTF-8 bytes are replaced and flagged.

Rows per object are capped at `max_rows` (default and maximum 1,000, the same cap as the
database samplers). `row_cap_hit` reports when more were available.

`stream(assets)` samples objects one at a time. Objects deleted after listing are
skipped with a log entry.

## Byte limit and `cap_hit`

* `max_object_bytes`: default **5 MiB**, configurable up to 64 MiB.
* **Bounded request:** `GetObject` asks for `Range: bytes=0-<limit>`, which is one byte
  more than the limit, so an oversized object is detected even if the listed size is
  stale.
* **Bounded read:** the body read is bounded to `limit + 1` bytes too, so an object is
  never fully downloaded even if a server ignored the range.
* **Setting `cap_hit`:** it is `True` when the object is larger than the limit (from
  `Content-Range` total, or more than `limit` bytes received) and `False` otherwise.
  Only `limit` bytes are ever parsed.
* **What is used after a cut:** CSV, JSON Lines and TXT use only complete records before
  the cut. A cut multi-byte UTF-8 character is dropped, not replaced. A cut JSON
  document is reported as `truncated_unparseable` rather than half-parsed.
* **Empty objects:** zero-byte objects are not requested. An `InvalidRange` reply (the
  object became empty) is treated as empty.

## Incremental scanning

`change_detection.decide(previous, current)` is a pure function, unit-tested on its own:

| Previous metadata                               | Decision               | Scan? |
| ----------------------------------------------- | ---------------------- | ----- |
| none, or both values missing                    | `new`                  | yes   |
| ETag differs                                    | `etag_changed`         | yes   |
| last-modified differs                           | `modified`             | yes   |
| a value present now was missing before          | `incomplete_previous_metadata` | yes |
| ETag and last-modified equal                    | `unchanged`            | skip  |

* **ETag** is compared as an opaque string, after stripping quotes and whitespace. It is
  not assumed to be an MD5; multipart and SSE-KMS ETags aren't.
* **Timestamps** are normalised to timezone-aware UTC and truncated to whole seconds
  (S3's precision). A naive value is read as UTC, and ISO strings are accepted, so
  serialisation round-trips don't cause false rescans.
* **The connector method** `plan_incremental_scan(previous)` lists objects and returns
  a `ScanPlan` with `to_scan`, `skipped`, `removed_keys` and value-free `counts()`.
* **In-memory snapshots** are built with `snapshot_of(assets)` and serialised with
  `snapshot_to_dict` / `snapshot_from_dict`. Malformed entries load as "new".

### Durable local snapshots (survive agent restarts)

`LocalSnapshotStore` (`snapshot_store.py`) persists the incremental state on the
agent host, so a restart does not force a full rescan. It needs no Core database
migration, and nothing leaves the client environment.

```python
from agent.connectors.s3 import LocalSnapshotStore

store = LocalSnapshotStore()  # default per-user directory
plan = connector.plan_incremental_scan_from_store(store)
# ... scan plan.to_scan, collect the assets scanned successfully ...
connector.save_snapshot(store, scanned_ok + plan.skipped)
```

| Aspect          | Behaviour                                                              |
| --------------- | ---------------------------------------------------------------------- |
| Content         | Per object: ETag and last-modified (UTC) only. No content, credentials, keys, bucket or prefix names |
| Object identity | `HMAC-SHA256(secret, bucket + NUL + key)`. The 32-byte random secret is created once per store in `.snapshot-key`. A keyed MAC is used because a plain hash of a key such as `customers/9876543210/…` could be brute-forced |
| File name       | `s3-<digest of bucket + prefix>.json`; one file per bucket + prefix    |
| Location        | `DPDPA_AGENT_STATE_DIR/s3-snapshots`, else `%LOCALAPPDATA%\dpdpa-agent\s3-snapshots` (Windows) or `$XDG_STATE_HOME` / `~/.local/state/dpdpa-agent/s3-snapshots` |
| Permissions     | POSIX: directory `0700`, files `0600`. Windows: POSIX modes do not apply; protection comes from the per-user profile directory's ACLs. A custom `DPDPA_AGENT_STATE_DIR` must be equally restricted |
| Writes          | Temporary file in the same directory, fsync, then atomic `os.replace`. A crash leaves the old or the new snapshot, never a torn one. Write failures raise `SnapshotStoreError` (no path, no keys) |
| Loading         | Missing, corrupt, other-version or other-scope files, or a lost secret, load as "no snapshot". Every object is then rescanned, never wrongly skipped |
| Removed objects | Counted (`ScanPlan.removed_unnamed`, included in `counts()["removed"]`) but not named, because keys are not stored |

Save only after a scan, including only objects that were scanned successfully or skipped
as unchanged, so failed objects are retried. Two agents sharing one directory are safe
from torn files, but the last writer wins.

**Central persistence (not done):** the Core's `data_assets` table has no ETag or
last-modified columns. Storing incremental state centrally would need a migration and is
not required for restart safety.

## Security posture: `security_posture()`

| Check                | API                     | Recorded                                       |
| -------------------- | ----------------------- | ---------------------------------------------- |
| Region               | `GetBucketLocation`     | region; `None`/`""` → `us-east-1`, legacy `EU` → `eu-west-1` |
| Default encryption   | `GetBucketEncryption`   | configured? algorithm(s) (`AES256`, `aws:kms`, `aws:kms:dsse`), bucket key. **KMS key IDs are never read into the result.** |
| Public access block  | `GetPublicAccessBlock`  | `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets` |

Each check reports `configured`, `not_configured` (S3 says no bucket-level
configuration) or `unknown` (access denied, network or other error, with the error
code). A failing check never raises, so posture can't break discovery.

### Public access block: explicit status, not an exposure verdict

`PublicAccessBlockPosture` has two status fields:

* `status` (`CheckStatus`): whether the configuration could be read
  (`configured` / `not_configured` / `unknown`);
* `block_status` (`PublicAccessBlockStatus`): what the **bucket-level** settings say.

| `block_status`          | Meaning                                                       |
| ----------------------- | ------------------------------------------------------------- |
| `all_settings_enabled`  | all four bucket-level settings are true                       |
| `partially_enabled`     | some, not all, are true (a missing setting counts as off)     |
| `all_settings_disabled` | a configuration exists, all four are false                    |
| `not_configured`        | no bucket-level configuration exists                          |
| `unknown`               | could not be read (for example, access denied; `error_code` is kept) |

**Limitations: what the status does not mean.**

* `all_settings_enabled` is **not a guarantee that the bucket is private.** It does not
  cover:
  * objects served through **access points** with their own policies;
  * **CloudFront** (or other) distributions that fetch objects and serve them publicly;
  * **presigned URLs**;
  * **cross-account grants** that S3 does not classify as "public";
  * the **account-level** block;
  * **changes after the check** (it is a point-in-time read).
* `not_configured` and `all_settings_disabled` are **not evidence of public access**.
  An account-level block may apply, and the bucket policy and ACLs may grant nothing
  public.

The connector makes no exposure verdict and does not derive `data_assets.public_access`
from this check; that column stays `NULL` (unknown). A real exposure assessment would
also need `GetBucketPolicyStatus`, ACLs, the account-level block (`s3control`), access
points and Object Ownership. That is future work.

* `encrypted_at_rest_flag()` returns `True` when default encryption is configured, and
  `None` otherwise. Per-object encryption is not inspected.

## Errors and logging

| AWS error / condition                                        | Raised as                  |
| ------------------------------------------------------------ | -------------------------- |
| `NoSuchBucket`, `404` (HeadBucket)                           | `S3BucketNotFoundError`    |
| `AccessDenied`, `403`, `AllAccessDisabled`                   | `S3AccessDeniedError`      |
| `InvalidAccessKeyId`, `SignatureDoesNotMatch`, `ExpiredToken`, no credentials | `S3CredentialsError` |
| `NoSuchKey`                                                  | `S3ObjectNotFoundError`    |
| endpoint unreachable, connect/read timeout, connection closed | `S3NetworkError`          |
| anything else                                                | `S3ConnectorError` (`aws:<code>`) |

`test_connection()` returns a `ConnectionResult` (`ok`, `status`, generic `message`,
region) instead of raising.

* **What messages contain:** the bucket, a `key_ref` (extension plus a 12-character
  SHA-256 fingerprint of the key, e.g. `obj:3f2a9c1b04d5.csv`) and the normalised AWS
  error code.
* **What they never contain:** object keys, content, credentials or raw AWS messages.
  The original exception is not chained.
* **SDK logging** (`log_safety.py`). At DEBUG, `botocore` logs request parameters
  (including `Key`) and response bodies (a listing contains every key), and `urllib3`
  logs request lines (`GET /<key> HTTP/1.1`) and retry URLs (some at WARNING). Unless
  `protect_sdk_debug_logs=False` / `S3_PROTECT_SDK_DEBUG_LOGS=false`, the connector
  applies two layers:
  1. **Redaction filter, which holds whatever log level is configured.** It is attached
     to every logger under `botocore`, `boto3`, `s3transfer`,
     `urllib3.connectionpool` and `urllib3.util.retry`:
     * **DEBUG records** keep their logger name, level and timestamp, but the message
       becomes a fixed notice (*"AWS SDK debug output redacted …"*). Arguments,
       exception text and stack information are dropped. This also applies when DEBUG
       is set explicitly on these loggers or on the root logger.
     * **INFO+ records** are kept. Any object key or prefix this agent used (raw or
       URL-encoded) is replaced by its `key_ref`.
     * The filter is re-attached before every S3 operation, so loggers botocore creates
       lazily are covered, and it is attached only once per logger.
  2. **Level default:** `botocore` and `urllib3.connectionpool` are set to INFO while
     their level is `NOTSET`, which avoids the cost of building redacted DEBUG records.
     Explicit levels are kept, and an explicit DEBUG level logs a one-time notice that
     its output is redacted.

  Not touched: the root logger, handlers, formatters, other `urllib3` loggers and
  unrelated libraries. Other code in the agent process that uses these SDK loggers also
  gets redacted DEBUG output; that is deliberate. Creating a `ReadOnlyS3Client` has no
  logging side effect. The opt-out disables both layers and is meant only for local
  debugging with synthetic data.

## Known limitations

* **Formats:** only CSV, JSON, JSON Lines and TXT are parsed. Parquet, Excel, PDF,
  images, compressed (`.gz`) and other formats are listed but not sampled. Scanned PDFs
  and log files remain on the roadmap.
* **Prefix sampling:** only the first `max_object_bytes` of an object are classified, so
  personal data located later in a large file is not seen. `cap_hit` makes this visible.
* **Encoding:** UTF-8 only (with BOM handling). Other encodings are decoded with
  replacement characters and flagged.
* **Content type:** it is only known after a read; `list_assets()` does not issue a
  `HeadObject` per object.
* **Persistence:** incremental snapshots persist locally on the agent host (restart-safe),
  not in the Core. Removed objects are counted, not named.
* **Posture coverage:** account-level public access blocks, bucket policy status, ACLs,
  access points, object ownership, versioning and per-object encryption are not checked.
  No public/private verdict is made.
* **Partitions:** one bucket and prefix per connector instance; S3 Express directory
  buckets and access points are not specifically handled.
* **Header heuristic:** value-like header detection may over-mask column names.

## Tests

```powershell
uv run python -m pytest tests/unit/test_s3_formats.py tests/unit/test_s3_change_detection.py `
    tests/unit/test_s3_connector.py tests/unit/test_s3_posture.py tests/unit/test_s3_client_and_security.py `
    tests/unit/test_s3_snapshot_store.py tests/unit/test_s3_logging.py
```

* **Tooling:** botocore's built-in `Stubber` with an **unsigned** client, so there are
  no credentials and no network. No AWS account or real bucket is used, and all content
  is synthetic.
* **Coverage:**
  * connection success and failures, discovery and pagination;
  * CSV, JSON and TXT parsing, unsupported formats, the byte cap, malformed and truncated
    content;
  * all incremental-scan cases;
  * posture configured, not configured and unknown;
  * the read-only guard;
  * leakage: sentinel PII, sentinel keys and fake credentials are absent from logs,
    schemas, reprs and errors.
