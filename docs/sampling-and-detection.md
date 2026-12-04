# Sampling and pattern detection (Scanner Agent)

Both components run **inside the client environment** (`agent/`). Sampled values exist
only in process memory: they are never logged, never written to disk or a database, and
never sent to the Central Core. Only counts and categories leave this layer.

```
source DB ──► agent.extractor (sampler) ──► rows in memory ──► agent.classifier
              ≤ 1,000 rows, read-only                         detectors + match counter
                                                                    │
                                                                    ▼
                                                  per-column counts (no values)
```

## Sampler: `agent/extractor/`

```python
from sqlalchemy import create_engine
from agent.extractor import create_sampler

# Use a read-only database user for the source.
engine = create_engine("postgresql+psycopg://scanner_ro:...@db-host/crm")
sampler = create_sampler(engine)  # PostgresSampler or MySQLSampler
result = sampler.sample("customers", schema="public", columns=["email", "phone"])

result.columns  # ("email", "phone")
result.rows  # list of tuples, at most 1,000. Raw values: keep in memory only.
result.row_count, result.method, result.table_empty
```

The sampler takes a SQLAlchemy `Engine` for the **source** database. That is a client
system, so it is configured separately from the Core's own `DATABASE_URL`
(`backend/store/database.py`).

### Guarantees

| Guarantee       | How                                                                                       |
| --------------- | ----------------------------------------------------------------------------------------- |
| 1,000-row cap   | `HARD_MAX_SAMPLE_ROWS = 1000`. `max_rows` above it raises `SampleLimitError`. Enforced by SQL `LIMIT` and again by `fetchmany(limit)`. |
| Read-only       | PostgreSQL: `postgresql_readonly` connection option (a `READ ONLY` transaction). MySQL: `START TRANSACTION READ ONLY`. Every transaction is rolled back. Only `SELECT` is issued. |
| Timeouts        | PostgreSQL: `statement_timeout` set locally on the transaction. MySQL: `MAX_EXECUTION_TIME` optimizer hint. Default 30 s. |
| Safe SQL        | Schema, table and column names must match `[A-Za-z_][A-Za-z0-9_$]{0,62}` and are then quoted. All values are bind parameters. |
| No value leaks  | Logs carry table name, row count and method only. `SampleResult.rows` is hidden from `repr()`. Driver errors are re-raised as `SamplingQueryError` **without** the driver exception chained, because driver messages may echo values. |

Defence in depth: the read-only transaction is not a substitute for a read-only database
account. Grant the scanner `SELECT` only.

### PostgreSQL: `TABLESAMPLE BERNOULLI`

```sql
SELECT "email", "phone" FROM "public"."customers"
TABLESAMPLE BERNOULLI (CAST(:pct AS real)) LIMIT :limit
```

* `pct = limit × 1.25 / reltuples × 100`, capped at 100. The 1.25 oversample makes it
  likely that `LIMIT` is reached, and the scan stops there.
* Unknown statistics (`reltuples` ≤ 0, for example a never-analysed table) → 100%, still
  bounded by `LIMIT`.
* If a sub-100% sample returns nothing (stale statistics on a now-small table), one
  bounded retry runs at 100% (`method = "postgresql_tablesample_bernoulli_full"`).
* A 100% sample with no rows means the table is empty (`table_empty = True`).
* `PostgresSampler(engine, seed=42)` adds `REPEATABLE (42)` for reproducible samples.
* No primary key is needed.

### MySQL / MariaDB: primary-key ranges

Requires a **single-column integer primary key**.

1. `SELECT MIN(pk), MAX(pk)`. `NULL` means the table is empty.
2. If the key span is no larger than the limit, the whole (small) table is read with
   `WHERE pk BETWEEN … ORDER BY pk LIMIT n`.
3. Otherwise the key span is split into `chunks` (default 10) buckets. In each bucket a
   random start key is chosen, early enough that a run over dense keys fits inside the
   bucket. Then `WHERE pk >= :start ORDER BY pk LIMIT ceil(limit/chunks)` is read (an index
   range scan). Rows from overlapping runs are de-duplicated. Tables with large key gaps
   (deleted rows) can yield fewer than `limit` rows; the cap is never exceeded.

`ORDER BY RAND()` is never used. Tables without a primary key raise
`MissingPrimaryKeyError`. Composite or non-integer keys raise `UnsupportedPrimaryKeyError`.
Callers should record these tables as "not sampled" rather than fall back to a full scan.

### Exceptions (`agent/extractor/errors.py`)

All exceptions derive from `SamplingError`: `InvalidIdentifierError`, `SampleLimitError`,
`UnsupportedDialectError`, `TableNotFoundError`, `ColumnNotFoundError`,
`MissingPrimaryKeyError`, `UnsupportedPrimaryKeyError` and `SamplingQueryError`
(`.cause_type` holds the driver error class name). Messages contain identifiers only,
never values.

## Pattern detectors: `agent/classifier/detectors/`

There is one module per category. Each exposes a compiled `*_PATTERN` and a
`*_DETECTOR` (`RegexDetector`). All patterns use `re.ASCII`, so `\d` means `[0-9]` only.

| Category (`PIICategory`) | Module             | Pattern                                                                  |
| ------------------------ | ------------------ | ------------------------------------------------------------------------ |
| `aadhaar`                | `aadhaar.py`       | `\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b`                                         |
| `pan`                    | `pan.py`           | `\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b`                                |
| `indian_mobile`          | `indian_mobile.py` | `(?<!\d)(?:\+91[\-\s]?\|0)?[6-9]\d{9}\b`                                  |
| `email`                  | `email.py`         | RFC 5322 dot-atom local part (≤ 64 chars) `@` dotted domain + alphabetic TLD |
| `ifsc`                   | `ifsc.py`          | `\b[A-Z]{4}0[A-Z0-9]{6}\b`                                               |
| `gstin`                  | `gstin.py`         | `\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b`                           |
| `card_number`            | `card_number.py`   | `(?<!\w)(?<!\d[ -])\d(?:[ -]?\d){12,18}(?!\w)(?![ -]\d)`                  |

```python
from agent.classifier.detectors import PAN_DETECTOR, DEFAULT_DETECTORS

PAN_DETECTOR.find_all(text)  # [PatternMatch(category, start, end, value)]
PAN_DETECTOR.find_spans(text)  # [(start, end), ...]: positions only
PAN_DETECTOR.search(text)  # bool
PAN_DETECTOR.count(text)  # int
```

`PatternMatch.value` is hidden from `repr()`.

**A match is a candidate, not a confirmed identifier.** No checksums are applied yet.
Aadhaar Verhoeff, card Luhn and the GSTIN check character are a separate, later stage: see
[validation-and-safe-storage.md](validation-and-safe-storage.md).
Known regex-level overlaps that checksums will resolve:

* The first 12 digits of a space-grouped card (`4111 1111 1111 1111`) have the Aadhaar
  shape.
* Any 13–19 digit run (for example a 14-digit timestamp) has the card shape.
* PAN, IFSC and GSTIN patterns are upper-case only, as issued.
* Card numbers next to another separated digit group (`… 5 4111-1111-…`) are not matched,
  to avoid guessing where the number starts.

## Match counting: `agent/classifier/match_counter.py`

```python
from agent.classifier import count_matches

counts = count_matches(result.rows, result.columns)
for c in counts:
    print(c.column, c.category, c.match_count, c.sample_size)
# email  email          1000  1000
# phone  indian_mobile   987  1000
```

Each `ColumnMatchCount` has:

| Field              | Meaning                                                          |
| ------------------ | ---------------------------------------------------------------- |
| `column`           | Column name                                                      |
| `category`         | `PIICategory`                                                    |
| `match_count`      | Sampled rows whose cell matched at least once (≤ `sample_size`, as `findings` requires) |
| `occurrence_count` | Total candidate matches (a cell can hold several)                |
| `sample_size`      | Number of sampled rows                                           |
| `non_null_count`   | Cells that had text to scan                                      |

Zero-count pairs are omitted unless `include_zero=True`. Cells are scanned as text: `str`,
`int`/`Decimal` (identifiers are often stored as numbers), UTF-8 `bytes` and JSON
`dict`/`list`. `None`, `bool`, dates and floats are skipped. Text is truncated to
100,000 characters per cell.

`count_matches` gives raw regex counts only. For validated, masked, persistable findings use
`agent.classifier.findings.build_findings` (see
[validation-and-safe-storage.md](validation-and-safe-storage.md)).

## Tests

```powershell
uv run pytest tests/unit/test_detectors.py tests/unit/test_match_counter.py tests/unit/test_sampler.py
uv run pytest -m integration          # PostgreSQL sampler tests use discovery_test

# MySQL sampler integration tests (optional test source, synthetic data only):
$env:MYSQL_PASSWORD = "mysql_dev_password"
docker compose --profile test-sources up -d --wait mysql
$env:TEST_MYSQL_URL = "mysql+pymysql://scanner:mysql_dev_password@127.0.0.1:3306/sampler_test"
# Port 3306 taken (e.g. a local MySQL)? Set $env:MYSQL_HOST_PORT = "3307" before
# `docker compose up` and use :3307 in TEST_MYSQL_URL.
uv run pytest tests/integration/test_sampler_mysql.py
```
