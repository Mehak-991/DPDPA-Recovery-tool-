# DPDPA Data Discovery Tool: Week 1 demo note

## What the project is for

India's Digital Personal Data Protection Act, 2023 (DPDPA) requires organisations to know
what personal data they hold, where it is, and how sensitive it is. This tool discovers
personal data in an organisation's databases, classifies it, and keeps a safe inventory
of findings. The core design rule is that **raw personal data never leaves the client
environment**: the scanning agent sends only metadata, counts and masked examples to the
central system.

Week 1 delivers the scanning and classification foundation. It is **not** the complete
DPDPA product: rights requests, retention, breach workflows, reporting and the web
console are later work.

## Architecture implemented so far

```
 Client environment (Scanner Agent, agent/)                 Central Core (backend/)
 ┌──────────────────────────────────────────────┐           ┌───────────────────────────┐
 │ source DB ─► sampler (≤1,000 rows, read-only) │           │ FastAPI (health, root)    │
 │          ─► detect (7 regex detectors)        │  metadata │ PostgreSQL inventory:     │
 │          ─► validate (Verhoeff/Luhn/GSTIN)    │ ────────► │ tenants, sources, scans,  │
 │          ─► mask (one sample per finding)     │   only    │ assets, fields, findings, │
 │          ─► score + route (confirm/review/drop)│           │ append-only audit log     │
 └──────────────────────────────────────────────┘           └───────────────────────────┘
```

| Day | Delivered                                                                          |
| --- | ---------------------------------------------------------------------------------- |
| 1   | Project structure, FastAPI app with health check, settings, quality tooling        |
| 2   | PostgreSQL 18 + Redis via Docker Compose; SQLAlchemy models; Alembic migrations    |
| 3   | Read-only PostgreSQL/MySQL samplers; seven regex detectors; per-column match counts |
| 4   | Checksum validators, central masking, metadata-only finding storage, leakage tests |
| 4+  | GSTIN state codes classified as current / legacy / invalid                         |
| 5   | Confidence scoring and routing; seeded synthetic corpus; precision/recall baseline |

## PostgreSQL and MySQL sampling

* **PostgreSQL**: `TABLESAMPLE BERNOULLI`, with the percentage derived from the planner's
  row estimate, plus `LIMIT`.
* **MySQL**: primary-key range sampling across the key space; never `ORDER BY RAND()`.
* A hard cap of 1,000 rows, enforced in SQL and again in the client.
* Read-only transactions that are always rolled back, statement timeouts, and
  allow-listed, quoted identifiers.
* Sampled values stay in memory and are never logged.

## Detection and validation

Seven categories: Aadhaar, PAN, Indian mobile, email, IFSC, GSTIN and payment card.

* **Detection** finds candidates by shape (regex).
* **Validation** then checks internal consistency where a checksum exists:
  * Aadhaar: Verhoeff;
  * card: Luhn;
  * GSTIN: state code, embedded PAN and mod-36 check character. GSTINs with legacy state
    codes 25/28 are reported separately, and code 99 is rejected.
* Rejected candidates are counted but never treated as matches.
* Validation is structural only. It does not query any government or card registry.

## Masking and safe storage

* One central masking function. It reveals at most the last four digits (Aadhaar
  `XXXXXXXX1234`, card `XXXXXXXXXXXX1234`) and fully redacts malformed input.
* The Core stores only allow-listed metadata (category, counts, confidence, detector
  version, masked sample), and a guard rejects samples that do not look masked.
* No raw-value column exists. There is no schema change since Day 2.
* Leakage tests seed unique synthetic sentinel values and check logs, object
  representations, payloads, exception messages, every database table and every SQL
  parameter.
* A deliberately broken masker was used to confirm that the tests catch real leaks
  without printing the values.

## Confidence scoring and routing

Each (field, category) receives a score in [0, 1] from field statistics:

* the share of candidate rows that passed validation, weighted per category by how
  specific its check is;
* how common the matches are in the field;
* whether the column name suggests the category;
* whether category keywords appear near the matches.

Routing uses the Developer Guide's thresholds: **≥ 0.70 confirm, ≥ 0.40 review,
otherwise drop**. The formula is deterministic and documented, and its weights are
initial values rather than calibrated ones.

This is a **documented deviation** from the Developer Guide's step formula (+0.4 hit
rate > 5%, +0.3 validator rate > 80%, +0.2 name hint, +0.1 context). Both formulas were
evaluated on the same corpus:

* The guide formula confirms more true fields (confirm recall 0.938 vs 0.500).
* However, it can never drop a look-alike column. Six numeric look-alike fields went to
  review, against zero under the weighted formula.

The weighted formula was kept as the default for that reason, and the choice is open
for review. See
[confidence-scoring-and-evaluation.md](confidence-scoring-and-evaluation.md#formula-selection-weighted-vs-developer-guide).

## Seeded evaluation methodology

* A deterministic synthetic corpus (seed `20261205`, 3 tables × 300 rows):
  * valid identifiers in several formats;
  * invalid checksums, invalid PAN structures and GSTIN bad checksums or state codes;
  * look-alikes: 12-digit order numbers, 14-digit timestamps, random digits and broken
    email-like text;
  * generic column names, free text with and without context words, and NULL/empty
    cells.
* **Ground truth comes from construction**, not from the detectors. It is stored as a
  manifest of row ids and counts only. The raw corpus is never committed; its SHA-256
  digest is, so reproducibility can be verified.
* The corpus is seeded into an isolated test schema in **both PostgreSQL and MySQL**
  (seeding refuses non-`_test` databases), sampled with the real samplers, and compared
  with the ground truth per cell and per field.

### Baseline results (synthetic data, identical on PostgreSQL and MySQL)

| Category      | Precision | Recall | Main source of false positives                     |
| ------------- | --------- | ------ | -------------------------------------------------- |
| Aadhaar       | 0.897     | 1.000  | 12-digit numbers passing Verhoeff by chance (~1/10) |
| card number   | 0.872     | 1.000  | timestamps / random digits passing Luhn by chance  |
| Indian mobile | 0.977     | 1.000  | random 10-digit numbers (no checksum)              |
| PAN, email, IFSC, GSTIN | 1.000 | 1.000 | none observed                                |

* **Routing:** 8 fields confirm, 8 review, 7 drop.
* **Look-alike columns:** every look-alike column was dropped. Order numbers scored 0.11
  and timestamps 0.06.
* **Field-level recall** is 1.000 with confirm + review as positive. With confirm only,
  free-text and generic-name fields go to review.
* **GSTIN:** all 32 legacy cells were reported as legacy, and no invalid GSTIN was
  accepted.

These numbers are a **regression baseline on synthetic data**, not a claim about
production accuracy. Recall is optimistic by construction (positives use supported
formats), and IFSC and mobile have thin negative coverage. Full report:
[evaluation/day5-baseline.md](evaluation/day5-baseline.md).

## Current test results

* **831 tests pass, 0 skipped**, with PostgreSQL 18 and MySQL 8.4 running locally.
  * MySQL tests need the optional `test-sources` profile and `TEST_MYSQL_URL`; without
    them they are reported as skipped, not passed.
* Ruff lint and formatting are clean; mypy strict reports no issues.

## Known limitations

* The scoring weights are uncalibrated, and the keyword lists are short and English-only.
* Chance checksum passes still produce cell-level false positives for Aadhaar and card
  numbers, mostly in free text and numeric columns. Field-level routing filters them out.
* Only relational sources (PostgreSQL, MySQL) are supported. MySQL sampling needs a
  single integer primary key.
* `route`, `name_hint`, `context_hits` and occurrence counts are not persisted; the
  route can be recomputed from the stored confidence. Persisting the rest needs an
  approved migration.
* Masked samples still reveal up to four characters. Python cannot guarantee that
  memory is erased.
* There is no end-to-end scan orchestration, agent-to-Core transport, authentication or
  user interface yet.

## Planned for next week

* Scan orchestration: register a data source, run the agent, record scans and findings
  end to end.
* Agent-to-Core API for metadata-only finding submission, with authentication.
* Reducing chance-checksum false positives (for example, overlap resolution between card
  and Aadhaar candidates) and broadening corpus coverage (IFSC/mobile negatives, more
  generic fields), measured against this baseline.
* A decision on persisting routing and scoring signals (a migration, with approval).
* Corpus items still pending from the guide's §9.1 checklist: date of birth, under-18 and
  guardian fields, S3 objects, log files and scanned PDFs (see [roadmap.md](roadmap.md)).
* First console views of the data inventory.
