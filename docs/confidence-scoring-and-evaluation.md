# Confidence scoring, routing and seeded evaluation

Builds on [validation-and-safe-storage.md](validation-and-safe-storage.md). Day 5 adds a
field-level **confidence score**, **confirm / review / drop routing**, and a reproducible
**seeded evaluation** that measures precision and recall against independent ground truth.

## Field statistics

Scoring works per (field, category) from `FieldStats` (`agent/classifier/scoring.py`),
following the Developer Guide's FieldStats concept. All counts are **rows of the sample**.

| Signal         | Meaning                                                              | Source in `build_findings`     |
| -------------- | -------------------------------------------------------------------- | ------------------------------ |
| `sample_size`  | sampled rows                                                         | rows processed                 |
| `matches`      | rows with ≥ 1 regex candidate                                        | `candidate_count`              |
| `valid`        | rows with ≥ 1 accepted candidate (checksum passed, or no checksum)   | `match_count`                  |
| `name_hint`    | column name suggests the category (`aadhaar_no`, `mobile`, `gstin`)  | `context.has_name_hint`        |
| `context_hits` | valid rows with a category keyword within 40 characters of a match   | `context.has_context`          |
| `legacy`       | valid rows whose accepted candidates were all legacy (GSTIN 25/28)   | GSTIN legacy classification    |

Missing signals default to "no evidence" (0 / `False`). Inconsistent statistics (for
example `valid > matches`) raise `ValueError`, naming the field and never a value.

Keyword lists are short, English and token-based, so `company` does not hint `pan`. See
`CATEGORY_KEYWORDS` in `agent/classifier/context.py`.

## Scoring formula

> **Deviation from the Developer Guide.** The guide's confidence formula is a step
> formula (below). The project's default is a different, weighted formula. Both are
> implemented, and both were evaluated on the same corpus; see
> [Formula selection](#formula-selection-weighted-vs-developer-guide). Routing thresholds
> are the guide's, unchanged.

Deterministic initial formula. **The weights are reasoned defaults, not calibrated
values.** The seeded evaluation below is the baseline any future calibration must beat.

```
if sample_size == 0 or valid == 0:
    score = 0.0
else:
    validity   = (valid - 0.25 * legacy) / matches        # share of candidate rows accepted
    prevalence = min(1, (valid / sample_size) / 0.5)       # saturates at 50% of rows
    context    = context_hits / valid
    score = EVIDENCE_WEIGHT[category] * validity
          + 0.15 * prevalence
          + 0.20 * name_hint
          + 0.15 * context
score = round(clamp(score, 0, 1), 4)
```

| Category        | Evidence weight | Why                                                       |
| --------------- | --------------- | --------------------------------------------------------- |
| `aadhaar`       | 0.55            | Verhoeff checksum                                         |
| `gstin`         | 0.55            | state code + embedded PAN + mod-36 check character        |
| `email`         | 0.55            | tightly structured pattern                                |
| `pan`           | 0.50            | structured pattern, no checksum                           |
| `card_number`   | 0.45            | Luhn accepts ~1 in 10 random digit strings                |
| `ifsc`          | 0.45            | structured pattern, no checksum                           |
| `indian_mobile` | 0.35            | any 10 digits starting 6-9 match; no checksum             |

How the terms behave:

* **No division by zero.** `matches ≥ valid ≥ 1` whenever the ratios are computed, and the
  empty cases return 0.0 first.
* **Validity** punishes look-alike fields. 12-digit order numbers are all Aadhaar
  candidates, but only ~10% pass Verhoeff by chance, so validity ≈ 0.1 and the field is
  dropped (baseline: confidence 0.11).
* **Prevalence** saturates at 50%, so a column that is half NULL but otherwise all valid
  is not penalised. Sparse free-text matches still get a little credit.
* **Name hint and context** are evidence that does not depend on the value itself.
* **Legacy GSTINs** count as valid with a 0.25-row discount, so they stay visible as real
  identifiers but score slightly below current ones.

Reference points (all rows valid, no NULLs):

| Category                       | No hint, no context | With name hint |
| ------------------------------ | ------------------- | -------------- |
| Aadhaar, GSTIN, email          | 0.70 → confirm      | 0.90 → confirm |
| PAN                            | 0.65 → review       | 0.85 → confirm |
| card, IFSC                     | 0.60 → review       | 0.80 → confirm |
| mobile                         | 0.50 → review       | 0.70 → confirm |

## Formula selection: weighted vs Developer Guide

### The two formulas

Developer Guide (`guide_confidence_score`), interpreted on the same `FieldStats`:

```
score = 0.4 * (matches / sample_size > 0.05)      # pattern hit rate
      + 0.3 * (valid / matches > 0.8)             # validator rate
      + 0.2 * name_hint
      + 0.1 * (context_hits > 0)                  # any context hit
```

Weighted (`confidence_score`, the selected default): see [Scoring formula](#scoring-formula).

Two interpretation choices were needed, because the guide does not define them:

* For categories without a checksum (PAN, email, IFSC, mobile) every candidate is
  accepted, so the validator rate is 1.0 and they always earn the +0.3.
* "Context hit" is read as "at least one row with a context keyword".

### Mathematical differences

| Aspect | Guide | Weighted |
| ------ | ----- | -------- |
| Shape | Four on/off indicators; only 16 possible scores (0.0, 0.1, … 1.0) | Continuous, monotonic in every signal |
| Hit rate | Candidate rate `matches / sample_size`, *before* validation; a step at 5% | Accepted rate `valid / sample_size`, *after* validation; linear up to 50% |
| Validation | +0.3 only if more than 80% of candidates validate. A failing field keeps its hit-rate 0.4 | Category weight × `valid / matches`. A failing field loses most of its evidence |
| Category | Same weights for every category | Weight per category (0.35 mobile … 0.55 Aadhaar/GSTIN/email) |
| Context | Binary: any row | Fraction of valid rows |
| GSTIN legacy | Not distinguished | Discounted by 0.25 of a row |
| Sensitivity | A 4.9% vs 5.1% hit rate moves the score by 0.4 | Small input changes give small score changes |

The structural consequence: under the guide formula, **any field where more than 5% of
rows match the pattern scores at least 0.40**, so it can never be dropped, however many
candidates fail their checksum. Under the weighted formula, failed validation drives the
score down towards zero.

### Results on the same corpus

Generated from live PostgreSQL and MySQL (identical on both):
[evaluation/day5-scoring-comparison.md](evaluation/day5-scoring-comparison.md).
Cell-level detection is the same for both formulas; only field-level routing differs.

| Fields (23 with candidates; 16 positive) | Weighted | Guide |
| ---------------------------------------- | -------- | ----- |
| confirm / review / drop                  | 8 / 8 / 7 | 15 / 7 / 1 |
| Positive = confirm: TP / FP / FN         | 8 / 0 / 8 | 15 / 0 / 1 |
| Precision / recall (confirm)             | 1.000 / 0.500 | 1.000 / 0.938 |
| Positive = confirm or review: TP / FP / FN | 16 / 0 / 0 | 16 / 6 / 0 |
| Precision / recall (confirm or review)   | 1.000 / 1.000 | 0.727 / 1.000 |

Where they disagree:

* **Look-alike numeric columns** (`order_number`, `event_ts`, `random_digits`, and the
  Aadhaar-shaped prefixes in `card_number` and `mobile_no`): the weighted formula drops
  all six. The guide formula scores each exactly 0.40, so all six go to **review**.
* **Free text with context** (`remarks`) and **generic names** (`data_2`): the guide
  formula confirms six of the seven `remarks` categories and `data_2`. The weighted
  formula sends them to **review**, because sparse matches without a name hint stay
  below 0.70 even with context.

Neither formula produced a false *confirm* on this corpus.

### Selected approach and why

**The weighted formula remains the default.** This is a deliberate, documented deviation
from the Developer Guide's formula; the guide's routing thresholds are kept unchanged.

Reasons:

1. **The drop route works.** The guide formula dropped 1 of 23 fields. Real databases are
   full of numeric IDs, timestamps and amounts, and every such column with more than 5%
   pattern-shaped values would join the review queue. Here, 6 of its 7 review items were
   false. The weighted formula's review queue held 8 items, all true.
2. **Failed validation should lower confidence.** A column where about 90% of
   Aadhaar-shaped values fail Verhoeff is evidence *against* Aadhaar. The guide formula
   ignores that once the hit rate passes 5%.
3. **Category specificity matters.** Under the guide formula, a column with more than 5%
   random 10-digit numbers starting 6-9 scores 0.4 + 0.3 = 0.70 and is **confirmed** as
   mobile with no checksum at all. Here `random_digits` happened to stay at 2.3% and was
   dropped.
4. **No positive field was lost.** Weighted recall with confirm or review is 1.000. Its
   cost is review workload for sparse free-text and generic-name fields, which a reviewer
   would confirm.

What the guide formula does better: **confirm-level recall (0.938 vs 0.500)**, meaning
fewer true fields need a reviewer. If reviewer time for true positives matters more than
review-queue noise, the guide formula, or a hybrid that adds a validation gate to it, is
reasonable.

Caveats:

* Both the weighted formula and the corpus were written by the same author, so the
  comparison may favour the weighted formula.
* 23 fields is a small sample.
* Neither formula is calibrated.

**Switching the default is a one-line change** (`build_findings(scorer=...)` or the
default argument), and `uv run python -m agent.evaluation compare-scoring` re-runs this
comparison.

## Routing

`route(score)` in `agent/classifier/scoring.py`, using the Developer Guide's thresholds
(constants `CONFIRM_THRESHOLD = 0.70`, `REVIEW_THRESHOLD = 0.40`; do not change them
silently):

| Score               | Route     | Intended handling                         |
| ------------------- | --------- | ----------------------------------------- |
| `≥ 0.70`            | `confirm` | record as a finding                       |
| `≥ 0.40` and `< 0.70` | `review`  | record for human review                   |
| `< 0.40`            | `drop`    | do not record                             |

Scores are rounded to 4 decimals before routing, so floating-point noise cannot move a
score across a threshold (0.55 + 0.15 routes as exactly 0.70). Non-finite or
out-of-range scores raise `ValueError`.

## Integration with findings

`build_findings` builds `FieldStats` for each (column, category) and sets
`ColumnFinding.confidence = confidence_score(stats)`. `ColumnFinding.route` derives the
route. Payloads gain `name_hint`, `context_hits` and `route`; every existing key is
unchanged.

Unchanged from Day 4: detection, validation (including GSTIN `valid_current` /
`legacy_code` / `invalid_*`), masking and storage. Candidates rejected by validation
never count towards `valid`, so an all-invalid field scores 0.0 and is dropped.

### Persistence

The `findings` table already stores `confidence`. **No migration was added.**

* `route` is not stored, but it is a deterministic function of the stored `confidence`
  and the fixed thresholds, so it can always be recomputed.
* `name_hint`, `context_hits`, occurrence counts and validation status are not stored.
  Persisting them for audit or explainability would need new columns; that is proposed
  as a migration for approval, not done.
* Callers should not persist `drop` findings.

## Seeded evaluation

Code: `agent/evaluation/`. Ground truth: `tests/corpus/day5_ground_truth.json`.
Baseline: [evaluation/day5-baseline.md](evaluation/day5-baseline.md).

### Corpus (`corpus.py`)

Three tables of 300 rows each, generated from seed `20261205` (corpus version `day5-v1`):

| Table             | Columns                                                       | Purpose                                       |
| ----------------- | ------------------------------------------------------------- | --------------------------------------------- |
| `eval_customers`  | `email_address`, `mobile_no`, `aadhaar_number`, `pan`, `remarks` | identifier-specific names; mixed free text with and without context words |
| `eval_payments`   | `card_number`, `ifsc`, `gstin`, `amount`, `field_1`, `data_2` | card / IFSC / GSTIN (current, legacy, bad checksum, bad state code); generic names `field_1` (Aadhaar) and `data_2` (PAN) |
| `eval_lookalikes` | `order_number`, `event_ts`, `random_digits`, `contact_text`, `notes` | 12-digit order numbers, 14-digit timestamps, random digits, email-like text that breaks the rules |

The corpus also includes invalid Aadhaar and card checksums, invalid PAN holder types,
about 8% NULL and 3% empty cells, and multiple formats per identifier (spaces, hyphens,
`+91`, `0` prefixes).

**Labels are assigned at construction time** (valid / legacy / invalid / look-alike),
independently of what the detectors later find.

**Raw values are not committed.** Random checksum-valid numbers could coincide with
real identifiers, so the repository stores the generator, the seed and a SHA-256 digest
instead. A unit test regenerates the corpus and checks the committed manifest
byte-for-byte.

**Coverage against Developer Guide §9.1:** Aadhaar, PAN, mobile, email, card, invalid
checksums, look-alikes, PostgreSQL and MySQL are covered. Date of birth, under-18 records,
guardian fields, S3 objects, log files and scanned PDFs are **pending** and tracked in
[roadmap.md](roadmap.md).

### Ground truth (`ground_truth.py`)

The manifest records, per category: expected identifiers (valid + legacy), valid, legacy,
invalid and look-alike counts. Per (table, column, category) it records the expected
outcome (`detect` / `not_detect`) and the row ids for each status. It holds **no values**,
only names, counts and row ids.

Regenerate after changing the generator:

```powershell
uv run python -m agent.evaluation manifest
```

### Seeding (`seeding.py`)

* Refuses any database whose name does not end in `_test`, before connecting.
* PostgreSQL: schema `eval_corpus` in `discovery_test`. MySQL: `eval_*` tables in
  `sampler_test`.
* Idempotent: each corpus table is dropped and recreated, so re-running never
  duplicates rows. Nothing else is touched.

### Metrics (`metrics.py`, `runner.py`)

* **Cell level.** One unit is a (table, row, column) cell for one category. Ground truth:
  the manifest marks the cell valid or legacy. Prediction: the real pipeline accepts at
  least one candidate in that cell. A candidate rejected by its checksum is not a
  prediction, so it can never be a true positive.
* **Field level.** One unit is a (table, column) for one category. Ground truth:
  `expected_outcome == "detect"`. Reported twice, with positive = `confirm`, and with
  positive = `confirm` or `review`.
* `precision = TP / (TP + FP)` and `recall = TP / (TP + FN)`. A zero denominator gives
  `None`, rendered as **`n/a`**, never 0 or 1.
* GSTIN current and legacy cells are reported separately, including any cell detected
  with the wrong one.
* Coverage warnings flag categories with fewer than 30 positive or negative cells, no
  negatives at all, or fewer than 3 positive fields.

### Running the baseline

```powershell
# PostgreSQL test DB (discovery_test) + optional MySQL test source
$env:MYSQL_PASSWORD = "mysql_dev_password"; $env:MYSQL_HOST_PORT = "3307"
docker compose --profile test-sources up -d --wait mysql
$env:EVAL_POSTGRES_URL = "postgresql+psycopg://app:<password>@127.0.0.1:5433/discovery_test"
$env:EVAL_MYSQL_URL    = "mysql+pymysql://scanner:mysql_dev_password@127.0.0.1:3307/sampler_test"
uv run python -m agent.evaluation baseline
```

A source without a URL, or one that cannot be reached, is reported as **not run** in the
report, and the command exits non-zero. It is never reported as passed.
