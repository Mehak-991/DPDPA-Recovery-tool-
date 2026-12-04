# Validation, masking and safe finding storage

This builds on [sampling-and-detection.md](sampling-and-detection.md). Day 3 finds
*candidates* by regex. Day 4 adds three later stages: **validation** (checksums),
**masking** and **metadata-only persistence**.

## Safe data flow

```
 Client environment (Scanner Agent)                         │ Central Core
                                                            │
 sampler ─► rows in memory                                  │
              │ per cell, per detector                      │
              ▼                                             │
        1. detect   regex candidate   (detectors/)          │
        2. validate checksum/structure (validators/)        │
        3. count    rows / occurrences / rejected           │
        4. mask     first accepted value only (masking.py)  │
              │                                             │
              ▼                                             │
        ColumnFinding ──► to_payload() ── metadata only ──► FindingRecord.from_payload()
                                                            │   allow-listed fields
                                                            │   looks_masked() guard
                                                            │        ▼
                                                            │   save_finding() → findings row
```

Raw values exist only as local variables inside `build_findings` while one cell is
processed. They are never written to a result object, a log record, an exception
message, a SQL parameter or a database column.

## Detection vs validation

| Stage      | Question answered                         | Code                                  |
| ---------- | ----------------------------------------- | ------------------------------------- |
| Detection  | Does this text have the *shape* of an X?  | `agent/classifier/detectors/`         |
| Validation | Is this candidate *internally consistent*? | `agent/classifier/validators/`        |

Validation never replaces detection, and detection alone is never reported as
confirmed. `validate(category, value)` returns:

* `valid`: structure and checksum are correct;
* `invalid`: malformed, or wrong checksum (the candidate is **not** counted as a match);
* `not_applicable`: the category has no checksum (PAN, email, IFSC, mobile). The regex
  match is the only evidence;
* `legacy`: structure and checksum are correct, but the identifier uses a legacy code
  (currently only GSTIN state codes `25` and `28`). It **is** counted as a match, because
  it is still a real identifier, and is also counted in `legacy_count`.

**None of this checks a registry.** A valid Aadhaar checksum does not mean the number
was issued by UIDAI, a Luhn-valid number may never have been issued as a card, and a
valid GSTIN (current or legacy) is not proof that it is, or ever was, registered or active
in the GST registry.

Validators are pure functions. They return `False` for any bad input (`None`, non-strings,
non-ASCII digits, wrong lengths) and never raise, log or keep the value. The check-digit
helpers (`verhoeff_check_digit`, `luhn_check_digit`, `gstin_check_character`) raise
`ValueError` on bad input, with a message that does not include the input.

### Aadhaar: Verhoeff (`validators/aadhaar.py`, `validators/verhoeff.py`)

* Layout: `NNNN NNNN NNNN`, with an optional single whitespace character between the
  4-digit groups (the same layout the detector accepts). First digit 2-9. Hyphens,
  double spaces, surrounding whitespace and other lengths are rejected.
* Checksum: Verhoeff over the 12 digits using the standard D5 multiplication table `d`,
  the permutation table `p` (row *i* = row 1 applied *i* times) and the inverse table.
  The number is valid if the running value is 0.
* Verhoeff detects every single-digit error and every adjacent transposition. The tests
  check both properties exhaustively, plus published vectors (`236 → 3`,
  `12345 → 1`, `142857 → 0`).

### Card number: Luhn (`validators/luhn.py`)

* Normalisation: single spaces or hyphens between digits are removed. Letters, dots,
  doubled or leading/trailing separators and non-ASCII digits are rejected.
* Length: 13–19 digits after normalisation.
* Checksum: Luhn mod 10. It detects every single-digit error but accepts about 1 in 10
  random digit strings, so card confidence is lower than Aadhaar or GSTIN.

### GSTIN (`validators/gstin.py`)

`classify_gstin(value)` runs these checks in order and stops at the first failure:

1. **Layout**: `\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]`, exactly 15 characters, upper
   case → otherwise `invalid_format`.
2. **State code** (approved project rule):

   | Codes                                  | Meaning  | Result if the rest is valid |
   | -------------------------------------- | -------- | --------------------------- |
   | `01`–`24`, `26`–`27`, `29`–`38`, `97`  | current  | `valid_current`             |
   | `25`, `28`                             | legacy   | `legacy_code`               |
   | everything else, **including `99`**    | unrecognised | `invalid_state_code` (reported at once, before the PAN and checksum) |

   `25` (Daman & Diu, merged into `26`) and `28` (pre-2014 Andhra Pradesh) are not
   accepted as current, and not discarded as ordinary invalid data, because historic
   records can still hold them. The sets are `GSTIN_STATE_CODES` (current) and
   `GSTIN_LEGACY_STATE_CODES`. Update them if the approved list changes.
3. **Embedded PAN** (characters 3–12) must match the PAN pattern, including a valid
   holder-type letter in position 4 → otherwise `invalid_pan`.
4. **Check character**: GSTN mod-36. Map `0-9A-Z` to 0–35, multiply the first 14
   characters by 1, 2, 1, 2, … from the left, add `product // 36 + product % 36` for
   each, and the check value is `(36 − sum mod 36) mod 36` → otherwise `invalid_checksum`.

`legacy_code` is only returned when steps 1, 3 and 4 all pass, so it always means
"well-formed, but issued under a retired state code".

| `classify_gstin` result | `is_valid_gstin` | `validate(GSTIN, …)` | In findings              |
| ----------------------- | ---------------- | -------------------- | ------------------------ |
| `valid_current`         | `True`           | `valid`              | match                    |
| `legacy_code`           | `False`          | `legacy`             | match, plus `legacy_count` |
| `invalid_state_code`, `invalid_pan`, `invalid_checksum`, `invalid_format` | `False` | `invalid` | `rejected_count` |

**This is structural and checksum validation only.** It does not query the GST portal or
registry, so it cannot tell whether a GSTIN was ever issued, is active, or belongs to the
business it appears with.

## Masking (`agent/classifier/masking.py`)

One function, `mask_value(category, value)`, masks every category, so masking is the
same everywhere.

| Category        | Output                | Revealed                                   |
| --------------- | --------------------- | ------------------------------------------ |
| `aadhaar`       | `XXXXXXXX1234`        | last 4 digits                              |
| `card_number`   | `XXXXXXXXXXXX1234`    | last 4 digits (stricter than PCI DSS 6+4)  |
| `indian_mobile` | `XXXXXX1234`          | last 4 digits; `+91`/`0` prefix dropped    |
| `pan`           | `XXXXXX234F`          | last 4 characters                          |
| `gstin`         | `27XXXXXXXXXX1Z5`     | state code + entity no., `Z`, check char   |
| `ifsc`          | `SBIN0XXXXXX`         | bank code only (not the branch)            |
| `email`         | `t***@e***.com`       | first character of local part and domain, TLD |

* Output length is fixed per category, so it hides the original length (cards are
  13–19 digits) and the formatting.
* At most 4 digits are ever revealed.
* `None`, empty or whitespace-only input gives `None`. Non-strings, malformed values
  and unknown categories give `[REDACTED]`, never a partial mask.
* Only one masked sample is kept per finding: the first *accepted* candidate. Values that
  fail validation are never masked or kept.
* `masked_sample` can be switched off entirely: `build_findings(..., keep_masked_sample=False)`
  on the agent, or `FindingRecord.from_payload(..., store_masked_sample=False)` in the Core.

## Findings (`agent/classifier/findings.py`)

`build_findings(rows, columns)` returns a `ColumnFinding` for each (column, category)
with at least one candidate:

| Field                | Meaning                                                              |
| -------------------- | -------------------------------------------------------------------- |
| `match_count`        | rows with ≥ 1 accepted candidate (≤ `sample_size`)                   |
| `occurrence_count`   | accepted candidates in total                                         |
| `candidate_count`    | rows with ≥ 1 regex candidate                                        |
| `rejected_count`     | candidates that failed validation                                    |
| `legacy_count`       | accepted candidates with a legacy code (GSTIN `25`/`28`)             |
| `confidence`         | field-level score from `scoring.py` (0.0 when nothing was accepted)  |
| `validation_method`  | `verhoeff`, `luhn`, `gstin-mod36` or `None`                          |
| `validation_status`  | `valid` / `legacy` (all accepted were legacy) / `invalid` / `not_applicable` |
| `masked_sample`      | masked value or `None`                                               |
| `detector_version`   | e.g. `regex-1+verhoeff-1`: records which checks ran                  |
| `name_hint`          | column name suggests the category                                    |
| `context_hits`       | accepted rows with a category keyword near the match                 |
| `route`              | `confirm` / `review` / `drop` from `confidence`                      |

`is_reportable` is `match_count > 0`. Only reportable findings should be persisted, and
findings routed to `drop` should normally not be persisted. Since Day 5, `confidence` is
computed by the field-level scorer and `route` is derived from it; see
[confidence-scoring-and-evaluation.md](confidence-scoring-and-evaluation.md).

## What may be persisted

`backend/store/finding_repository.py` writes the existing `findings` table. **No schema
change was needed and no raw-value column exists.**

| Column             | Source                                   |
| ------------------ | ---------------------------------------- |
| `field_id`, `tenant_id`, `scan_id` | caller (identifiers, not personal data) |
| `category`         | payload, must be a lower-case slug       |
| `match_count`, `sample_size` | payload, non-negative ints, `match ≤ sample` |
| `confidence`       | payload, 0–1                             |
| `detector_version` | payload, `[A-Za-z0-9_.:+-]{1,50}`; carries the validation method |
| `masked_sample`    | payload, optional, must pass `looks_masked()` |

`FindingRecord.from_payload` reads **only** these keys; anything else in the payload is
ignored. `occurrence_count`, `candidate_count`, `rejected_count`, `legacy_count`,
`validation_status`, `name_hint`, `context_hits` and `route`
are not persisted yet. Storing them would need a reviewed migration that adds integer and
status columns.

`looks_masked()` is a defence-in-depth guard. It rejects a sample unless it has at least
3 mask characters (`X` or `*`), at most 4 digits, at most 64 characters, and, for email,
one visible local-part character. It is a heuristic and cannot *prove* a value is
masked; agent-side masking and its tests remain the primary control.

`save_finding(session, tenant_id=, field_id=, record=, scan_id=)` inserts or updates the
single finding per `(field_id, category)` and flushes. The caller owns the transaction.

## Leakage tests

`tests/pii_sentinels.py` defines synthetic **sentinels**: one valid and one invalid
value per category, with check digits computed by the validators, and for each the raw
forms and identifying fragments that must never appear. `assert_no_leak()` reports a
leak by sentinel name and location only, so a failing test never prints the value.

| Test file                                   | Checks                                                     |
| ------------------------------------------- | ---------------------------------------------------------- |
| `tests/unit/test_pii_leakage.py`            | logs, `repr`/`str`, payload JSON, `asdict`, exception messages, masking output, storage guard |
| `tests/integration/test_finding_storage.py` | every table (`row_to_json`), every SQL statement and parameter, logs, `repr(Finding)` |

These tests were checked with a negative control: with email masking deliberately broken,
they fail, and the raw value appears nowhere in the pytest output.

## Security limitations

* **Memory.** Raw values are not retained or emitted, but Python cannot securely erase
  memory. Strings are immutable and may stay in freed memory, swap or core dumps until
  overwritten. Protect the agent host (no core dumps, encrypted swap, least privilege).
* **Checksums are not registry checks**, and they reduce false positives rather than
  removing them (for example, Luhn accepts 10% of random 13–19 digit strings).
* **The masked-sample guard is heuristic**: a pathological agent bug could produce text
  that passes it. Set `store_masked_sample=False` if no sample is needed at all.
* **Partial disclosure:** masked samples still reveal up to 4 digits or characters, a
  bank code or a state code. Combined with other data this can narrow down a person.
* **Database drivers and error reporters:** the persistence path sends no raw values,
  but other code that logs SQL with parameters (for example `DB_ECHO=true`) or captures
  local variables in error reports must not run while raw values are in scope.
* **Coverage:** leakage tests cover this codebase's own logs, reprs, exceptions and
  database writes. They do not cover third-party logging configuration in deployment.
