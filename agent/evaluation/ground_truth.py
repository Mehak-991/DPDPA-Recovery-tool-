"""Ground-truth manifest for the synthetic corpus. Contains NO raw values.

The manifest connects ground truth to seeded records through table names, column names
and integer row ids only. It also records a SHA-256 digest of the generated corpus, so a
test can prove the corpus regenerates exactly from the seed without the raw values ever
being stored in the repository.

Manifest layout (JSON)::

    {
      "corpus_version": "day5-v1", "seed": 20261205, "corpus_sha256": "...",
      "tables": {"eval_customers": {"row_count": 300, "columns": [...]}, ...},
      "categories": {"aadhaar": {"expected_identifiers": .., "expected_valid": ..,
                                 "expected_legacy": .., "expected_invalid": ..,
                                 "expected_lookalike": ..}, ...},
      "fields": [{"table": .., "column": .., "category": ..,
                  "expected_outcome": "detect" | "not_detect",
                  "valid_rows": [ids], "legacy_rows": [ids],
                  "invalid_rows": [ids], "lookalike_rows": [ids]}, ...]
    }

``expected_identifiers`` = valid + legacy (the positives). ``expected_outcome`` is
``detect`` when the field holds at least one positive.
"""

import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from agent.classifier.categories import PIICategory
from agent.evaluation.corpus import Corpus, LabelStatus

Manifest = dict[str, Any]


def corpus_digest(corpus: Corpus) -> str:
    """SHA-256 over a canonical JSON encoding of every table, column and row."""
    payload = [[t.name, list(t.columns), [list(r) for r in t.rows]] for t in corpus.tables]
    canonical = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_manifest(corpus: Corpus) -> Manifest:
    """Build the manifest from the corpus's construction-time labels."""
    per_field: dict[tuple[str, str, str], dict[str, list[int]]] = defaultdict(
        lambda: {s.value: [] for s in LabelStatus}
    )
    per_category: dict[str, dict[str, int]] = {
        c.value: {s.value: 0 for s in LabelStatus} for c in PIICategory
    }
    for label in corpus.labels:
        key = (label.table, label.column, label.category.value)
        per_field[key][label.status.value].append(label.row_id)
        per_category[label.category.value][label.status.value] += 1

    fields = []
    for (table, column, category), rows in sorted(per_field.items()):
        positives = rows["valid"] or rows["legacy"]
        fields.append(
            {
                "table": table,
                "column": column,
                "category": category,
                "expected_outcome": "detect" if positives else "not_detect",
                "valid_rows": sorted(rows["valid"]),
                "legacy_rows": sorted(rows["legacy"]),
                "invalid_rows": sorted(rows["invalid"]),
                "lookalike_rows": sorted(rows["lookalike"]),
            }
        )

    return {
        "corpus_version": corpus.version,
        "seed": corpus.seed,
        "corpus_sha256": corpus_digest(corpus),
        "tables": {
            t.name: {"row_count": len(t.rows), "columns": list(t.columns)} for t in corpus.tables
        },
        "categories": {
            category: {
                "expected_identifiers": counts["valid"] + counts["legacy"],
                "expected_valid": counts["valid"],
                "expected_legacy": counts["legacy"],
                "expected_invalid": counts["invalid"],
                "expected_lookalike": counts["lookalike"],
            }
            for category, counts in per_category.items()
        },
        "fields": fields,
    }


def dump_manifest(manifest: Manifest) -> str:
    """Stable text form (sorted keys, one field per line) for version control."""
    return json.dumps(manifest, indent=1, sort_keys=True) + "\n"


def write_manifest(manifest: Manifest, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump_manifest(manifest), encoding="utf-8", newline="\n")


def load_manifest(path: Path) -> Manifest:
    data: Manifest = json.loads(path.read_text(encoding="utf-8"))
    return data
