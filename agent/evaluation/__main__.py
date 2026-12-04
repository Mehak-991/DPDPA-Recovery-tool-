"""Command line for the seeded evaluation.

    uv run python -m agent.evaluation manifest [--out PATH]
    uv run python -m agent.evaluation baseline [--postgres-url URL] [--mysql-url URL]
                                               [--manifest PATH] [--out PATH]
    uv run python -m agent.evaluation compare-scoring [same options as baseline]

Database URLs default to ``EVAL_POSTGRES_URL`` / ``EVAL_MYSQL_URL``. Both must point at
``*_test`` databases (enforced by the seeding module). A source without a URL, or one that
cannot be reached, is reported as **not run**, never as passed. Output contains counts
only; URLs are printed with the password hidden.
"""

import argparse
import os
import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from agent.classifier.scoring import SCORERS
from agent.evaluation.corpus import DEFAULT_SEED, generate_corpus
from agent.evaluation.ground_truth import (
    Manifest,
    build_manifest,
    load_manifest,
    write_manifest,
)
from agent.evaluation.report import SourceStatus, render_report, render_scoring_comparison
from agent.evaluation.runner import TableSample, evaluate, sample_database
from agent.evaluation.seeding import UnsafeSeedTargetError, default_schema, seed_corpus

DEFAULT_MANIFEST = Path("tests/corpus/day5_ground_truth.json")
DEFAULT_REPORT = Path("docs/evaluation/day5-baseline.md")
DEFAULT_COMPARISON = Path("docs/evaluation/day5-scoring-comparison.md")


def _collect(
    name: str, url: str | None, manifest: Manifest
) -> tuple[SourceStatus, dict[str, TableSample] | None]:
    """Seed and sample one source. On failure, the status explains why it was not run."""
    if not url:
        return SourceStatus(name, "no URL", None, "no database URL configured"), None
    engine = create_engine(url, connect_args={"connect_timeout": 5})
    safe_url = engine.url.render_as_string(hide_password=True)
    try:
        corpus = generate_corpus(int(manifest["seed"]))
        schema = default_schema(engine)
        counts = seed_corpus(engine, corpus, schema=schema)
        print(f"[{name}] seeded {safe_url}: {counts}")
        samples = sample_database(engine, manifest, schema=schema)
        where = f"{engine.url.database}" + (f", schema {schema}" if schema else "")
        return SourceStatus(name, where, None), samples
    except UnsafeSeedTargetError as exc:
        return SourceStatus(name, safe_url, None, str(exc)), None
    except SQLAlchemyError as exc:
        cause = type(getattr(exc, "orig", None) or exc).__name__
        return SourceStatus(name, safe_url, None, f"database error ({cause})"), None
    finally:
        engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent.evaluation")
    sub = parser.add_subparsers(dest="command", required=True)
    m = sub.add_parser("manifest", help="regenerate the ground-truth manifest")
    m.add_argument("--seed", type=int, default=DEFAULT_SEED)
    m.add_argument("--out", type=Path, default=DEFAULT_MANIFEST)
    b = sub.add_parser("baseline", help="seed test databases, evaluate, write the report")
    b.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    b.add_argument("--out", type=Path, default=DEFAULT_REPORT)
    b.add_argument("--postgres-url", default=os.environ.get("EVAL_POSTGRES_URL"))
    b.add_argument("--mysql-url", default=os.environ.get("EVAL_MYSQL_URL"))
    c = sub.add_parser("compare-scoring", help="evaluate every scorer on the same samples")
    c.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    c.add_argument("--out", type=Path, default=DEFAULT_COMPARISON)
    c.add_argument("--postgres-url", default=os.environ.get("EVAL_POSTGRES_URL"))
    c.add_argument("--mysql-url", default=os.environ.get("EVAL_MYSQL_URL"))
    args = parser.parse_args(argv)

    if args.command == "manifest":
        write_manifest(build_manifest(generate_corpus(args.seed)), args.out)
        print(f"wrote {args.out}")
        return 0

    manifest = load_manifest(args.manifest)
    regenerated = build_manifest(generate_corpus(int(manifest["seed"])))
    if regenerated != manifest:
        print("error: manifest does not match the regenerated corpus", file=sys.stderr)
        return 2
    collected = [
        _collect("PostgreSQL", args.postgres_url, manifest),
        _collect("MySQL", args.mysql_url, manifest),
    ]
    if args.command == "compare-scoring":
        compared = [
            (
                status,
                {
                    name: evaluate(manifest, samples, source=status.name, scorer=scorer)
                    for name, scorer in SCORERS.items()
                }
                if samples is not None
                else {},
            )
            for status, samples in collected
        ]
        text = render_scoring_comparison(manifest, compared)
        ok = all(results for _, results in compared)
    else:
        sources = [
            SourceStatus(
                status.name,
                status.description,
                evaluate(manifest, samples, source=status.name),
            )
            if samples is not None
            else status
            for status, samples in collected
        ]
        text = render_report(manifest, sources)
        ok = all(s.result for s in sources)
    for status, samples in collected:
        print(
            f"[{status.name}] "
            + ("evaluated" if samples is not None else f"NOT RUN ({status.reason})")
        )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
