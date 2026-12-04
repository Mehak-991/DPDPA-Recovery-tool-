"""Deterministic synthetic evaluation corpus with construction-time labels.

Everything here is SYNTHETIC. Values are generated from a fixed seed. Emails use only
the reserved ``example.com/.org/.net`` domains. Other identifiers are random strings that
satisfy (or deliberately break) the published formats and checksums; they are not taken
from any real person or business. Because random checksum-valid numbers *could* coincide
with real ones, the raw corpus is never written to the repository. The repository keeps
the generator, the seed and a SHA-256 digest (see ``ground_truth.py``) instead.

Labels are assigned when a value is constructed ("this cell holds a valid Aadhaar",
"this cell holds a 12-digit order number"). They are independent of what the detectors
later find, which is what makes precision and recall meaningful.

Label statuses:

* ``valid``: a well-formed identifier with a correct checksum (positive);
* ``legacy``: a valid GSTIN with a legacy state code 25/28 (positive, reported apart);
* ``invalid``: the category's format with a broken checksum, structure or state code
  (negative);
* ``lookalike``: ordinary data that resembles the category (negative).
"""

import random
import string
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from agent.classifier.categories import PIICategory
from agent.classifier.validators import (
    GSTIN_LEGACY_STATE_CODES,
    GSTIN_STATE_CODES,
    gstin_check_character,
    luhn_check_digit,
    verhoeff_check_digit,
)

CORPUS_VERSION: Final = "day5-v1"
DEFAULT_SEED: Final = 20261205
ROWS_PER_TABLE: Final = 300

Cell = str | int | None


class LabelStatus(StrEnum):
    VALID = "valid"
    LEGACY = "legacy"
    INVALID = "invalid"
    LOOKALIKE = "lookalike"

    @property
    def is_positive(self) -> bool:
        return self in (LabelStatus.VALID, LabelStatus.LEGACY)


@dataclass(frozen=True, slots=True)
class CellLabel:
    table: str
    row_id: int
    column: str
    category: PIICategory
    status: LabelStatus


@dataclass(frozen=True, slots=True)
class CorpusTable:
    name: str
    columns: tuple[str, ...]
    rows: tuple[tuple[Cell, ...], ...] = field(repr=False)  # raw synthetic values


@dataclass(frozen=True, slots=True)
class Corpus:
    version: str
    seed: int
    tables: tuple[CorpusTable, ...] = field(repr=False)
    labels: tuple[CellLabel, ...] = field(repr=False)


# --------------------------------------------------------------------------- values

_UPPER = string.ascii_uppercase
_PAN_HOLDER = "ABCFGHLJPT"
_PAN_BAD_HOLDER = "DEIKMNOQRSUVWXYZ"
_GSTIN_ENTITY = "123456789" + _UPPER
_CURRENT_STATES = sorted(GSTIN_STATE_CODES)
_LEGACY_STATES = sorted(GSTIN_LEGACY_STATE_CODES)
_INVALID_STATES = ["99", "00", "45", "96"]
_EMAIL_DOMAINS = ["example.com", "example.org", "example.net", "mail.example.com"]
_EMAIL_WORDS = ["alpha", "bravo", "delta", "echo", "kilo", "lima", "nova", "orbit", "tango"]


class _Gen:
    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)  # noqa: S311 - deterministic synthetic data

    def digits(self, n: int) -> str:
        return "".join(self.rng.choice(string.digits) for _ in range(n))

    def letters(self, n: int) -> str:
        return "".join(self.rng.choice(_UPPER) for _ in range(n))

    def chance(self, p: float) -> bool:
        return self.rng.random() < p

    # ---- Aadhaar
    def aadhaar(self, *, valid: bool = True) -> str:
        body = self.rng.choice("23456789") + self.digits(10)
        check = verhoeff_check_digit(body)
        if not valid:
            check = str((int(check) + 1 + self.rng.randrange(9)) % 10)
        number = body + check
        if self.chance(0.5):
            return f"{number[:4]} {number[4:8]} {number[8:]}"
        return number

    # ---- PAN
    def pan(self, *, valid: bool = True) -> str:
        holder = self.rng.choice(_PAN_HOLDER if valid else _PAN_BAD_HOLDER)
        return self.letters(3) + holder + self.letters(1) + self.digits(4) + self.letters(1)

    # ---- mobile
    def mobile(self) -> str:
        number = self.rng.choice("6789") + self.digits(9)
        prefix = self.rng.choice(["", "", "+91 ", "+91-", "+91", "0"])
        return prefix + number

    # ---- email
    def email(self) -> str:
        local = f"{self.rng.choice(_EMAIL_WORDS)}.{self.rng.choice(_EMAIL_WORDS)}"
        if self.chance(0.5):
            local += self.digits(2)
        return f"{local}@{self.rng.choice(_EMAIL_DOMAINS)}"

    def email_lookalike(self) -> str:
        word = self.rng.choice(_EMAIL_WORDS)
        return self.rng.choice(
            [
                f"{word}@localhost",
                f"{word} at example dot com",
                f"{word}@example",
                f"@{word}.example.com",
                f"{word}..{word}@example.com",
                f"{word}@@example.com",
                f"{word}.example.com",
            ]
        )

    # ---- IFSC
    def ifsc(self) -> str:
        branch = "".join(self.rng.choice(string.digits + _UPPER) for _ in range(6))
        return self.letters(4) + "0" + branch

    # ---- GSTIN
    def _gstin(self, states: list[str], *, bad_check: bool = False) -> str:
        body = self.rng.choice(states) + self.pan() + self.rng.choice(_GSTIN_ENTITY) + "Z"
        check = gstin_check_character(body)
        if bad_check:
            check = self.rng.choice([c for c in string.digits + _UPPER if c != check])
        return body + check

    def gstin(self) -> str:
        return self._gstin(_CURRENT_STATES)

    def gstin_legacy(self) -> str:
        return self._gstin(_LEGACY_STATES)

    def gstin_bad_checksum(self) -> str:
        return self._gstin(_CURRENT_STATES, bad_check=True)

    def gstin_bad_state(self) -> str:
        """Unrecognised state code (99, 00, 45, 96) with a *correct* check character."""
        return self._gstin(_INVALID_STATES)

    # ---- card
    def card(self, *, valid: bool = True) -> str:
        prefix, length = self.rng.choice([("4", 16), ("5", 16), ("6", 16), ("3", 15), ("6", 19)])
        body = prefix + self.digits(length - 1 - len(prefix))
        check = luhn_check_digit(body)
        if not valid:
            check = str((int(check) + 1 + self.rng.randrange(9)) % 10)
        number = body + check
        style = self.rng.choice(["plain", "space", "hyphen"])
        if style == "plain" or length != 16:
            return number
        sep = " " if style == "space" else "-"
        return sep.join(number[i : i + 4] for i in range(0, 16, 4))

    # ---- look-alikes
    def order_number(self) -> str:
        return self.rng.choice("23456789") + self.digits(11)

    def timestamp(self) -> str:
        r = self.rng
        return (
            f"20{r.randint(10, 29)}{r.randint(1, 12):02d}{r.randint(1, 28):02d}"
            f"{r.randint(0, 23):02d}{r.randint(0, 59):02d}{r.randint(0, 59):02d}"
        )

    def random_digits(self) -> str:
        return self.digits(self.rng.randint(5, 20))


_PLAIN_TEXT = [
    "Customer requested a callback about the delivery schedule",
    "Address updated after relocation",
    "Invoice dispute resolved with a partial credit",
    "Prefers communication in Hindi",
    "Account reviewed during quarterly audit",
    "Order delayed due to weather",
    "No further action needed",
]

_CONTEXT_TEMPLATES: dict[PIICategory, str] = {
    PIICategory.AADHAAR: "Customer Aadhaar {v} verified at branch",
    PIICategory.PAN: "PAN {v} on file for tax deduction",
    PIICategory.INDIAN_MOBILE: "Please call {v} after 5pm",
    PIICategory.EMAIL: "Send the statement by email to {v} today",
    PIICategory.CARD_NUMBER: "Credit card {v} blocked after report",
    PIICategory.GSTIN: "GSTIN {v} registered for invoicing",
    PIICategory.IFSC: "Refund via IFSC {v} requested",
}
_NO_CONTEXT_TEMPLATES = ["Ref {v} noted in ticket", "Value {v} copied from the form"]


class _Builder:
    """Accumulates one table's rows and their labels."""

    def __init__(self, name: str, columns: tuple[str, ...]) -> None:
        self.name = name
        self.columns = columns
        self.rows: list[tuple[Cell, ...]] = []
        self.labels: list[CellLabel] = []

    def add(
        self,
        row_id: int,
        cells: dict[str, Cell],
        labels: list[tuple[str, PIICategory, LabelStatus]],
    ) -> None:
        self.rows.append(tuple([row_id] + [cells.get(c) for c in self.columns[1:]]))
        for column, category, status in labels:
            self.labels.append(CellLabel(self.name, row_id, column, category, status))

    def table(self) -> CorpusTable:
        return CorpusTable(self.name, self.columns, tuple(self.rows))


def _maybe_blank(
    g: _Gen, make: Callable[[], tuple[Cell, LabelStatus | None]]
) -> tuple[Cell, LabelStatus | None]:
    """8% NULL, 3% empty string, otherwise ``make()``."""
    roll = g.rng.random()
    if roll < 0.08:
        return None, None
    if roll < 0.11:
        return "", None
    return make()


def _put(
    cells: dict[str, Cell],
    labels: list[tuple[str, PIICategory, LabelStatus]],
    column: str,
    category: PIICategory,
    made: tuple[Cell, LabelStatus | None],
) -> None:
    cells[column] = made[0]
    if made[1] is not None:
        labels.append((column, category, made[1]))


def _customers(g: _Gen) -> tuple[CorpusTable, list[CellLabel]]:
    cols = ("id", "full_name", "email_address", "mobile_no", "aadhaar_number", "pan", "remarks")
    b = _Builder("eval_customers", cols)
    A, P, M, E = PIICategory.AADHAAR, PIICategory.PAN, PIICategory.INDIAN_MOBILE, PIICategory.EMAIL
    V, INV = LabelStatus.VALID, LabelStatus.INVALID
    for row_id in range(1, ROWS_PER_TABLE + 1):
        cells: dict[str, Cell] = {"full_name": f"Test Customer {row_id:04d}"}
        labels: list[tuple[str, PIICategory, LabelStatus]] = []

        _put(cells, labels, "email_address", E, _maybe_blank(g, lambda: (g.email(), V)))
        _put(cells, labels, "mobile_no", M, _maybe_blank(g, lambda: (g.mobile(), V)))
        _put(
            cells,
            labels,
            "aadhaar_number",
            A,
            _maybe_blank(
                g, lambda: (g.aadhaar(), V) if g.chance(0.88) else (g.aadhaar(valid=False), INV)
            ),
        )
        _put(
            cells,
            labels,
            "pan",
            P,
            _maybe_blank(g, lambda: (g.pan(), V) if g.chance(0.88) else (g.pan(valid=False), INV)),
        )
        cells["remarks"], remark_labels = _remark(g)
        labels += [("remarks", c, s) for c, s in remark_labels]
        b.add(row_id, cells, labels)
    return b.table(), b.labels


def _remark(g: _Gen) -> tuple[Cell, list[tuple[PIICategory, LabelStatus]]]:
    """Mixed free text: 40% identifier with context, 20% without, 30% plain, 10% NULL."""
    roll = g.rng.random()
    if roll < 0.10:
        return None, []
    if roll < 0.40:
        return g.rng.choice(_PLAIN_TEXT), []
    category = g.rng.choice(list(_CONTEXT_TEMPLATES))
    value = {
        PIICategory.AADHAAR: g.aadhaar,
        PIICategory.PAN: g.pan,
        PIICategory.INDIAN_MOBILE: g.mobile,
        PIICategory.EMAIL: g.email,
        PIICategory.CARD_NUMBER: g.card,
        PIICategory.GSTIN: g.gstin,
        PIICategory.IFSC: g.ifsc,
    }[category]()
    template = _CONTEXT_TEMPLATES[category] if roll < 0.80 else g.rng.choice(_NO_CONTEXT_TEMPLATES)
    return template.format(v=value), [(category, LabelStatus.VALID)]


def _payments(g: _Gen) -> tuple[CorpusTable, list[CellLabel]]:
    cols = ("id", "card_number", "ifsc", "gstin", "amount", "field_1", "data_2")
    b = _Builder("eval_payments", cols)
    C, IF, G = PIICategory.CARD_NUMBER, PIICategory.IFSC, PIICategory.GSTIN
    A, P = PIICategory.AADHAAR, PIICategory.PAN
    V = LabelStatus.VALID
    for row_id in range(1, ROWS_PER_TABLE + 1):
        cells: dict[str, Cell] = {
            "amount": f"{g.rng.randint(100, 99999)}.{g.rng.randint(0, 99):02d}"
        }
        labels: list[tuple[str, PIICategory, LabelStatus]] = []

        roll = g.rng.random()
        if roll < 0.05:
            cells["card_number"] = None
        elif roll < 0.15:
            cells["card_number"] = g.card(valid=False)
            labels.append(("card_number", C, LabelStatus.INVALID))
        else:
            cells["card_number"] = g.card()
            labels.append(("card_number", C, V))

        if g.chance(0.10):
            cells["ifsc"] = None
        else:
            cells["ifsc"] = g.ifsc()
            labels.append(("ifsc", IF, V))

        # GSTIN: 70% current, 10% legacy (25/28), 10% bad checksum, 5% bad state, 5% NULL.
        roll = g.rng.random()
        if roll < 0.05:
            cells["gstin"] = None
        elif roll < 0.75:
            cells["gstin"] = g.gstin()
            labels.append(("gstin", G, V))
        elif roll < 0.85:
            cells["gstin"] = g.gstin_legacy()
            labels.append(("gstin", G, LabelStatus.LEGACY))
        elif roll < 0.95:
            cells["gstin"] = g.gstin_bad_checksum()
            labels.append(("gstin", G, LabelStatus.INVALID))
        else:
            cells["gstin"] = g.gstin_bad_state()
            labels.append(("gstin", G, LabelStatus.INVALID))

        # Generic column names, no context: Aadhaar in field_1, PAN in data_2.
        if g.chance(0.80):
            cells["field_1"] = g.aadhaar()
            labels.append(("field_1", A, V))
        if g.chance(0.80):
            cells["data_2"] = g.pan()
            labels.append(("data_2", P, V))
        else:
            cells["data_2"] = ""
        b.add(row_id, cells, labels)
    return b.table(), b.labels


def _lookalikes(g: _Gen) -> tuple[CorpusTable, list[CellLabel]]:
    cols = ("id", "order_number", "event_ts", "random_digits", "contact_text", "notes")
    b = _Builder("eval_lookalikes", cols)
    L = LabelStatus.LOOKALIKE
    for row_id in range(1, ROWS_PER_TABLE + 1):
        rnd = g.random_digits()
        cells: dict[str, Cell] = {
            "order_number": g.order_number(),
            "event_ts": g.timestamp(),
            "random_digits": rnd,
            "contact_text": g.email_lookalike(),
            "notes": None
            if g.chance(0.1)
            else ("" if g.chance(0.05) else g.rng.choice(_PLAIN_TEXT)),
        }
        labels: list[tuple[str, PIICategory, LabelStatus]] = [
            ("order_number", PIICategory.AADHAAR, L),
            ("event_ts", PIICategory.CARD_NUMBER, L),
            ("contact_text", PIICategory.EMAIL, L),
        ]
        if len(rnd) == 12 and rnd[0] in "23456789":
            labels.append(("random_digits", PIICategory.AADHAAR, L))
        elif len(rnd) == 10 and rnd[0] in "6789":
            labels.append(("random_digits", PIICategory.INDIAN_MOBILE, L))
        elif 13 <= len(rnd) <= 19:
            labels.append(("random_digits", PIICategory.CARD_NUMBER, L))
        b.add(row_id, cells, labels)
    return b.table(), b.labels


def generate_corpus(seed: int = DEFAULT_SEED) -> Corpus:
    """Generate the corpus. Same seed → identical tables, rows and labels."""
    g = _Gen(seed)
    tables: list[CorpusTable] = []
    labels: list[CellLabel] = []
    for build in (_customers, _payments, _lookalikes):
        table, table_labels = build(g)
        tables.append(table)
        labels += table_labels
    return Corpus(CORPUS_VERSION, seed, tuple(tables), tuple(labels))
