"""Synthetic sentinel identifiers for leakage tests.

Every value is SYNTHETIC: built from unusual digit/letter runs ("ZQ", "7391...") with
check digits computed by our own validators, so it is easy to detect if it leaks and
is not taken from any real person or business.

``assert_no_leak`` reports a leak by sentinel *name* and location only. The failure
message never contains the raw value.
"""

from dataclasses import dataclass

import pytest

from agent.classifier.categories import PIICategory
from agent.classifier.validators import (
    gstin_check_character,
    luhn_check_digit,
    verhoeff_check_digit,
)


@dataclass(frozen=True)
class Sentinel:
    name: str
    category: PIICategory
    value: str
    valid: bool
    forbidden: tuple[str, ...]
    """Value forms and identifying fragments that must never appear in output."""

    def __repr__(self) -> str:  # keep values out of pytest parametrize ids / reprs
        return f"Sentinel({self.name})"


def _bump(digit: str) -> str:
    return str((int(digit) + 1) % 10)


_AADHAAR_BODY = "73918264051"
_AADHAAR = _AADHAAR_BODY + verhoeff_check_digit(_AADHAAR_BODY)
_AADHAAR_BAD = _AADHAAR[:-1] + _bump(_AADHAAR[-1])

_CARD_BODY = "527391846205173"
_CARD = _CARD_BODY + luhn_check_digit(_CARD_BODY)
_CARD_BAD = _CARD[:-1] + _bump(_CARD[-1])

_GSTIN_BODY = "29ZQXPS7391K1Z"
_GSTIN = _GSTIN_BODY + gstin_check_character(_GSTIN_BODY)
_GSTIN_BAD = _GSTIN_BODY + ("A" if _GSTIN[-1] != "A" else "B")

_GSTIN_LEGACY_BODY = "28ZQYPT4826M1Z"  # legacy state code 28
_GSTIN_LEGACY = _GSTIN_LEGACY_BODY + gstin_check_character(_GSTIN_LEGACY_BODY)
_GSTIN_99_BODY = "99ZQWPH5937N1Z"  # unrecognised state code 99, checksum correct
_GSTIN_99 = _GSTIN_99_BODY + gstin_check_character(_GSTIN_99_BODY)


def _spaced(digits: str) -> str:
    return " ".join(digits[i : i + 4] for i in range(0, len(digits), 4))


SENTINELS: tuple[Sentinel, ...] = (
    Sentinel(
        "aadhaar_valid",
        PIICategory.AADHAAR,
        _spaced(_AADHAAR),
        True,
        (_spaced(_AADHAAR), _AADHAAR, _AADHAAR[:8]),
    ),
    Sentinel(
        "aadhaar_bad_checksum",
        PIICategory.AADHAAR,
        _AADHAAR_BAD,
        False,
        (_AADHAAR_BAD, _AADHAAR_BAD[:8]),
    ),
    Sentinel(
        "card_valid",
        PIICategory.CARD_NUMBER,
        "-".join(_spaced(_CARD).split(" ")),
        True,
        ("-".join(_spaced(_CARD).split(" ")), _CARD, _CARD[:12]),
    ),
    Sentinel(
        "card_bad_luhn",
        PIICategory.CARD_NUMBER,
        _spaced(_CARD_BAD),
        False,
        (_spaced(_CARD_BAD), _CARD_BAD, _CARD_BAD[:12]),
    ),
    Sentinel("gstin_valid", PIICategory.GSTIN, _GSTIN, True, (_GSTIN, "ZQXPS7391K")),
    Sentinel("gstin_bad_check", PIICategory.GSTIN, _GSTIN_BAD, False, (_GSTIN_BAD, "ZQXPS")),
    Sentinel(
        "gstin_legacy_code",
        PIICategory.GSTIN,
        _GSTIN_LEGACY,
        True,  # valid structure/checksum; reported as legacy, not discarded
        (_GSTIN_LEGACY, "ZQYPT4826M"),
    ),
    Sentinel("gstin_code_99", PIICategory.GSTIN, _GSTIN_99, False, (_GSTIN_99, "ZQWPH5937N")),
    Sentinel("pan", PIICategory.PAN, "QZWPK4826J", True, ("QZWPK4826J", "QZWPK")),
    Sentinel("pan_bad_holder", PIICategory.PAN, "QZWDK4826J", False, ("QZWDK4826J", "QZWDK")),
    Sentinel(
        "mobile",
        PIICategory.INDIAN_MOBILE,
        "+91 7395184620",
        True,
        ("+91 7395184620", "7395184620", "739518"),
    ),
    Sentinel("mobile_bad_prefix", PIICategory.INDIAN_MOBILE, "5395184627", False, ("5395184627",)),
    Sentinel(
        "email",
        PIICategory.EMAIL,
        "zq7.sentinel@zq7-sentinel.example.com",
        True,
        ("zq7.sentinel@zq7-sentinel.example.com", "zq7.sentinel", "zq7-sentinel"),
    ),
    Sentinel(
        "email_no_dot",
        PIICategory.EMAIL,
        "zq8.sentinel@localhost",
        False,
        ("zq8.sentinel@localhost", "zq8.sentinel"),
    ),
    Sentinel("ifsc", PIICategory.IFSC, "ZQXB0S7N3TL", True, ("ZQXB0S7N3TL", "S7N3TL")),
    Sentinel("ifsc_bad_fifth", PIICategory.IFSC, "ZQXB1S7N3TM", False, ("ZQXB1S7N3TM",)),
)

VALID_SENTINELS = tuple(s for s in SENTINELS if s.valid)
INVALID_SENTINELS = tuple(s for s in SENTINELS if not s.valid)


def assert_no_leak(haystack: str, where: str, sentinels: tuple[Sentinel, ...] = SENTINELS) -> None:
    """Fail (without printing any value) if a sentinel form appears in ``haystack``."""
    for sentinel in sentinels:
        for index, fragment in enumerate(sentinel.forbidden):
            if fragment in haystack:
                pytest.fail(
                    f"raw PII leak: sentinel {sentinel.name!r} (form #{index}) found in {where}",
                    pytrace=False,
                )
