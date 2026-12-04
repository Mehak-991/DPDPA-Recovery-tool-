"""GSTIN validation: structure, state code, embedded PAN and check character.

GSTIN layout (15 characters)::

    SS PPPPPPPPPP E Z C
    |  |          | | +- check character (mod-36 checksum, below)
    |  |          | +--- always "Z"
    |  |          +----- entity number for the same PAN in the state: 1-9, then A-Z
    |  +---------------- PAN of the registered person
    +------------------- state / UT code (see GSTIN_STATE_CODES)

The check character uses the GSTN mod-36 algorithm: map each of the first 14 characters
to 0-35 (``0-9`` then ``A-Z``), multiply by 1 and 2 alternately from the left, add the
quotient and remainder of each product divided by 36, and the check value is
``(36 - sum mod 36) mod 36``.

This is structural and checksum validation only. It does NOT verify that the GSTIN is
registered on the GST portal.
"""

import re
from typing import Final

from agent.classifier.detectors.pan import PAN_PATTERN

GSTIN_ALPHABET: Final = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Project rule for valid state / UT codes:
#   01-38  States and Union Territories, including 37 (Andhra Pradesh, post-2014) and
#          38 (Ladakh). Retired codes 25 (Daman & Diu, merged into 26 in 2020) and 28
#          (pre-2014 Andhra Pradesh) are kept because registrations issued under them
#          may still be present in stored data.
#   97     Other Territory
#   99     Centre Jurisdiction
# Everything else (00, 39-96, 98) is rejected.
GSTIN_STATE_CODES: Final = frozenset({f"{n:02d}" for n in range(1, 39)} | {"97", "99"})

_GSTIN_LAYOUT = re.compile(r"\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]", re.ASCII)


def gstin_check_character(first14: str) -> str:
    """Return the check character for the first 14 GSTIN characters.

    Raises:
        ValueError: if ``first14`` is not 14 characters from ``0-9A-Z`` (the value is
            not echoed).
    """
    if not isinstance(first14, str) or len(first14) != 14:
        raise ValueError("GSTIN checksum input must be exactly 14 characters")
    total = 0
    for i, ch in enumerate(first14):
        code = GSTIN_ALPHABET.find(ch)
        if code < 0:
            raise ValueError("GSTIN checksum input contains a character outside 0-9A-Z")
        product = code * (2 if i % 2 else 1)
        total += product // 36 + product % 36
    return GSTIN_ALPHABET[(36 - total % 36) % 36]


def is_valid_gstin(value: object) -> bool:
    """True if ``value`` is a structurally valid GSTIN with a correct check character.

    Checks, in order: 15-character layout, state code in ``GSTIN_STATE_CODES``, embedded
    PAN structure (holder-type letter included), and the mod-36 check character.
    Upper case only, no surrounding whitespace. Never raises for bad input.
    """
    if not isinstance(value, str) or _GSTIN_LAYOUT.fullmatch(value) is None:
        return False
    if value[:2] not in GSTIN_STATE_CODES:
        return False
    if PAN_PATTERN.fullmatch(value[2:12]) is None:
        return False
    return gstin_check_character(value[:14]) == value[14]
