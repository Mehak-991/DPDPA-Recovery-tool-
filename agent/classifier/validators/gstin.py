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
registered, active or correctly attributed on the GST portal / registry.
"""

import re
from enum import StrEnum
from typing import Final

from agent.classifier.detectors.pan import PAN_PATTERN

GSTIN_ALPHABET: Final = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Approved project rule for state / UT codes.
#
# Current codes: 01-24, 26-27, 29-38 and 97 (Other Territory).
GSTIN_STATE_CODES: Final = frozenset(
    {f"{n:02d}" for n in (*range(1, 25), 26, 27, *range(29, 39))} | {"97"}
)
# Legacy codes: 25 (Daman & Diu, merged into 26 in 2020) and 28 (pre-2014 Andhra
# Pradesh). They are reported as ``LEGACY_CODE``: neither accepted as current nor
# discarded as ordinary invalid data, because historic records can still hold them.
GSTIN_LEGACY_STATE_CODES: Final = frozenset({"25", "28"})
# Everything else, including 99 and 00, 39-96 and 98, is INVALID_STATE_CODE.

_GSTIN_LAYOUT = re.compile(r"\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]", re.ASCII)


class GstinValidationResult(StrEnum):
    """Outcome of :func:`classify_gstin`. Checks run in the order listed."""

    INVALID_FORMAT = "invalid_format"
    """Not a 15-character upper-case GSTIN layout (or not a string)."""
    INVALID_STATE_CODE = "invalid_state_code"
    """State code is neither current nor legacy (e.g. 00, 99)."""
    INVALID_PAN = "invalid_pan"
    """Characters 3-12 are not a structurally valid PAN."""
    INVALID_CHECKSUM = "invalid_checksum"
    """The mod-36 check character does not match."""
    LEGACY_CODE = "legacy_code"
    """Structure, PAN and checksum are valid, but the state code is legacy (25, 28)."""
    VALID_CURRENT = "valid_current"
    """Structure, PAN and checksum are valid, and the state code is current."""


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


def classify_gstin(value: object) -> GstinValidationResult:
    """Classify ``value`` as a GSTIN. Never raises for bad input.

    Checks, in order: 15-character layout, state code (unrecognised codes stop here),
    embedded PAN structure, mod-36 check character. A GSTIN that passes every check is
    ``VALID_CURRENT``, or ``LEGACY_CODE`` if its state code is legacy. A legacy code is
    reported only once the rest of the GSTIN is valid, so ``LEGACY_CODE`` always means
    "well-formed, but issued under a retired state code".
    """
    if not isinstance(value, str) or _GSTIN_LAYOUT.fullmatch(value) is None:
        return GstinValidationResult.INVALID_FORMAT
    state = value[:2]
    legacy = state in GSTIN_LEGACY_STATE_CODES
    if not legacy and state not in GSTIN_STATE_CODES:
        return GstinValidationResult.INVALID_STATE_CODE
    if PAN_PATTERN.fullmatch(value[2:12]) is None:
        return GstinValidationResult.INVALID_PAN
    if gstin_check_character(value[:14]) != value[14]:
        return GstinValidationResult.INVALID_CHECKSUM
    return GstinValidationResult.LEGACY_CODE if legacy else GstinValidationResult.VALID_CURRENT


def is_valid_gstin(value: object) -> bool:
    """True only if ``value`` is a well-formed GSTIN with a *current* state code.

    Legacy-coded GSTINs return False here; use :func:`classify_gstin` to tell them
    apart from invalid ones. Never raises for bad input.
    """
    return classify_gstin(value) is GstinValidationResult.VALID_CURRENT
