"""Aadhaar validation: 12-digit structure plus Verhoeff checksum.

Accepted layout matches the Day 3 detector: ``NNNN NNNN NNNN`` with an optional single
whitespace character between groups. The first digit must be 2-9.
"""

import re

from agent.classifier.validators.verhoeff import verhoeff_is_valid

_AADHAAR_LAYOUT = re.compile(r"[2-9]\d{3}\s?\d{4}\s?\d{4}", re.ASCII)
_WHITESPACE = re.compile(r"\s", re.ASCII)


def normalize_aadhaar(value: object) -> str | None:
    """Return the 12 digits of a well-formed Aadhaar candidate, else ``None``.

    Only the permitted separators (one whitespace character between 4-digit groups) are
    removed. Anything else (other lengths, letters, hyphens, a leading 0 or 1) is
    rejected. The checksum is NOT checked here.
    """
    if not isinstance(value, str) or _AADHAAR_LAYOUT.fullmatch(value) is None:
        return None
    return _WHITESPACE.sub("", value)


def is_valid_aadhaar(value: object) -> bool:
    """True if ``value`` is a well-formed Aadhaar number with a valid Verhoeff checksum.

    This is a structural/checksum check only, not a check against UIDAI records.
    Never raises for bad input.
    """
    digits = normalize_aadhaar(value)
    return digits is not None and verhoeff_is_valid(digits)
