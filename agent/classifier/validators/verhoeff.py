"""Verhoeff checksum (dihedral group D5), used by Aadhaar.

Detects every single-digit error and every adjacent transposition. Works on strings of
ASCII digits only; callers normalise and length-check first.
"""

from typing import Final

# Multiplication table d(j, k) of the dihedral group D5.
_D: Final = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

# Permutation table p(pos mod 8, digit); row i is row 1 applied i times.
_P: Final = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

# Inverse table: d(j, inv(j)) == 0.
_INV: Final = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def _is_ascii_digits(value: object) -> bool:
    return isinstance(value, str) and value.isascii() and value.isdigit()


def verhoeff_is_valid(digits: str) -> bool:
    """True if ``digits`` (ASCII digits, check digit last) has a valid Verhoeff checksum."""
    if not _is_ascii_digits(digits):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][ord(ch) - 48]]
    return c == 0


def verhoeff_check_digit(digits: str) -> str:
    """Return the Verhoeff check digit to append to ``digits`` (ASCII digits).

    Raises:
        ValueError: if ``digits`` is empty or not ASCII digits (the value is not echoed).
    """
    if not _is_ascii_digits(digits):
        raise ValueError("Verhoeff input must be a non-empty string of ASCII digits")
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[(i + 1) % 8][ord(ch) - 48]]
    return str(_INV[c])
