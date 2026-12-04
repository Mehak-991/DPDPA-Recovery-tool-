"""Payment card validation: 13-19 digits plus Luhn (mod 10) checksum.

Single spaces or hyphens between digits are permitted and removed before checking.
"""

import re
from typing import Final

MIN_CARD_DIGITS: Final = 13
MAX_CARD_DIGITS: Final = 19

_CARD_LAYOUT = re.compile(r"\d(?:[ -]?\d)*", re.ASCII)


def _is_ascii_digits(value: object) -> bool:
    return isinstance(value, str) and value.isascii() and value.isdigit()


def luhn_is_valid(digits: str) -> bool:
    """True if ``digits`` (ASCII digits, check digit last) passes the Luhn check."""
    if not _is_ascii_digits(digits):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(digits: str) -> str:
    """Return the Luhn check digit to append to ``digits`` (ASCII digits).

    Raises:
        ValueError: if ``digits`` is empty or not ASCII digits (the value is not echoed).
    """
    if not _is_ascii_digits(digits):
        raise ValueError("Luhn input must be a non-empty string of ASCII digits")
    for candidate in "0123456789":
        if luhn_is_valid(digits + candidate):
            return candidate
    raise AssertionError("unreachable: one Luhn check digit always exists")  # pragma: no cover


def normalize_card_number(value: object) -> str | None:
    """Return the digits of a well-formed 13-19 digit card candidate, else ``None``.

    Single spaces or hyphens between digits are removed. Letters, other punctuation,
    doubled or leading/trailing separators, and out-of-range lengths are rejected.
    The checksum is NOT checked here.
    """
    if not isinstance(value, str) or _CARD_LAYOUT.fullmatch(value) is None:
        return None
    digits = value.replace(" ", "").replace("-", "")
    if not MIN_CARD_DIGITS <= len(digits) <= MAX_CARD_DIGITS:
        return None
    return digits


def is_valid_card_number(value: object) -> bool:
    """True if ``value`` is a well-formed 13-19 digit number that passes Luhn.

    Luhn only proves the number is internally consistent; it does not prove a card was
    ever issued. Never raises for bad input.
    """
    digits = normalize_card_number(value)
    return digits is not None and luhn_is_valid(digits)
