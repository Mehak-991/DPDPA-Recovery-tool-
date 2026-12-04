"""Checksum / structural validators: the stage that runs AFTER regex detection.

Detection (``agent.classifier.detectors``) finds candidates by shape. Validation decides
whether a candidate is internally consistent. Only three categories have a checksum:

* Aadhaar: Verhoeff
* card number: Luhn
* GSTIN: state code, embedded PAN and mod-36 check character

GSTINs with a legacy state code (25, 28) that are otherwise valid get their own
status, ``LEGACY``, so they are neither accepted as current nor discarded as invalid.

Other categories have no checksum and are reported as ``NOT_APPLICABLE`` (pattern
match only). Validators are pure functions: they return a result and never raise,
log or store the value.
"""

from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import Final

from agent.classifier.categories import PIICategory
from agent.classifier.validators.aadhaar import is_valid_aadhaar, normalize_aadhaar
from agent.classifier.validators.gstin import (
    GSTIN_LEGACY_STATE_CODES,
    GSTIN_STATE_CODES,
    GstinValidationResult,
    classify_gstin,
    gstin_check_character,
    is_valid_gstin,
)
from agent.classifier.validators.luhn import (
    is_valid_card_number,
    luhn_check_digit,
    luhn_is_valid,
    normalize_card_number,
)
from agent.classifier.validators.verhoeff import verhoeff_check_digit, verhoeff_is_valid


class ValidationStatus(StrEnum):
    VALID = "valid"
    """Structure and checksum are correct (not a registry lookup)."""
    INVALID = "invalid"
    """Malformed, or the checksum does not match."""
    NOT_APPLICABLE = "not_applicable"
    """The category has no checksum; the regex match is the only evidence."""
    LEGACY = "legacy"
    """Structure and checksum are correct, but the identifier uses a legacy code
    (currently only GSTIN state codes 25 and 28). Not a registry lookup either."""


Validator = Callable[[object], bool]

VALIDATORS: Final[Mapping[PIICategory, Validator]] = {
    PIICategory.AADHAAR: is_valid_aadhaar,
    PIICategory.CARD_NUMBER: is_valid_card_number,
    PIICategory.GSTIN: is_valid_gstin,
}

VALIDATION_METHODS: Final[Mapping[PIICategory, str]] = {
    PIICategory.AADHAAR: "verhoeff",
    PIICategory.CARD_NUMBER: "luhn",
    PIICategory.GSTIN: "gstin-mod36",
}


def validate(category: PIICategory, value: object) -> ValidationStatus:
    """Validate one detected candidate. Never raises for bad input.

    For GSTIN, ``classify_gstin`` decides: ``VALID_CURRENT`` maps to ``VALID``,
    ``LEGACY_CODE`` to ``LEGACY``, and every other result to ``INVALID``.
    """
    if category is PIICategory.GSTIN:
        result = classify_gstin(value)
        if result is GstinValidationResult.VALID_CURRENT:
            return ValidationStatus.VALID
        if result is GstinValidationResult.LEGACY_CODE:
            return ValidationStatus.LEGACY
        return ValidationStatus.INVALID
    validator = VALIDATORS.get(category)
    if validator is None:
        return ValidationStatus.NOT_APPLICABLE
    return ValidationStatus.VALID if validator(value) else ValidationStatus.INVALID


__all__ = [
    "GSTIN_LEGACY_STATE_CODES",
    "GSTIN_STATE_CODES",
    "VALIDATION_METHODS",
    "VALIDATORS",
    "GstinValidationResult",
    "ValidationStatus",
    "classify_gstin",
    "gstin_check_character",
    "is_valid_aadhaar",
    "is_valid_card_number",
    "is_valid_gstin",
    "luhn_check_digit",
    "luhn_is_valid",
    "normalize_aadhaar",
    "normalize_card_number",
    "validate",
    "verhoeff_check_digit",
    "verhoeff_is_valid",
]
