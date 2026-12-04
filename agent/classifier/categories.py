"""Personal-data categories produced by the pattern detectors.

Values are stable identifiers suitable for ``findings.category``.
"""

from enum import StrEnum


class PIICategory(StrEnum):
    AADHAAR = "aadhaar"
    PAN = "pan"
    INDIAN_MOBILE = "indian_mobile"
    EMAIL = "email"
    IFSC = "ifsc"
    GSTIN = "gstin"
    CARD_NUMBER = "card_number"
