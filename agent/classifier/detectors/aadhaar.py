"""Aadhaar number: 12 digits, first digit 2-9, optionally grouped 4-4-4 with whitespace.

Regex only. Verhoeff checksum validation is not applied here.
"""

import re

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.base import RegexDetector

AADHAAR_PATTERN = re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b", re.ASCII)

AADHAAR_DETECTOR = RegexDetector(
    category=PIICategory.AADHAAR,
    pattern=AADHAAR_PATTERN,
    description="12-digit Aadhaar-shaped number (first digit 2-9), optional 4-4-4 spacing",
)
