"""GSTIN: 2-digit state code, embedded PAN, entity number, ``Z``, check character.

Regex only. The check character is not validated here.
"""

import re

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.base import RegexDetector

GSTIN_PATTERN = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", re.ASCII)

GSTIN_DETECTOR = RegexDetector(
    category=PIICategory.GSTIN,
    pattern=GSTIN_PATTERN,
    description="15-character GSTIN-shaped code",
)
