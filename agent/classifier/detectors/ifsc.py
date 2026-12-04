"""IFSC (Indian Financial System Code): 4-letter bank code, ``0``, 6-char branch code."""

import re

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.base import RegexDetector

IFSC_PATTERN = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.ASCII)

IFSC_DETECTOR = RegexDetector(
    category=PIICategory.IFSC,
    pattern=IFSC_PATTERN,
    description="11-character IFSC: AAAA0XXXXXX",
)
