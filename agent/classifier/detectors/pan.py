"""PAN (Permanent Account Number): AAAPA9999A.

Five letters (the 4th is the holder-type code), four digits, one letter. Upper case
only.
"""

import re

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.base import RegexDetector

PAN_PATTERN = re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b", re.ASCII)

PAN_DETECTOR = RegexDetector(
    category=PIICategory.PAN,
    pattern=PAN_PATTERN,
    description="PAN-shaped code with a valid holder-type letter in position 4",
)
