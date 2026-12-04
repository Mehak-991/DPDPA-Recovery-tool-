"""Indian mobile number: 10 digits starting 6-9, with optional ``+91`` or ``0`` prefix.

``+91`` may be followed by one hyphen or whitespace character. The lookbehind stops a
match from starting in the middle of a longer digit run.
"""

import re

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.base import RegexDetector

INDIAN_MOBILE_PATTERN = re.compile(r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{9}\b", re.ASCII)

INDIAN_MOBILE_DETECTOR = RegexDetector(
    category=PIICategory.INDIAN_MOBILE,
    pattern=INDIAN_MOBILE_PATTERN,
    description="10-digit Indian mobile number (6-9 start), optional +91 / 0 prefix",
)
