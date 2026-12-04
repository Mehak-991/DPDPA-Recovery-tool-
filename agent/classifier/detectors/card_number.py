"""Payment card number: 13-19 digits, optionally separated by single spaces or hyphens.

The match must not start or end inside a word (``ABC4111...``), or inside a longer digit
group, including one joined by a separator. So a 24-digit grouped number is not reported
as a 19-digit card.

Regex only. Luhn validation is not applied here, so other long digit strings (for
example 14-digit timestamps) can match.
"""

import re

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.base import RegexDetector

CARD_NUMBER_PATTERN = re.compile(
    r"(?<!\w)(?<!\d[ -])\d(?:[ -]?\d){12,18}(?!\w)(?![ -]\d)",
    re.ASCII,
)

CARD_NUMBER_DETECTOR = RegexDetector(
    category=PIICategory.CARD_NUMBER,
    pattern=CARD_NUMBER_PATTERN,
    description="13-19 digit card-number-shaped sequence, optional space/hyphen separators",
)
