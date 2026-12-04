"""Email address: a practical subset of RFC 5322 ``addr-spec``.

Supported:
    * local part: RFC 5322 ``dot-atom`` (atext characters, single dots between atoms,
      no leading/trailing dot), at most 64 characters;
    * domain: one or more DNS labels (alphanumeric, inner hyphens, at most 63 characters)
      followed by an alphabetic TLD of 2-63 letters. A dot in the domain is required.

Not supported (rare in stored data, high false-positive cost): quoted local parts,
comments, IP-literal domains, and dotless domains such as ``user@localhost``.
"""

import re

from agent.classifier.categories import PIICategory
from agent.classifier.detectors.base import RegexDetector

_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]"
_LOCAL = rf"(?=[^@\s]{{1,64}}@){_ATEXT}+(?:\.{_ATEXT}+)*"
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMAIN = rf"(?:{_LABEL}\.)+[A-Za-z]{{2,63}}"

EMAIL_PATTERN = re.compile(
    # Do not start inside a longer atom / dotted run, do not stop inside a label.
    rf"(?<![A-Za-z0-9!#$%&'*+/=?^_`{{|}}~.-]){_LOCAL}@{_DOMAIN}(?![A-Za-z0-9_-])",
    re.ASCII,
)

EMAIL_DETECTOR = RegexDetector(
    category=PIICategory.EMAIL,
    pattern=EMAIL_PATTERN,
    description="Email address (RFC 5322 dot-atom subset, dotted domain required)",
)
