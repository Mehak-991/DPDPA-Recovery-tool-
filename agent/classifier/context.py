"""Non-value signals for scoring: column-name hints and context words near a match.

* **Name hint**: the column name suggests the category (``aadhaar_no``, ``mobile``).
* **Context hit**: a category keyword appears in the text just before or after an
  accepted match (``"PAN: ABCPE1234F"``, ``"call 98765 ..."``). The matched value itself
  is excluded from the window.

Both work on lower-cased word tokens, so ``company`` does not hint ``pan``. Keyword
lists are deliberately short and English-only. Short keywords (fewer than 4 letters,
such as ``pan``, ``uid``, ``gst`` or ``cc``) must match a whole token. Longer ones may
also prefix a token (``aadhaarno``, ``emailid``, ``mobileno``).
"""

import re
from collections.abc import Mapping
from typing import Final

from agent.classifier.categories import PIICategory

CONTEXT_WINDOW_CHARS: Final = 40

CATEGORY_KEYWORDS: Final[Mapping[PIICategory, frozenset[str]]] = {
    PIICategory.AADHAAR: frozenset({"aadhaar", "aadhar", "adhaar", "uid", "uidai"}),
    PIICategory.PAN: frozenset({"pan", "pancard"}),
    PIICategory.INDIAN_MOBILE: frozenset(
        {"mobile", "mob", "phone", "cell", "contact", "whatsapp", "call", "tel", "msisdn"}
    ),
    PIICategory.EMAIL: frozenset({"email", "mail", "emailid"}),
    PIICategory.IFSC: frozenset({"ifsc"}),
    PIICategory.GSTIN: frozenset({"gstin", "gst", "gstn"}),
    PIICategory.CARD_NUMBER: frozenset(
        {"card", "credit", "debit", "cc", "visa", "mastercard", "rupay", "ccnum"}
    ),
}

_TOKEN = re.compile(r"[a-z0-9]+", re.ASCII)


def _tokens(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


def _token_matches(token: str, keywords: frozenset[str]) -> bool:
    if token in keywords:
        return True
    return any(len(k) >= 4 and token.startswith(k) for k in keywords)


def has_name_hint(column: str, category: PIICategory) -> bool:
    """True if the column name suggests ``category``."""
    keywords = CATEGORY_KEYWORDS.get(category, frozenset())
    return any(_token_matches(t, keywords) for t in _tokens(column))


def has_context(text: str, start: int, end: int, category: PIICategory) -> bool:
    """True if a ``category`` keyword appears within the window around ``text[start:end]``.

    The window is ``CONTEXT_WINDOW_CHARS`` characters on each side, excluding the match.
    """
    keywords = CATEGORY_KEYWORDS.get(category, frozenset())
    before = text[max(0, start - CONTEXT_WINDOW_CHARS) : start]
    after = text[end : end + CONTEXT_WINDOW_CHARS]
    return any(_token_matches(t, keywords) for t in (*_tokens(before), *_tokens(after)))
