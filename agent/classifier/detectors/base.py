"""Shared types for regex pattern detectors.

A regex match is a *candidate* only: it means the text has the shape of an identifier,
not that it is a valid one. Checksum validation (Aadhaar Verhoeff, card Luhn, GSTIN
check character) is a separate, later step.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from agent.classifier.categories import PIICategory


@dataclass(frozen=True, slots=True)
class PatternMatch:
    """One candidate match. ``value`` is raw data: it is hidden from ``repr()``."""

    category: PIICategory
    start: int
    end: int
    value: str = field(repr=False)

    @property
    def span(self) -> tuple[int, int]:
        return (self.start, self.end)


@dataclass(frozen=True, slots=True)
class RegexDetector:
    """A named, compiled pattern for one personal-data category.

    Patterns must be compiled with ``re.ASCII`` so that ``\\d`` and ``\\b`` only
    consider ASCII digits and word characters.
    """

    category: PIICategory
    pattern: re.Pattern[str]
    description: str

    def __post_init__(self) -> None:
        if not self.pattern.flags & re.ASCII:
            raise ValueError(f"{self.category} pattern must be compiled with re.ASCII")

    def finditer(self, text: str) -> Iterator[PatternMatch]:
        """Yield every non-overlapping candidate match in ``text``."""
        for m in self.pattern.finditer(text):
            yield PatternMatch(self.category, m.start(), m.end(), m.group())

    def find_all(self, text: str) -> list[PatternMatch]:
        """Return every candidate match (values and positions) in ``text``."""
        return list(self.finditer(text))

    def find_spans(self, text: str) -> list[tuple[int, int]]:
        """Return only the ``(start, end)`` positions of each candidate match."""
        return [m.span() for m in self.pattern.finditer(text)]

    def search(self, text: str) -> bool:
        """True if ``text`` contains at least one candidate match."""
        return self.pattern.search(text) is not None

    def count(self, text: str) -> int:
        """Number of non-overlapping candidate matches in ``text``."""
        return sum(1 for _ in self.pattern.finditer(text))
