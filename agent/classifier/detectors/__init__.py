"""Regex pattern detectors, one module per personal-data category."""

from agent.classifier.detectors.aadhaar import AADHAAR_DETECTOR
from agent.classifier.detectors.base import PatternMatch, RegexDetector
from agent.classifier.detectors.card_number import CARD_NUMBER_DETECTOR
from agent.classifier.detectors.email import EMAIL_DETECTOR
from agent.classifier.detectors.gstin import GSTIN_DETECTOR
from agent.classifier.detectors.ifsc import IFSC_DETECTOR
from agent.classifier.detectors.indian_mobile import INDIAN_MOBILE_DETECTOR
from agent.classifier.detectors.pan import PAN_DETECTOR

DEFAULT_DETECTORS: tuple[RegexDetector, ...] = (
    AADHAAR_DETECTOR,
    PAN_DETECTOR,
    INDIAN_MOBILE_DETECTOR,
    EMAIL_DETECTOR,
    IFSC_DETECTOR,
    GSTIN_DETECTOR,
    CARD_NUMBER_DETECTOR,
)

__all__ = [
    "AADHAAR_DETECTOR",
    "CARD_NUMBER_DETECTOR",
    "DEFAULT_DETECTORS",
    "EMAIL_DETECTOR",
    "GSTIN_DETECTOR",
    "IFSC_DETECTOR",
    "INDIAN_MOBILE_DETECTOR",
    "PAN_DETECTOR",
    "PatternMatch",
    "RegexDetector",
]
