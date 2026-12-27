"""Safe asset names (Day 20): what the agent may tell the Core about a table's name.

Names are chosen by the client and can themselves contain personal data
(``visits_9876543210``). Before anything is sent, each part of ``schema.table`` is checked:

* a plain name (ASCII letters, digits, ``_ $ -`` and inner spaces, at most 64 characters)
  in which no personal identifier is recognised is sent as it is;
* any other name is replaced by an **opaque reference**: ``~`` and 16 hex digits of an HMAC
  keyed with a random key that stays on this agent. The same name always gives the same
  reference, so the inventory stays comparable, but the Core cannot recover the name, not
  even by trying all phone numbers.

Recognised: Aadhaar, card number and GSTIN (with their checksums), PAN, Indian mobile
number, email address, and any run of 10 or more digits that is not a timestamp.
**Not recognised:** a person's name written in letters (``patient_asha_verma``). No pattern
can tell it from an ordinary word; such sources need a review before they are scanned.

The key is created on first use in the agent's state directory. Without a state directory,
a source with such a name fails closed (``state_dir_required``). If the key is lost, the
references change, and the Core reports the old ones as missing.
"""

import contextlib
import hashlib
import hmac
import os
import re
import secrets
import stat
import tempfile
from pathlib import Path
from typing import Final

from agent.classifier.detectors import (
    AADHAAR_DETECTOR,
    CARD_NUMBER_DETECTOR,
    EMAIL_DETECTOR,
    GSTIN_DETECTOR,
    INDIAN_MOBILE_DETECTOR,
)
from agent.classifier.validators import ValidationStatus, validate
from agent.runtime.errors import TaskFailure

KEY_FILE: Final = ".asset-ref-key"
KEY_BYTES: Final = 32

# The Core accepts exactly these parts (backend/store/asset_repository.py; a unit test keeps
# the two in step).
SAFE_PART: Final = r"[A-Za-z0-9_$](?:[A-Za-z0-9_$ -]{0,62}[A-Za-z0-9_$-])?"
_SAFE_RE: Final = re.compile(SAFE_PART, re.ASCII)

_DETECTORS: Final = (
    AADHAAR_DETECTOR,
    CARD_NUMBER_DETECTOR,
    GSTIN_DETECTOR,
    INDIAN_MOBILE_DETECTOR,
    EMAIL_DETECTOR,
)
# The PAN detector's pattern without word boundaries: names are often written together.
_PAN_ANYWHERE: Final = re.compile(r"[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]", re.ASCII)
_LONG_NUMBER: Final = re.compile(r"\d{10,}", re.ASCII)
_TIMESTAMP: Final = re.compile(
    r"(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"  # YYYYMMDD
    r"(?:[01]\d|2[0-3])(?:[0-5]\d(?:[0-5]\d)?)?",  # HH[MM[SS]]
    re.ASCII,
)


def has_personal_identifier(name: str) -> bool:
    """Whether ``name`` contains something shaped like a personal identifier."""
    if any(not _TIMESTAMP.fullmatch(number) for number in _LONG_NUMBER.findall(name)):
        return True
    upper = name.upper()
    joined = re.sub(r"(?<=\d)[ _$-]+(?=\d)", "", upper)  # 98765_43210
    if _PAN_ANYWHERE.search(upper):
        return True
    variants = {
        name,
        re.sub(r"[_$-]", " ", upper),
        re.sub(r"\D+", " ", upper).strip(),  # digits glued to letters
        re.sub(r"\D+", " ", joined).strip(),
    }
    return any(
        validate(match.category, match.value) is not ValidationStatus.INVALID
        for text in variants
        for detector in _DETECTORS
        for match in detector.finditer(text)
    )


def is_safe(name: str) -> bool:
    return _SAFE_RE.fullmatch(name) is not None and not has_personal_identifier(name)


class AssetNamer:
    """Builds the paths sent to the Core. The key is loaded only when it is needed."""

    def __init__(self, state_dir: Path | None) -> None:
        self._state_dir = state_dir
        self._key: bytes | None = None

    def __repr__(self) -> str:
        return "AssetNamer()"

    def path(self, schema: str, table: str) -> str:
        """``schema.table`` with unsafe parts replaced.

        Raises:
            TaskFailure: ``configuration`` with ``state_dir_required`` or
                ``state_dir_unusable`` when a reference is needed but there is no key.
        """
        left = schema if is_safe(schema) else self._reference("schema", schema)
        right = table if is_safe(table) else self._reference("table", schema, table)
        return f"{left}.{right}"

    def _reference(self, *parts: str) -> str:
        if self._key is None:
            self._key = self._load()
        message = "\0".join(parts).encode("utf-8", "surrogatepass")
        return "~" + hmac.new(self._key, message, hashlib.sha256).hexdigest()[:16]

    def _load(self) -> bytes:
        if self._state_dir is None:
            raise TaskFailure("configuration", "state_dir_required")
        path = self._state_dir / KEY_FILE
        try:
            if not path.exists():
                self._create(path)
            key = path.read_bytes()
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError as exc:
            raise TaskFailure(
                "configuration", "state_dir_unusable", cause_type=type(exc).__name__
            ) from None
        if len(key) != KEY_BYTES or (os.name == "posix" and mode & 0o077):
            raise TaskFailure("configuration", "state_dir_unusable")
        return key

    @staticmethod
    def _create(path: Path) -> None:
        """Atomically: a crash leaves no partial key, and of two agents one key wins."""
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=KEY_FILE)  # mode 0600
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(secrets.token_bytes(KEY_BYTES))
                handle.flush()
                os.fsync(handle.fileno())
            with contextlib.suppress(FileExistsError):
                os.link(tmp, path)
        finally:
            os.unlink(tmp)
