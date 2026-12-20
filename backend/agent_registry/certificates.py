"""Agent client-certificate parsing and fingerprinting (public material only).

The registry stores an agent's **certificate fingerprint** (SHA-256 of the DER-encoded
certificate) as its identity reference, plus the serial number and validity window.

What is accepted at registration (``parse_agent_certificate``):

* exactly one PEM ``CERTIFICATE`` block, at most 16 KiB;
* **no private key** of any kind anywhere in the input (rejected outright, and the
  input is never stored, logged or echoed);
* an end-entity certificate (``BasicConstraints`` CA=false or absent), not a CA;
* a strong key: RSA >= 2048 bits, EC on P-256/P-384/P-521, or Ed25519/Ed448;
* if Extended Key Usage is present, it must allow TLS client authentication;
* currently valid (``not_before <= now < not_after``).

This module does **not** verify the certificate chain or revocation lists: that is the
job of the TLS terminator that performs mutual TLS (see ``authentication.py`` and
``docs/agent-registry.md``). It never generates keys or certificates.
"""

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from backend.agent_registry.errors import InvalidCertificateError

MAX_PEM_BYTES: Final = 16 * 1024
MIN_RSA_BITS: Final = 2048
ALLOWED_EC_CURVES: Final = frozenset({"secp256r1", "secp384r1", "secp521r1"})
_PEM_CERT_RE: Final = re.compile(r"-----BEGIN CERTIFICATE-----")
_PRIVATE_MARKER_RE: Final = re.compile(r"PRIVATE KEY", re.IGNORECASE)
_FINGERPRINT_RE: Final = re.compile(r"(?:[0-9a-f]{2}:?){31}[0-9a-f]{2}", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class CertificateIdentity:
    """Public, non-secret facts identifying an agent certificate."""

    fingerprint_sha256: str
    serial_hex: str
    not_before: datetime
    not_after: datetime

    def is_valid_at(self, moment: datetime) -> bool:
        return self.not_before <= moment < self.not_after


def fingerprint_der(der: bytes) -> str:
    """SHA-256 of a DER certificate, as 64 lowercase hex characters."""
    return hashlib.sha256(der).hexdigest()


def normalize_fingerprint(value: str) -> str:
    """Accept ``AB:CD:...`` or ``abcd...`` (SHA-256) and return 64 lowercase hex chars.

    Raises:
        InvalidCertificateError: not a SHA-256 fingerprint.
    """
    if not isinstance(value, str) or not _FINGERPRINT_RE.fullmatch(value.strip()):
        raise InvalidCertificateError("fingerprint must be a SHA-256 hex digest")
    return value.strip().replace(":", "").lower()


def identity_of(certificate: x509.Certificate) -> CertificateIdentity:
    der = certificate.public_bytes(serialization.Encoding.DER)
    return CertificateIdentity(
        fingerprint_sha256=fingerprint_der(der),
        serial_hex=format(certificate.serial_number, "x"),
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
    )


def _check_key(certificate: x509.Certificate) -> None:
    key = certificate.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < MIN_RSA_BITS:
            raise InvalidCertificateError(f"RSA keys must be at least {MIN_RSA_BITS} bits")
    elif isinstance(key, ec.EllipticCurvePublicKey):
        if key.curve.name not in ALLOWED_EC_CURVES:
            raise InvalidCertificateError("EC keys must use P-256, P-384 or P-521")
    elif not isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        raise InvalidCertificateError("unsupported certificate key type")


def _check_usage(certificate: x509.Certificate) -> None:
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound:
        constraints = None
    if constraints is not None and constraints.value.ca:
        raise InvalidCertificateError("a CA certificate cannot be an agent identity")
    try:
        eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    except x509.ExtensionNotFound:
        return
    if ExtendedKeyUsageOID.CLIENT_AUTH not in eku.value:
        raise InvalidCertificateError("the certificate does not allow TLS client authentication")


def check_agent_certificate(certificate: x509.Certificate, *, now: datetime) -> None:
    """Key strength, end-entity and client-auth usage, and current validity."""
    _check_key(certificate)
    _check_usage(certificate)
    if not identity_of(certificate).is_valid_at(now):
        raise InvalidCertificateError("the certificate is expired or not yet valid")


def parse_agent_certificate(pem: str, *, now: datetime | None = None) -> CertificateIdentity:
    """Validate one PEM agent certificate and return its public identity.

    Error messages describe the problem class only and never include the input.

    Raises:
        InvalidCertificateError: see the module docstring for the rules.
    """
    if not isinstance(pem, str) or not pem.strip():
        raise InvalidCertificateError("a PEM certificate is required")
    if len(pem.encode("utf-8", "replace")) > MAX_PEM_BYTES:
        raise InvalidCertificateError(f"the certificate must be at most {MAX_PEM_BYTES} bytes")
    if _PRIVATE_MARKER_RE.search(pem):
        raise InvalidCertificateError(
            "private key material must never be submitted; send the public certificate only"
        )
    if len(_PEM_CERT_RE.findall(pem)) != 1:
        raise InvalidCertificateError("exactly one PEM certificate is required")
    try:
        certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise InvalidCertificateError("the certificate could not be parsed") from None
    check_agent_certificate(certificate, now=now or datetime.now(UTC))
    return identity_of(certificate)
