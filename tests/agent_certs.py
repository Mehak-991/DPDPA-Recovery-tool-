"""Synthetic agent certificates generated in memory for tests (never written to disk).

Each call creates a fresh key pair and a self-signed certificate. The private key is
only used to sign and is then discarded, except where a test needs to prove that
private material is rejected.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

KeyKind = Literal["ec", "ec-p192", "rsa", "rsa-1024", "ed25519"]


@dataclass(frozen=True)
class TestCert:
    __test__ = False  # not a pytest class

    pem: str
    der: bytes
    certificate: x509.Certificate
    private_key_pem: str


def _key(kind: KeyKind) -> Any:
    if kind == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    if kind == "ec-p192":
        return ec.generate_private_key(ec.SECP192R1())
    if kind == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "rsa-1024":
        return rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 - deliberately weak, must be rejected
    return ed25519.Ed25519PrivateKey.generate()


def make_cert(
    *,
    kind: KeyKind = "ec",
    cn: str = "synthetic-agent",
    not_before: datetime | None = None,
    not_after: datetime | None = None,
    ca: bool | None = False,
    eku: list[x509.ObjectIdentifier] | None = None,
    serial: int | None = None,
) -> TestCert:
    now = datetime.now(UTC)
    key = _key(kind)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial if serial is not None else x509.random_serial_number())
        .not_valid_before(not_before or now - timedelta(hours=1))
        .not_valid_after(not_after or now + timedelta(days=30))
    )
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
    builder = builder.add_extension(
        x509.ExtendedKeyUsage(eku if eku is not None else [ExtendedKeyUsageOID.CLIENT_AUTH]),
        critical=False,
    )
    algorithm = None if kind == "ed25519" else hashes.SHA256()
    cert = builder.sign(key, algorithm)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return TestCert(
        pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
        der=cert.public_bytes(serialization.Encoding.DER),
        certificate=cert,
        private_key_pem=private_pem,
    )
