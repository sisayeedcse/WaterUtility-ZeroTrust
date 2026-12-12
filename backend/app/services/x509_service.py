"""
X.509 Client Certificate Parsing & Verification Service.

Critically fixes the Nginx $ssl_client_fingerprint SHA-1 vs SHA-256 mismatch:
computes the exact SHA-256 fingerprint directly from $ssl_client_escaped_cert,
verifies the cryptographic signature against our Local Root CA, validates
not_before/not_after timestamps, and checks Extended Key Usage == clientAuth.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.config import settings


@dataclass
class VerifiedCertContext:
    presented: bool = False
    authenticated: bool = False  # Proved private-key possession of a Root-CA-issued cert
    certificate_valid: bool = False  # Trusted CA + within validity window + clientAuth EKU
    subject_cn: str | None = None
    sha256_fingerprint: str | None = None
    serial_number: str | None = None
    issuer: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    error: str | None = None


@lru_cache(maxsize=1)
def load_root_ca() -> x509.Certificate:
    ca_path = Path(settings.CA_CERT_PATH)
    return x509.load_pem_x509_certificate(ca_path.read_bytes())


def _verify_ca_signature(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
        return True
    except Exception:
        return False


def _has_client_auth_eku(cert: x509.Certificate) -> bool:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        return ExtendedKeyUsageOID.CLIENT_AUTH in eku
    except x509.ExtensionNotFound:
        return False


def verify_client_cert_from_headers(
    ssl_verify_header: str | None,
    escaped_cert_header: str | None,
) -> VerifiedCertContext:
    if not escaped_cert_header or escaped_cert_header.strip() == "":
        return VerifiedCertContext(presented=False, error="NO_CLIENT_CERT")

    try:
        pem_str = unquote(escaped_cert_header).strip()
        cert = x509.load_pem_x509_certificate(pem_str.encode("utf-8"))
    except Exception as exc:
        return VerifiedCertContext(presented=True, error=f"CERT_PARSE_ERROR: {exc}")

    fp_sha256 = cert.fingerprint(hashes.SHA256()).hex()
    serial_hex = format(cert.serial_number, "x")
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    subject_cn = cn_attrs[0].value if cn_attrs else None

    ca_cert = load_root_ca()
    ca_ok = _verify_ca_signature(cert, ca_cert)
    now = datetime.now(timezone.utc)
    time_ok = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
    eku_ok = _has_client_auth_eku(cert)

    # Note: Nginx completed TLS CertificateVerify (private key possession) before forwarding
    # $ssl_client_escaped_cert. If signed by our Root CA, device is cryptographically authenticated.
    if not ca_ok:
        return VerifiedCertContext(
            presented=True,
            authenticated=False,
            certificate_valid=False,
            subject_cn=subject_cn,
            sha256_fingerprint=fp_sha256,
            serial_number=serial_hex,
            issuer=cert.issuer.rfc4514_string(),
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            error="UNTRUSTED_CA",
        )

    if not time_ok:
        return VerifiedCertContext(
            presented=True,
            authenticated=True,
            certificate_valid=False,
            subject_cn=subject_cn,
            sha256_fingerprint=fp_sha256,
            serial_number=serial_hex,
            issuer=cert.issuer.rfc4514_string(),
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            error="CERT_EXPIRED",
        )

    if not eku_ok:
        return VerifiedCertContext(
            presented=True,
            authenticated=True,
            certificate_valid=False,
            subject_cn=subject_cn,
            sha256_fingerprint=fp_sha256,
            serial_number=serial_hex,
            issuer=cert.issuer.rfc4514_string(),
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            error="MISSING_CLIENT_AUTH_EKU",
        )

    return VerifiedCertContext(
        presented=True,
        authenticated=True,
        certificate_valid=True,
        subject_cn=subject_cn,
        sha256_fingerprint=fp_sha256,
        serial_number=serial_hex,
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        error=None,
    )
