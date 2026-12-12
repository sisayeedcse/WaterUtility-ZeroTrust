"""
Local CA Signing (Enrollment CSR -> X.509 Client Cert) & CRL Regeneration Service.
Private keys NEVER touch this service; clients generate keys locally and submit only CSRs.
"""

from __future__ import annotations

import datetime
import hashlib
import secrets
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Certificate, Device


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_one_time_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, hash_token(raw)


def _load_ca_key_and_cert():
    ca_cert = x509.load_pem_x509_certificate(Path(settings.CA_CERT_PATH).read_bytes())
    ca_key = serialization.load_pem_private_key(Path(settings.CA_KEY_PATH).read_bytes(), password=None)
    return ca_key, ca_cert


def sign_device_csr(csr_pem: str, expected_device_id: str, validity_days: int = 365) -> tuple[str, dict]:
    csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    if not csr.is_signature_valid:
        raise ValueError("CSR cryptographic signature is invalid.")

    cn_attrs = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    csr_cn = cn_attrs[0].value if cn_attrs else None
    if csr_cn != expected_device_id:
        raise ValueError(f"CSR Common Name '{csr_cn}' does not match enrolled device_id '{expected_device_id}'.")

    ca_key, ca_cert = _load_ca_key_and_cert()
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value

    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    meta = {
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "serial_number": format(cert.serial_number, "x"),
        "subject_cn": expected_device_id,
        "issuer": cert.issuer.rfc4514_string(),
        "not_before": cert.not_valid_before_utc,
        "not_after": cert.not_valid_after_utc,
    }
    return cert_pem, meta


def regenerate_crl(db: Session) -> None:
    """Rebuilds pki/ca/ca.crl from all REVOKED certificates in PostgreSQL."""
    ca_key, ca_cert = _load_ca_key_and_cert()
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=7))
    )

    revoked_certs = db.query(Certificate).filter(Certificate.status == "REVOKED").all()
    for c in revoked_certs:
        try:
            serial_int = int(c.serial_number, 16)
        except ValueError:
            continue
        revoked_entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial_int)
            .revocation_date(c.revoked_at or now)
            .build()
        )
        builder = builder.add_revoked_certificate(revoked_entry)

    crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    Path(settings.CA_CRL_PATH).write_bytes(crl.public_bytes(serialization.Encoding.PEM))
