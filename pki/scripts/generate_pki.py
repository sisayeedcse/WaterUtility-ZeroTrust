"""
Deterministic Local PKI Generator for Water Utility Zero Trust Thesis Prototype.

Generates:
  - Local Root CA (RSA-4096, 10-year validity, CA:TRUE, keyCertSign + cRLSign)
  - Rogue Untrusted CA (for T1/T2 untrusted certificate attack tests)
  - Server HTTPS Certificate (EKU=serverAuth, SAN=DNS:localhost,DNS:nginx,IP:127.0.0.1)
  - Client Device Certificates (EKU=clientAuth):
      * DEV-001 (Valid, Active, Owner: technician1, MAC metadata: A4:B1:C1:22:33:44) + .p12 bundle
      * DEV-002 (Valid, Active, Owner: supervisor1, MAC metadata: B2:C2:D2:44:55:66) + .p12 bundle
      * DEV-003 (Signed by Rogue Untrusted CA, NOT enrolled)
      * DEV-EXP (Signed by Root CA, EXPIRED yesterday — for T5 test)
  - Initial empty CRL signed by Root CA (ca.crl)
  - pki/manifest.json containing non-secret metadata (SHA-256 fingerprints, serials, validity)

Security notice: Private keys are written locally and strictly excluded by .gitignore.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT_DIR = Path(__file__).resolve().parents[2]
PKI_DIR = ROOT_DIR / "pki"
P12_PASSWORD = b"WaterLab2026!"


def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def generate_rsa_key(bits: int) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def write_private_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def write_public_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(
        key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def write_cert(path: Path, cert: x509.Certificate) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def create_ca(common_name: str, org_name: str, bits: int = 4096) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = generate_rsa_key(bits)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_name),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = utcnow()
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return key, cert


def create_server_cert(
    ca_key: rsa.RSAPrivateKey, ca_cert: x509.Certificate
) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    key = generate_rsa_key(3072)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Water Utility Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    now = utcnow()
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.DNSName("nginx"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return key, cert


def create_device_cert(
    device_id: str,
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    bits: int = 3072,
    not_before_offset_days: int = 0,
    not_after_offset_days: int = 365,
) -> tuple[rsa.RSAPrivateKey, x509.CertificateSigningRequest, x509.Certificate]:
    key = generate_rsa_key(bits)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "WaterUtility"),
            x509.NameAttribute(NameOID.COMMON_NAME, device_id),
        ]
    )
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(key, hashes.SHA256())
    )

    now = utcnow()
    not_before = (
        now - datetime.timedelta(minutes=5)
        if not_before_offset_days == 0
        else now + datetime.timedelta(days=not_before_offset_days)
    )
    not_after = now + datetime.timedelta(days=not_after_offset_days)

    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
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
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )
    return key, csr, cert


def create_empty_crl(ca_key: rsa.RSAPrivateKey, ca_cert: x509.Certificate) -> x509.CertificateRevocationList:
    now = utcnow()
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=7))
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )


def verify_signed_by(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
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


def main() -> None:
    print("=== Generating Local Research PKI for Water Utility Zero Trust ===")

    # 1. Trusted Local Root CA
    ca_key, ca_cert = create_ca("Water Utility Research Root CA", "Water Utility Lab", bits=4096)
    write_private_key(PKI_DIR / "ca" / "ca_private.key", ca_key)
    write_cert(PKI_DIR / "ca" / "ca_cert.pem", ca_cert)

    # Initial CRL
    crl = create_empty_crl(ca_key, ca_cert)
    (PKI_DIR / "ca" / "ca.crl").write_bytes(crl.public_bytes(serialization.Encoding.PEM))

    # 2. Rogue Untrusted CA (for DEV-003 untrusted cert testing)
    rogue_key, rogue_cert = create_ca("Untrusted Rogue CA", "External Attacker", bits=2048)
    write_private_key(PKI_DIR / "rogue_ca" / "rogue_ca_private.key", rogue_key)
    write_cert(PKI_DIR / "rogue_ca" / "rogue_ca_cert.pem", rogue_cert)

    # 3. Server HTTPS Certificate (Nginx)
    srv_key, srv_cert = create_server_cert(ca_key, ca_cert)
    write_private_key(PKI_DIR / "server" / "server.key", srv_key)
    write_cert(PKI_DIR / "server" / "server.crt", srv_cert)

    # 4. Device Certificates
    device_specs = [
        {
            "device_id": "DEV-001",
            "owner_username": "technician1",
            "mac_address": "A4:B1:C1:22:33:44",
            "issuer_type": "trusted",
            "seed_in_registry": True,
            "initial_status": "ACTIVE",
            "not_before_offset_days": 0,
            "not_after_offset_days": 365,
            "export_p12": True,
        },
        {
            "device_id": "DEV-002",
            "owner_username": "supervisor1",
            "mac_address": "B2:C2:D2:44:55:66",
            "issuer_type": "trusted",
            "seed_in_registry": True,
            "initial_status": "ACTIVE",
            "not_before_offset_days": 0,
            "not_after_offset_days": 365,
            "export_p12": True,
        },
        {
            "device_id": "DEV-003",
            "owner_username": None,
            "mac_address": "C3:D3:E3:77:88:99",
            "issuer_type": "rogue",
            "seed_in_registry": False,
            "initial_status": "UNKNOWN",
            "not_before_offset_days": 0,
            "not_after_offset_days": 365,
            "export_p12": False,
        },
        {
            "device_id": "DEV-EXP",
            "owner_username": "technician1",
            "mac_address": "D4:E4:F4:11:22:33",
            "issuer_type": "trusted",
            "seed_in_registry": True,
            "initial_status": "EXPIRED",
            "not_before_offset_days": -10,
            "not_after_offset_days": -1,
            "export_p12": False,
        },
    ]

    manifest_devices = []
    now = utcnow()

    for spec in device_specs:
        dev_id = spec["device_id"]
        dev_dir = PKI_DIR / "devices" / dev_id
        issuer_key = ca_key if spec["issuer_type"] == "trusted" else rogue_key
        issuer_cert = ca_cert if spec["issuer_type"] == "trusted" else rogue_cert

        key, csr, cert = create_device_cert(
            device_id=dev_id,
            ca_key=issuer_key,
            ca_cert=issuer_cert,
            bits=3072 if spec["issuer_type"] == "trusted" else 2048,
            not_before_offset_days=spec["not_before_offset_days"],
            not_after_offset_days=spec["not_after_offset_days"],
        )

        write_private_key(dev_dir / "device_private.key", key)
        write_public_key(dev_dir / "device_public.pem", key)
        (dev_dir / "device.csr").write_bytes(csr.public_bytes(serialization.Encoding.PEM))
        write_cert(dev_dir / "device_cert.pem", cert)

        if spec["export_p12"]:
            p12_bytes = pkcs12.serialize_key_and_certificates(
                name=dev_id.encode("utf-8"),
                key=key,
                cert=cert,
                cas=[ca_cert],
                encryption_algorithm=serialization.BestAvailableEncryption(P12_PASSWORD),
            )
            (dev_dir / f"{dev_id}.p12").write_bytes(p12_bytes)

        fp_sha256 = cert.fingerprint(hashes.SHA256()).hex()
        trusted_sig = verify_signed_by(cert, ca_cert)
        is_time_valid = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc

        record = {
            "device_id": dev_id,
            "owner_username": spec["owner_username"],
            "mac_address": spec["mac_address"],
            "seed_in_registry": spec["seed_in_registry"],
            "initial_status": spec["initial_status"],
            "sha256_fingerprint": fp_sha256,
            "serial_number": format(cert.serial_number, "x"),
            "subject_cn": dev_id,
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "verified_by_root_ca": trusted_sig,
            "within_validity_window": is_time_valid,
        }
        manifest_devices.append(record)
        print(
            f"  [{dev_id:7s}] SHA256={fp_sha256[:16]}... "
            f"RootCA={trusted_sig} TimeValid={is_time_valid} Status={spec['initial_status']}"
        )

    manifest = {
        "generated_at": now.isoformat(),
        "root_ca_fingerprint_sha256": ca_cert.fingerprint(hashes.SHA256()).hex(),
        "server_cert_fingerprint_sha256": srv_cert.fingerprint(hashes.SHA256()).hex(),
        "p12_password_lab_only": P12_PASSWORD.decode("utf-8"),
        "devices": manifest_devices,
    }
    manifest_path = PKI_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"\nManifest written to: {manifest_path}")
    print("PKI verification complete!")


if __name__ == "__main__":
    main()
