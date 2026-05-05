"""
Genererer intern PKI for Trust Portal (kun demo/utvikling).

Kjør:  python scripts/gen_certs.py
Resultat:
  certs/ca.crt   – root-CA-sertifikat (Tillit Root CA G1)
  certs/ca.key   – CA privat nøkkel  (hold hemmelig!)
"""

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

CERTS_DIR = Path(__file__).parent.parent / "certs"
CERTS_DIR.mkdir(exist_ok=True)

CA_CERT_PATH = CERTS_DIR / "ca.crt"
CA_KEY_PATH  = CERTS_DIR / "ca.key"

CA_SUBJECT = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME,             "NO"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME,   "Oslo"),
    x509.NameAttribute(NameOID.LOCALITY_NAME,             "Oslo"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME,         "Tillit AS"),
    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,  "Document Trust Services"),
    x509.NameAttribute(NameOID.COMMON_NAME,               "Tillit Root CA G1"),
])


def generate_ca() -> tuple:
    print("Genererer CA-nøkkel …")
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(CA_SUBJECT)
        .issuer_name(CA_SUBJECT)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))  # 10 år
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def save(key, cert):
    CA_KEY_PATH.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    CA_CERT_PATH.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  → {CA_CERT_PATH}")
    print(f"  → {CA_KEY_PATH}  (ikke del denne!)")


if __name__ == "__main__":
    if CA_CERT_PATH.exists() and CA_KEY_PATH.exists():
        print("CA-sertifikat finnes allerede. Slett certs/ca.crt og certs/ca.key for å regenerere.")
    else:
        key, cert = generate_ca()
        save(key, cert)
        print("\nCA opprettet!")
        print(f"Subject: Tillit Root CA G1 / Tillit AS (NO)")
        print(f"Gyldig:  10 år")
