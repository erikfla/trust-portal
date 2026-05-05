"""
Signeringsmotor for Trust Portal.
Genererer et leaf-sertifikat on-the-fly for signataren,
og bruker pyHanko til å signere PDF-en med et visuelt stempel.
"""

import datetime
import io
import logging
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import fields, signers
from pyhanko.sign.signers.pdf_signer import PdfSignatureMetadata, PdfSigner
from pyhanko.stamp import TextStampStyle

logger = logging.getLogger(__name__)

CERTS_DIR = Path(__file__).parent.parent / "certs"
CA_CERT_PATH = CERTS_DIR / "ca.crt"
CA_KEY_PATH  = CERTS_DIR / "ca.key"

CA_NAME = "Tillit AS"
CA_CN   = "Tillit Root CA G1"


@dataclass
class SignRequest:
    full_name: str
    title: Optional[str] = None
    organization: Optional[str] = None
    email: Optional[str] = None
    reason: str = "Jeg godkjenner dette dokumentet"
    location: str = "Norge"


@dataclass
class SignResult:
    pdf_bytes: bytes
    signer_cn: str
    issued_by: str
    signed_at: str
    error: Optional[str] = None


def _load_ca():
    """Laster CA-nøkkel og sertifikat fra disk."""
    if not CA_CERT_PATH.exists() or not CA_KEY_PATH.exists():
        raise FileNotFoundError(
            "CA-sertifikat mangler. Kjør: python scripts/gen_certs.py"
        )
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    ca_key  = load_pem_private_key(CA_KEY_PATH.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(CA_CERT_PATH.read_bytes())
    return ca_key, ca_cert


def _make_leaf_cert(req: SignRequest, ca_key, ca_cert) -> tuple:
    """Lager et leaf-sertifikat for signataren, signert av CA."""
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    name_attrs = [
        x509.NameAttribute(NameOID.COUNTRY_NAME, "NO"),
        x509.NameAttribute(NameOID.COMMON_NAME, req.full_name),
    ]
    if req.organization:
        name_attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, req.organization))
    if req.title:
        name_attrs.append(x509.NameAttribute(NameOID.TITLE, req.title))
    if req.email:
        name_attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, req.email))

    subject = x509.Name(name_attrs)
    now = datetime.datetime.now(datetime.timezone.utc)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return leaf_key, cert


def _cert_to_pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_to_pem(key) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _stamp_text(req: SignRequest) -> str:
    lines = [f"Signert av: {req.full_name}"]
    if req.title:
        lines.append(f"Stilling: {req.title}")
    if req.organization:
        lines.append(f"Org: {req.organization}")
    lines.append("Dato: %(ts)s")
    lines.append(f"Utstedt av: {CA_CN}")
    return "\n".join(lines)


def sign_pdf(pdf_bytes: bytes, req: SignRequest) -> SignResult:
    try:
        ca_key, ca_cert = _load_ca()
    except FileNotFoundError as e:
        return SignResult(pdf_bytes=b"", signer_cn="", issued_by="", signed_at="", error=str(e))

    try:
        leaf_key, leaf_cert = _make_leaf_cert(req, ca_key, ca_cert)
    except Exception as e:
        logger.error(f"Feil ved generering av leaf-sertifikat: {e}", exc_info=True)
        return SignResult(pdf_bytes=b"", signer_cn="", issued_by="", signed_at="", error=f"Sertifikatfeil: {e}")

    # Skriv sertifikat og nøkkel til midlertidige filer
    with tempfile.TemporaryDirectory() as tmpdir:
        leaf_cert_path = Path(tmpdir) / "signer.crt"
        leaf_key_path  = Path(tmpdir) / "signer.key"
        ca_cert_path   = Path(tmpdir) / "ca.crt"

        leaf_cert_path.write_bytes(_cert_to_pem(leaf_cert))
        leaf_key_path.write_bytes(_key_to_pem(leaf_key))
        ca_cert_path.write_bytes(_cert_to_pem(ca_cert))

        try:
            signer = signers.SimpleSigner.load(
                key_file=str(leaf_key_path),
                cert_file=str(leaf_cert_path),
                ca_chain_files=[str(ca_cert_path)],
            )
        except Exception as e:
            logger.error(f"Feil ved lasting av signer: {e}", exc_info=True)
            return SignResult(pdf_bytes=b"", signer_cn="", issued_by="", signed_at="", error=f"Signer-feil: {e}")

        try:
            # Bygg visuelt stempel
            stamp_style = TextStampStyle(
                stamp_text=_stamp_text(req),
                border_width=1,
                border_color=(0.18, 0.22, 0.39),   # mørkeblå (#1f3864-ish)
                background_opacity=0.0,
            )

            sig_meta = PdfSignatureMetadata(
                field_name="Signatur1",
                reason=req.reason,
                location=req.location,
                name=req.full_name,
                md_algorithm="sha256",
            )

            writer = IncrementalPdfFileWriter(io.BytesIO(pdf_bytes))

            # Legg til signaturfelt på siste side, nedre venstre hjørne
            fields.append_signature_field(
                writer,
                sig_field_spec=fields.SigFieldSpec(
                    sig_field_name="Signatur1",
                    on_page=-1,
                    box=(36, 36, 320, 100),
                ),
            )

            out = io.BytesIO()
            pdf_signer = PdfSigner(
                signature_meta=sig_meta,
                signer=signer,
                stamp_style=stamp_style,
            )
            pdf_signer.sign_pdf(
                writer,
                existing_fields_only=True,
                output=out,
            )

            signed_bytes = out.getvalue()
            now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%d.%m.%Y %H:%M UTC")

            return SignResult(
                pdf_bytes=signed_bytes,
                signer_cn=req.full_name,
                issued_by=CA_CN,
                signed_at=now_str,
            )

        except Exception as e:
            logger.error(f"Feil ved signering av PDF: {e}", exc_info=True)
            return SignResult(pdf_bytes=b"", signer_cn="", issued_by="", signed_at="", error=f"Signeringsfeil: {e}")
