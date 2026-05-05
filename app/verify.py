"""
Verifiseringsmotor for Trust Portal.
Lag 1: Signaturverifisering og sertifikatvalidering
Lag 2: Dokumentintegritet
"""

import io
import logging
import re
import zlib
from dataclasses import dataclass, field
from typing import Optional

from pathlib import Path

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

_LOCAL_CA_PATH = Path(__file__).parent.parent / "certs" / "ca.crt"

# Kjente plattformer og deres verifiseringsmønstre
_PLATFORM_PATTERNS = [
    ("Visma Sign",   r'https://sign\.visma\.net/[^\s)<>"]+'),
    ("DocuSign",     r'https://(?:www\.)?docusign\.net/[^\s)<>"]+'),
    ("Scrive",       r'https://(?:www\.)?scrive\.com/[^\s)<>"]+'),
    ("Adobe Sign",   r'https://(?:[\w-]+\.)?adobesign\.com/[^\s)<>"]+'),
    ("Signicat",     r'https://(?:[\w-]+\.)?signicat\.(?:com|io)/[^\s)<>"]+'),
]

logger = logging.getLogger(__name__)


@dataclass
class SignerIdentity:
    common_name: Optional[str] = None
    organization: Optional[str] = None
    country: Optional[str] = None
    email: Optional[str] = None


@dataclass
class SignatureResult:
    index: int
    valid: bool
    intact: bool
    trusted: bool
    signer: SignerIdentity = field(default_factory=SignerIdentity)
    signed_at: Optional[str] = None
    issuer: Optional[str] = None
    cert_serial: Optional[str] = None
    error: Optional[str] = None


@dataclass
class PlatformInfo:
    name: str
    verify_url: str


@dataclass
class VerificationResult:
    has_signatures: bool
    signature_count: int
    signatures: list[SignatureResult] = field(default_factory=list)
    overall_valid: bool = False
    platform: Optional[PlatformInfo] = None
    error: Optional[str] = None


def _pick(name_obj, *field_names) -> Optional[str]:
    """Prøver flere feltnavn og returnerer første treff."""
    for field_name in field_names:
        try:
            val = name_obj[field_name].native
            if val:
                return str(val)
        except Exception:
            continue
    return None


def _parse_signer(cert) -> SignerIdentity:
    try:
        subject = cert.subject
        # Prøv standard asn1crypto feltnavn
        cn  = _pick(subject, "common_name")
        org = _pick(subject, "organization_name")
        cty = _pick(subject, "country_name")
        email = _pick(subject, "email_address")

        # Fallback: hent fra human_friendly-streng hvis feltene er tomme
        if not cn and not org:
            hf = str(subject.human_friendly)
            logger.debug(f"Fallback til human_friendly: {hf}")
            for part in hf.split(","):
                part = part.strip()
                if part.startswith("Common Name:"):
                    cn = part.split(":", 1)[1].strip()
                elif part.startswith("Organization:"):
                    org = part.split(":", 1)[1].strip()
                elif part.startswith("Country:"):
                    cty = part.split(":", 1)[1].strip()
                elif part.startswith("Email"):
                    email = part.split(":", 1)[1].strip()

        return SignerIdentity(
            common_name=cn,
            organization=org,
            country=cty,
            email=email,
        )
    except Exception as e:
        logger.warning(f"Kunne ikke parse signatær: {e}", exc_info=True)
        return SignerIdentity()


def _parse_issuer(cert) -> Optional[str]:
    try:
        issuer = cert.issuer
        cn  = _pick(issuer, "common_name")
        org = _pick(issuer, "organization_name")
        if cn:
            return f"{cn} ({org})" if org else cn
        return str(issuer.human_friendly)
    except Exception:
        return None


def _extract_platform_from_metadata(pdf_bytes: bytes) -> Optional[PlatformInfo]:
    """Sjekker PDF-metadata for kjente plattformer uten verifiseringslenke."""
    # Orgbrain setter author-feltet i PDF-metadata
    author_re = re.compile(rb'/Author\s*\(([^)]+)\)')
    m = author_re.search(pdf_bytes)
    if m:
        author = m.group(1).decode('latin-1', errors='ignore')
        if 'Orgbrain' in author:
            return PlatformInfo(
                name="Orgbrain eSign",
                verify_url="https://app.orgbrain.no",
            )

    # Sjekk også rå tekst i PDF for plattformnavn uten lenke
    _TEXT_PATTERNS = [
        ("Orgbrain eSign",   rb'Orgbrain\s+eSign',    "https://app.orgbrain.no"),
        ("Verified.eu",      rb'verified\.eu',         "https://verified.eu"),
        ("BankID on Mobile", rb'BankID\s+on\s+Mobile', "https://www.bankid.no"),
    ]
    for name, pattern, url in _TEXT_PATTERNS:
        if re.search(pattern, pdf_bytes, re.IGNORECASE):
            return PlatformInfo(name=name, verify_url=url)

    return None


def _extract_platform(pdf_bytes: bytes) -> Optional[PlatformInfo]:
    """Leter etter kjente plattform-verifiseringslenker i PDF-streamene."""
    stream_re = re.compile(rb'stream\r?\n(.*?)\r?\nendstream', re.DOTALL)
    for m in stream_re.finditer(pdf_bytes):
        for wbits in [15, -15, 47]:
            try:
                text = zlib.decompress(m.group(1), wbits).decode('latin-1', errors='ignore')
                for platform_name, pattern in _PLATFORM_PATTERNS:
                    match = re.search(pattern, text)
                    if match:
                        url = match.group(0).rstrip(')>.,')
                        return PlatformInfo(name=platform_name, verify_url=url)
                break
            except Exception:
                continue

    # Fallback: sjekk metadata og rå tekst
    return _extract_platform_from_metadata(pdf_bytes)


def verify_pdf(pdf_bytes: bytes) -> VerificationResult:
    try:
        reader = PdfFileReader(io.BytesIO(pdf_bytes), strict=False)
    except Exception as e:
        return VerificationResult(
            has_signatures=False,
            signature_count=0,
            error=f"Kunne ikke lese PDF: {e}",
        )

    sigs = reader.embedded_regular_signatures
    if not sigs:
        # Selv uten PKI-signatur – sjekk om kjent plattform (f.eks. Orgbrain)
        platform = _extract_platform(pdf_bytes)
        return VerificationResult(
            has_signatures=False,
            signature_count=0,
            platform=platform,
        )

    results = [_verify_single(idx, sig) for idx, sig in enumerate(sigs)]
    overall = all(r.valid and r.intact for r in results)
    platform = _extract_platform(pdf_bytes)

    return VerificationResult(
        has_signatures=True,
        signature_count=len(results),
        signatures=results,
        overall_valid=overall,
        platform=platform,
    )


def _load_local_trust_roots() -> list:
    """Laster lokal CA (Tillit Root CA) som ekstra trust root hvis den finnes."""
    if not _LOCAL_CA_PATH.exists():
        return []
    try:
        from asn1crypto import pem as asn1_pem, x509 as asn1_x509
        cert_data = _LOCAL_CA_PATH.read_bytes()
        if asn1_pem.detect(cert_data):
            _, _, der = asn1_pem.unarmor(cert_data)
        else:
            der = cert_data
        return [asn1_x509.Certificate.load(der)]
    except Exception as e:
        logger.warning(f"Kunne ikke laste lokal CA: {e}")
        return []


def _verify_single(idx: int, sig) -> SignatureResult:
    try:
        extra_roots = _load_local_trust_roots()
        vc = ValidationContext(
            trust_roots=extra_roots if extra_roots else None,
            allow_fetching=True,
            revocation_mode="soft-fail",
        )
        status = validate_pdf_signature(sig, vc)
        cert   = status.signing_cert

        signed_at = None
        if status.signer_reported_dt:
            signed_at = status.signer_reported_dt.strftime("%d.%m.%Y %H:%M:%S UTC")

        return SignatureResult(
            index=idx,
            valid=status.valid,
            intact=status.intact,
            trusted=status.trusted,
            signer=_parse_signer(cert),
            signed_at=signed_at,
            issuer=_parse_issuer(cert),
            cert_serial=str(cert.serial_number) if cert else None,
        )
    except Exception as e:
        logger.error(f"Feil ved verifisering av signatur {idx}: {e}", exc_info=True)
        return SignatureResult(
            index=idx, valid=False, intact=False, trusted=False, error=str(e)
        )
