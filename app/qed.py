"""
.qed – Quod Erat Demonstrandum
Kryptografisk bevisformat for signerte dokumenter.

Filstruktur (ZIP-container):
  manifest.json   – metadata, signer, tidspunkt, hash
  original.*      – den uberørte originalfilen
  signature.bin   – kryptografisk signatur over original-bytes
  ca_chain.pem    – sertifikatkjede (QED Root CA G1)

Bruk:
  from app.qed import pack_qed, unpack_qed, verify_qed
"""

import hashlib
import io
import json
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import load_pem_x509_certificate

QED_VERSION  = "1.0"
QED_MAGIC    = "QED/1.0 – Quod Erat Demonstrandum"
CA_CERT_PATH = Path(__file__).parent.parent / "certs" / "ca.crt"


@dataclass
class QedManifest:
    version: str
    magic: str
    original_filename: str
    original_sha256: str
    signer_name: str
    signer_organization: Optional[str]
    signer_title: Optional[str]
    signer_email: Optional[str]
    signed_at: str
    reason: str
    issuer: str
    cert_serial: str


@dataclass
class QedVerifyResult:
    valid: bool
    intact: bool
    trusted: bool
    manifest: Optional[QedManifest] = None
    original_bytes: Optional[bytes] = None
    error: Optional[str] = None


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pack_qed(
    original_bytes: bytes,
    original_filename: str,
    leaf_key,
    leaf_cert,
    ca_cert,
    signer_name: str,
    signer_organization: Optional[str] = None,
    signer_title: Optional[str] = None,
    signer_email: Optional[str] = None,
    reason: str = "Jeg godkjenner dette dokumentet",
) -> bytes:
    """
    Pakker originalfil + kryptografisk signatur inn i en .qed-container.
    Returnerer .qed-filens bytes.
    """
    # Signer original-bytes med leaf-nøkkel
    signature = leaf_key.sign(
        original_bytes,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )

    # Sertifikatkjede som PEM
    ca_chain_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    leaf_cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    chain_pem = leaf_cert_pem + ca_chain_pem

    # Manifest
    manifest = {
        "version": QED_VERSION,
        "magic": QED_MAGIC,
        "original_filename": original_filename,
        "original_sha256": _sha256(original_bytes),
        "signer": {
            "name": signer_name,
            "organization": signer_organization,
            "title": signer_title,
            "email": signer_email,
        },
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "reason": reason,
        "issuer": "QED Root CA G1",
        "cert_serial": str(leaf_cert.serial_number),
        "algorithm": "RSA-PKCS1v15-SHA256",
        "note": (
            "Dette er et kryptografisk bevis på at filen '{}' ble godkjent av {} "
            "den {}. Filen kan ikke endres uten at signaturen ugyldiggjøres. "
            "Quod Erat Demonstrandum."
        ).format(
            original_filename,
            signer_name,
            datetime.now(timezone.utc).strftime("%d.%m.%Y"),
        ),
    }

    # Bygg ZIP
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json",  json.dumps(manifest, indent=2, ensure_ascii=False))
        zf.writestr(original_filename, original_bytes)
        zf.writestr("signature.bin",   signature)
        zf.writestr("ca_chain.pem",    chain_pem)

    return buf.getvalue()


def unpack_qed(qed_bytes: bytes) -> tuple[bytes, str]:
    """
    Pakker ut originalfilen fra en .qed-container.
    Returnerer (original_bytes, original_filename).
    """
    with zipfile.ZipFile(io.BytesIO(qed_bytes)) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        filename = manifest["original_filename"]
        original = zf.read(filename)
    return original, filename


def verify_qed(qed_bytes: bytes) -> QedVerifyResult:
    """
    Verifiserer en .qed-fil:
    1. Sjekker SHA-256-hash (document integrity)
    2. Verifiserer kryptografisk signatur
    3. Validerer sertifikatkjede mot lokal CA
    """
    try:
        with zipfile.ZipFile(io.BytesIO(qed_bytes)) as zf:
            names = zf.namelist()
            manifest_data = json.loads(zf.read("manifest.json"))
            signature     = zf.read("signature.bin")
            chain_pem     = zf.read("ca_chain.pem")
            filename      = manifest_data["original_filename"]
            if filename not in names:
                return QedVerifyResult(valid=False, intact=False, trusted=False,
                                       error=f"Originalfil '{filename}' mangler i .qed-containeren.")
            original = zf.read(filename)
    except Exception as e:
        return QedVerifyResult(valid=False, intact=False, trusted=False,
                               error=f"Kunne ikke lese .qed-fil: {e}")

    # 1. Integritet – sjekk SHA-256
    actual_hash   = _sha256(original)
    expected_hash = manifest_data.get("original_sha256", "")
    intact = actual_hash == expected_hash

    # 2. Parse sertifikater fra chain_pem
    try:
        certs = []
        pem_blocks = chain_pem.split(b"-----END CERTIFICATE-----")
        for block in pem_blocks:
            block = block.strip()
            if block:
                certs.append(load_pem_x509_certificate(block + b"\n-----END CERTIFICATE-----\n"))
        if not certs:
            raise ValueError("Ingen sertifikater i kjeden")
        leaf_cert = certs[0]
    except Exception as e:
        return QedVerifyResult(valid=False, intact=intact, trusted=False,
                               error=f"Sertifikatfeil: {e}")

    # 3. Verifiser signatur med leaf-sertifikatets public key
    valid = False
    try:
        leaf_cert.public_key().verify(
            signature,
            original,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        valid = True
    except Exception:
        valid = False

    # 4. Sjekk om leaf er signert av vår CA
    trusted = False
    try:
        if CA_CERT_PATH.exists():
            ca_cert = load_pem_x509_certificate(CA_CERT_PATH.read_bytes())
            ca_cert.public_key().verify(
                leaf_cert.signature,
                leaf_cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            trusted = True
    except Exception:
        trusted = False

    s = manifest_data.get("signer", {})
    manifest = QedManifest(
        version=manifest_data.get("version", "?"),
        magic=manifest_data.get("magic", ""),
        original_filename=filename,
        original_sha256=expected_hash,
        signer_name=s.get("name", ""),
        signer_organization=s.get("organization"),
        signer_title=s.get("title"),
        signer_email=s.get("email"),
        signed_at=manifest_data.get("signed_at", ""),
        reason=manifest_data.get("reason", ""),
        issuer=manifest_data.get("issuer", ""),
        cert_serial=manifest_data.get("cert_serial", ""),
    )

    return QedVerifyResult(
        valid=valid,
        intact=intact,
        trusted=trusted,
        manifest=manifest,
        original_bytes=original,
    )
