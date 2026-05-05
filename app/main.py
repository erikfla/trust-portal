"""
Trust Portal – FastAPI-applikasjon
Kjør med: uvicorn app.main:app --reload --port 8000
"""

import logging
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from app.sign import SignRequest, sign_pdf
from app.verify import verify_pdf

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Trust Portal",
    description="Verifisering av digitalt signerte dokumenter",
    version="0.1.0",
)

static_dir = Path(__file__).parent.parent / "static"
app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.get("/", response_class=HTMLResponse)
async def root():
    return HTMLResponse(content=(static_dir / "index.html").read_text(encoding="utf-8"))


@app.get("/health")
async def health():
    return {"status": "ok", "service": "trust-portal"}


@app.post("/verify")
async def verify(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Kun PDF-filer støttes.")

    pdf_bytes = await file.read()
    if len(pdf_bytes) > 20 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Filen er for stor (maks 20 MB).")

    logger.info(f"Verifiserer: {file.filename} ({len(pdf_bytes):,} bytes)")
    result = await run_in_threadpool(verify_pdf, pdf_bytes)

    if result.error and not result.has_signatures:
        raise HTTPException(status_code=422, detail=result.error)

    return {
        "filename": file.filename,
        "has_signatures": result.has_signatures,
        "signature_count": result.signature_count,
        "overall_valid": result.overall_valid,
        "platform": {
            "name": result.platform.name,
            "verify_url": result.platform.verify_url,
        } if result.platform else None,
        "signatures": [
            {
                "index": s.index,
                "valid": s.valid,
                "intact": s.intact,
                "trusted": s.trusted,
                "signer": {
                    "name": s.signer.common_name,
                    "organization": s.signer.organization,
                    "country": s.signer.country,
                    "email": s.signer.email,
                },
                "signed_at": s.signed_at,
                "issuer": s.issuer,
                "cert_serial": s.cert_serial,
                "error": s.error,
            }
            for s in result.signatures
        ],
    }


@app.post("/sign")
async def sign(
    file:         UploadFile = File(...),
    full_name:    str        = Form(...),
    title:        str        = Form(""),
    organization: str        = Form(""),
    email:        str        = Form(""),
    reason:       str        = Form("Jeg godkjenner dette dokumentet"),
):
    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Kun PDF-filer støttes.")

    pdf_bytes = await file.read()
    if len(pdf_bytes) > 20 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Filen er for stor (maks 20 MB).")

    req = SignRequest(
        full_name=full_name.strip(),
        title=title.strip() or None,
        organization=organization.strip() or None,
        email=email.strip() or None,
        reason=reason.strip() or "Jeg godkjenner dette dokumentet",
    )

    logger.info(f"Signerer: {file.filename} for '{req.full_name}'")
    result = await run_in_threadpool(sign_pdf, pdf_bytes, req)

    if result.error:
        raise HTTPException(status_code=422, detail=result.error)

    # Returner signert PDF som nedlasting
    safe_name = file.filename.replace(".pdf", "") + "_signert.pdf"
    return Response(
        content=result.pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Signer": result.signer_cn,
            "X-Issued-By": result.issued_by,
            "X-Signed-At": result.signed_at,
        },
    )
