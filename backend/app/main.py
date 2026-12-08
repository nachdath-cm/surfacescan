"""API HTTP de SurfaceScan."""

from __future__ import annotations

import secrets
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.net import InvalidDomain, normalize_domain
from app.db import Domain, Scan, get_session, init_db, utcnow
from app.scanners.dns_utils import make_resolver, query_txt

@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="SurfaceScan API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


# ---------------------------------------------------------------------------
# Schémas
# ---------------------------------------------------------------------------

class DomainIn(BaseModel):
    domain: str


class DomainOut(BaseModel):
    domain: str
    verified: bool
    txt_name: str
    txt_value: str


class ScanOut(BaseModel):
    id: str
    domain: str
    mode: str
    status: str
    progress: int
    step: str
    score: float | None = None
    grade: str | None = None
    risk_level: str | None = None
    category_scores: list | None = None
    findings: list | None = None
    assets: dict | None = None
    errors: list | None = None
    error: str | None = None
    created_at: datetime
    finished_at: datetime | None = None
    pdf_url: str | None = None


def _scan_out(scan: Scan) -> ScanOut:
    out = ScanOut.model_validate(scan, from_attributes=True)
    if scan.status == "done" and scan.pdf_path:
        out.pdf_url = f"/api/scans/{scan.id}/report.pdf"
    return out


def _domain_out(d: Domain) -> DomainOut:
    return DomainOut(
        domain=d.name,
        verified=d.verified_at is not None,
        txt_name=d.name,
        txt_value=f"{settings.verification_prefix}={d.verification_token}",
    )


def _normalize(raw: str) -> str:
    try:
        return normalize_domain(raw)
    except InvalidDomain as exc:
        raise HTTPException(422, str(exc)) from exc


def _get_or_create_domain(session: Session, name: str) -> Domain:
    d = session.scalar(select(Domain).where(Domain.name == name))
    if d is None:
        d = Domain(name=name, verification_token=secrets.token_urlsafe(24))
        session.add(d)
        session.commit()
    return d


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/domains", response_model=DomainOut)
def register_domain(body: DomainIn, session: Session = Depends(get_session)) -> DomainOut:
    return _domain_out(_get_or_create_domain(session, _normalize(body.domain)))


@app.post("/api/domains/{domain}/verify", response_model=DomainOut)
async def verify_domain(domain: str, session: Session = Depends(get_session)) -> DomainOut:
    d = session.scalar(select(Domain).where(Domain.name == _normalize(domain)))
    if d is None:
        raise HTTPException(404, "Domaine inconnu : enregistrez-le d'abord.")
    if d.verified_at is None:
        expected = f"{settings.verification_prefix}={d.verification_token}"
        records = await query_txt(make_resolver(), d.name)
        if expected not in [r.strip() for r in records]:
            raise HTTPException(
                400,
                f"Enregistrement TXT introuvable. Ajoutez « {expected} » sur {d.name} "
                "puis réessayez (la propagation DNS peut prendre quelques minutes).",
            )
        d.verified_at = utcnow()
        session.commit()
    return _domain_out(d)


@app.post("/api/scans", response_model=ScanOut, status_code=202)
def create_scan(body: DomainIn, session: Session = Depends(get_session)) -> ScanOut:
    from app.worker import run_scan_task

    name = _normalize(body.domain)
    d = _get_or_create_domain(session, name)
    active = session.scalar(
        select(Scan).where(Scan.domain == name, Scan.status.in_(("queued", "running")))
    )
    if active:
        raise HTTPException(409, f"Un scan est déjà en cours pour {name} ({active.id}).")

    full = d.verified_at is not None or not settings.require_domain_verification
    scan = Scan(domain=name, mode="full" if full else "passive")
    session.add(scan)
    session.commit()
    run_scan_task.delay(scan.id)
    session.refresh(scan)
    return _scan_out(scan)


@app.get("/api/scans", response_model=list[ScanOut])
def list_scans(domain: str | None = None, limit: int = 20,
               session: Session = Depends(get_session)) -> list[ScanOut]:
    q = select(Scan).order_by(Scan.created_at.desc()).limit(min(limit, 100))
    if domain:
        q = q.where(Scan.domain == _normalize(domain))
    return [_scan_out(s) for s in session.scalars(q)]


@app.get("/api/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, session: Session = Depends(get_session)) -> ScanOut:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan introuvable.")
    return _scan_out(scan)


@app.get("/api/scans/{scan_id}/report.pdf")
def get_pdf(scan_id: str, session: Session = Depends(get_session)) -> FileResponse:
    scan = session.get(Scan, scan_id)
    if scan is None or scan.status != "done" or not scan.pdf_path or not Path(scan.pdf_path).exists():
        raise HTTPException(404, "Rapport indisponible.")
    filename = f"surfacescan-{scan.domain}-{scan.created_at:%Y%m%d}.pdf"
    return FileResponse(scan.pdf_path, media_type="application/pdf", filename=filename)
