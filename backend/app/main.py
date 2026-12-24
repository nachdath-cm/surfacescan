"""API HTTP de SurfaceScan (sert aussi le front compilé)."""

from __future__ import annotations

import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.net import InvalidDomain, normalize_domain
from app.db import Domain, Scan, get_session, init_db, utcnow
from app.ratelimit import RateLimited, check_scan_allowed
from app.scanners.dns_utils import make_resolver, query_txt


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="SurfaceScan API", version="0.2.0", lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                               "img-src 'self' data:; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for k, v in SECURITY_HEADERS.items():
        if k == "Content-Security-Policy" and request.url.path.startswith("/api/docs"):
            continue  # Swagger UI charge ses assets depuis un CDN
        response.headers.setdefault(k, v)
    return response


@app.exception_handler(RateLimited)
async def _rate_limited(_: Request, exc: RateLimited):
    return JSONResponse({"detail": str(exc)}, status_code=429, headers={"Retry-After": str(exc.retry_after)})


def client_ip(request: Request) -> str:
    # Derrière le proxy du PaaS : l'IP réelle est la dernière ajoutée dans
    # X-Forwarded-For (les entrées de gauche peuvent être forgées par le client).
    fwd = request.headers.get("true-client-ip") or request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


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
    if scan.status == "done":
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


def _aware(dt: datetime) -> datetime:
    # SQLite (tests) renvoie des datetimes naïfs.
    return dt if dt.tzinfo else dt.replace(tzinfo=utcnow().tzinfo)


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
def create_scan(body: DomainIn, request: Request, response: Response,
                session: Session = Depends(get_session)) -> ScanOut:
    from app.worker import run_scan_task

    name = _normalize(body.domain)
    d = _get_or_create_domain(session, name)
    mode = "full" if d.verified_at is not None or not settings.require_domain_verification else "passive"

    active = session.scalar(
        select(Scan).where(Scan.domain == name, Scan.status.in_(("queued", "running")))
    )
    if active and _aware(active.started_at or active.created_at) < utcnow() - timedelta(minutes=settings.stale_scan_minutes):
        active.status, active.step = "failed", "Échec"
        active.error = "Scan interrompu (serveur redémarré ou mis en veille). Relancez-le."
        active.finished_at = utcnow()
        session.commit()
        active = None
    if active:
        response.status_code = 200
        return _scan_out(active)

    # Même domaine scanné il y a peu : on renvoie le résultat existant.
    recent = session.scalar(
        select(Scan).where(Scan.domain == name, Scan.mode == mode, Scan.status == "done")
        .order_by(Scan.created_at.desc()).limit(1)
    )
    if recent and _aware(recent.created_at) > utcnow() - timedelta(minutes=settings.rescan_cooldown_minutes):
        response.status_code = 200
        return _scan_out(recent)

    check_scan_allowed(client_ip(request))

    scan = Scan(domain=name, mode=mode)
    session.add(scan)
    session.commit()
    run_scan_task.delay(scan.id)
    session.refresh(scan)
    return _scan_out(scan)


# Pas de route « lister les scans » : sans comptes utilisateurs, l'identifiant
# (UUID aléatoire) est le seul secret qui protège les résultats d'un client.

@app.get("/api/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: str, session: Session = Depends(get_session)) -> ScanOut:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan introuvable.")
    return _scan_out(scan)


@app.get("/api/scans/{scan_id}/report.pdf")
def get_pdf(scan_id: str, session: Session = Depends(get_session)) -> Response:
    scan = session.get(Scan, scan_id)
    if scan is None or scan.status != "done" or not scan.pdf:
        raise HTTPException(404, "Rapport indisponible.")
    filename = f"surfacescan-{scan.domain}-{scan.created_at:%Y%m%d}.pdf"
    return Response(scan.pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


# ---------------------------------------------------------------------------
# Front (SPA) — monté en dernier pour ne pas masquer /api
# ---------------------------------------------------------------------------

_static = Path(settings.static_dir)
if (_static / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=_static / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(404)
        candidate = (_static / path).resolve()
        if path and candidate.is_file() and _static.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(_static / "index.html")
