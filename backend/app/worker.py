"""Application Celery et tâche de scan."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from celery import Celery

from app.config import settings
from app.core.scoring import assess
from app.db import Scan, SessionLocal, init_db, utcnow
from app.report.pdf import generate_pdf
from app.scanners.orchestrator import run_scan

log = logging.getLogger(__name__)

celery_app = Celery("surfacescan", broker=settings.redis_url, backend=settings.redis_url)
celery_app.conf.update(
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=15 * 60,
    task_soft_time_limit=12 * 60,
    task_always_eager=settings.celery_eager,
    broker_connection_retry_on_startup=True,
)


@celery_app.on_after_configure.connect
def _setup(**_):
    init_db()


def _update(scan_id: str, **fields) -> None:
    with SessionLocal() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return
        for k, v in fields.items():
            setattr(scan, k, v)
        s.commit()


@celery_app.task(name="surfacescan.run_scan")
def run_scan_task(scan_id: str) -> None:
    with SessionLocal() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            log.error("Scan %s introuvable", scan_id)
            return
        domain, mode = scan.domain, scan.mode

    _update(scan_id, status="running", started_at=utcnow(), progress=1, step="Démarrage")
    try:
        report = asyncio.run(
            run_scan(domain, mode, progress=lambda p, label: _update(scan_id, progress=p, step=label))
        )
        assessment = assess(report.findings, report.categories_checked)
        pdf_path = str(Path(settings.reports_dir) / f"{scan_id}.pdf")
        generate_pdf(report, assessment, pdf_path)
        _update(
            scan_id,
            status="done", progress=100, step="Terminé", finished_at=utcnow(),
            score=assessment.score, grade=assessment.grade, risk_level=assessment.risk_level,
            category_scores=[c.to_dict() for c in assessment.category_scores],
            findings=[f.to_dict() for f in report.sorted_findings()],
            assets=report.assets, errors=report.errors, pdf_path=pdf_path,
        )
    except Exception as exc:
        log.exception("Scan %s en échec", scan_id)
        _update(scan_id, status="failed", step="Échec", error=str(exc)[:2000], finished_at=utcnow())
        raise
