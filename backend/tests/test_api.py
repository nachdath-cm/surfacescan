from fastapi.testclient import TestClient

from app import worker
from app.core.models import Category, Finding, ScanReport, Severity
from app.main import app


async def fake_run_scan(domain, mode, progress=None):
    if progress:
        progress(50, "test")
    r = ScanReport(domain=domain, mode=mode)
    r.add(Category.EMAIL, [Finding(Category.EMAIL, Severity.HIGH, "Aucune politique DMARC",
                                   "desc <script>&", recommendation="Publier DMARC")])
    r.add(Category.PORTS, [Finding(Category.PORTS, Severity.CRITICAL, "Port 3389/RDP ouvert",
                                   "RDP", location="1.2.3.4:3389")])
    r.add(Category.TLS, [])
    r.assets = {"hosts": [{"name": domain, "ips": ["1.2.3.4"], "cname": None}],
                "open_ports": [{"ip": "1.2.3.4", "port": 3389, "service": "RDP", "banner": "<x>"}],
                "email": {"dmarc": None}, "ips_scanned": 1}
    r.errors.append("crt.sh indisponible")
    return r


def test_full_flow(monkeypatch):
    monkeypatch.setattr(worker, "run_scan", fake_run_scan)
    with TestClient(app) as client:
        assert client.post("/api/domains", json={"domain": "not a domain"}).status_code == 422

        d = client.post("/api/domains", json={"domain": "https://www.Exemple.bj/"}).json()
        assert d["domain"] == "exemple.bj" and not d["verified"]
        assert d["txt_value"].startswith("surfacescan-verify=")

        # non vérifié -> passif ; tâche exécutée en mode eager
        created = client.post("/api/scans", json={"domain": "exemple.bj"})
        assert created.status_code == 202
        scan = client.get(f"/api/scans/{created.json()['id']}").json()
        assert scan["mode"] == "passive"
        assert scan["status"] == "done", scan
        assert scan["grade"] and scan["score"] <= 49
        assert scan["findings"][0]["severity"] == "CRITICAL"

        pdf = client.get(scan["pdf_url"])
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
        assert len(pdf.content) > 3000

        # Pas de listing global des scans (fuite des résultats d'autres clients)
        assert client.get("/api/scans").status_code in (404, 405)
        assert client.get("/api/scans/nope").status_code == 404

        # Relance immédiate : on renvoie le scan récent au lieu d'en créer un nouveau
        again = client.post("/api/scans", json={"domain": "exemple.bj"})
        assert again.status_code == 200 and again.json()["id"] == scan["id"]

        h = client.get("/api/health").headers
        assert h["x-frame-options"] == "DENY" and "max-age" in h["strict-transport-security"]


def test_pdf_written():
    import asyncio

    from app.core.scoring import assess
    from app.report.pdf import generate_pdf

    report = asyncio.run(fake_run_scan("a.bj", "full"))
    pdf = generate_pdf(report, assess(report.findings, report.categories_checked))
    assert pdf.startswith(b"%PDF")


def test_stale_scan_is_released():
    from datetime import timedelta

    from app.db import Scan, SessionLocal, utcnow

    with TestClient(app) as client:
        with SessionLocal() as s:
            stuck = Scan(domain="bloque.bj", mode="passive", status="running",
                         started_at=utcnow() - timedelta(hours=1))
            s.add(stuck)
            s.commit()
            stuck_id = stuck.id

        # Le worker n'est pas appelé ici : on vérifie seulement la libération.
        import app.worker as w
        called = []
        orig = w.run_scan_task.delay
        w.run_scan_task.delay = lambda scan_id: called.append(scan_id)
        try:
            r = client.post("/api/scans", json={"domain": "bloque.bj"})
        finally:
            w.run_scan_task.delay = orig
        assert r.status_code == 202 and r.json()["id"] != stuck_id
        assert client.get(f"/api/scans/{stuck_id}").json()["status"] == "failed"
        assert called == [r.json()["id"]]
