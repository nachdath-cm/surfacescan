"""Configuration chargée depuis les variables d'environnement (ou un fichier .env)."""

from __future__ import annotations

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://surfacescan:surfacescan@localhost:5432/surfacescan"
    redis_url: str = "redis://localhost:6379/0"
    # Render fournit l'hôte et le port du Key Value séparément.
    redis_host: str | None = None
    redis_port: int = 6379

    # Dossier du front compilé, servi par FastAPI s'il existe.
    static_dir: str = "./static"

    # Un domaine non vérifié (enregistrement TXT) n'a droit qu'au scan passif :
    # pas de scan de ports, uniquement ce qu'un visiteur normal peut observer.
    require_domain_verification: bool = True
    verification_prefix: str = "surfacescan-verify"

    # Anti-abus
    rate_limit_enabled: bool = True
    scans_per_ip_per_hour: int = 5
    scans_per_day_global: int = 200
    rescan_cooldown_minutes: int = 10
    # Un scan « en cours » depuis plus longtemps est considéré comme perdu
    # (conteneur mis en veille ou redémarré en plein scan).
    stale_scan_minutes: int = 20

    # Limites du moteur
    subfinder_path: str = "subfinder"
    subfinder_timeout: int = 90
    crtsh_timeout: float = 40.0
    max_subdomains: int = 100
    max_ips_port_scan: int = 20
    port_connect_timeout: float = 1.5
    http_timeout: float = 10.0
    dns_timeout: float = 4.0

    # Habillage du rapport PDF
    brand_name: str = "SurfaceScan"
    brand_contact: str = ""

    # Tests / dev : exécute les tâches Celery dans le process de l'API
    celery_eager: bool = False

    @model_validator(mode="after")
    def _normalize(self) -> "Settings":
        # Les PaaS donnent « postgres://… » ; SQLAlchemy veut le driver psycopg 3.
        for prefix in ("postgres://", "postgresql://"):
            if self.database_url.startswith(prefix):
                self.database_url = "postgresql+psycopg://" + self.database_url[len(prefix):]
        if self.redis_host:
            self.redis_url = f"redis://{self.redis_host}:{self.redis_port}/0"
        return self


settings = Settings()
