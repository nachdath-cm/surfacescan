"""Configuration chargée depuis les variables d'environnement (ou un fichier .env)."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://surfacescan:surfacescan@localhost:5432/surfacescan"
    redis_url: str = "redis://localhost:6379/0"
    reports_dir: str = "./data/reports"
    cors_origins: list[str] = ["http://localhost:5173"]

    # Un domaine non vérifié (enregistrement TXT) n'a droit qu'au scan passif :
    # pas de scan de ports, uniquement ce qu'un visiteur normal peut observer.
    require_domain_verification: bool = True
    verification_prefix: str = "surfacescan-verify"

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


settings = Settings()
