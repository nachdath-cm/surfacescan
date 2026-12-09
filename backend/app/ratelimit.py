"""
Limites anti-abus (fenêtre fixe dans Redis) : un service public qui lance des
scans peut être détourné pour scanner Internet depuis notre infrastructure.
"""

from __future__ import annotations

import logging
import time

import redis

from app.config import settings

log = logging.getLogger(__name__)

_client: redis.Redis | None = None


def _redis() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.Redis.from_url(settings.redis_url, socket_timeout=2, socket_connect_timeout=2)
    return _client


class RateLimited(Exception):
    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.retry_after = retry_after


def hit(key: str, limit: int, window_s: int, message: str, client=None) -> None:
    """Incrémente le compteur ; lève RateLimited au-delà de `limit` dans la fenêtre."""
    r = client or _redis()
    bucket = int(time.time() // window_s)
    full_key = f"rl:{key}:{bucket}"
    try:
        count = r.incr(full_key)
        if count == 1:
            r.expire(full_key, window_s)
    except redis.RedisError:
        # Redis est aussi le broker Celery : s'il est en panne, le scan ne
        # partira pas de toute façon. On ne bloque pas l'API pour autant.
        log.warning("Rate limit indisponible (Redis)")
        return
    if count > limit:
        retry = window_s - int(time.time() % window_s)
        raise RateLimited(message, retry)


def check_scan_allowed(ip: str) -> None:
    if not settings.rate_limit_enabled:
        return
    hit(f"ip:{ip}", settings.scans_per_ip_per_hour, 3600,
        f"Limite atteinte : {settings.scans_per_ip_per_hour} scans par heure. Réessayez plus tard.")
    hit("global", settings.scans_per_day_global, 86400,
        "Le service a atteint son quota quotidien de scans. Réessayez demain.")
