import pytest

from app import ratelimit
from app.config import Settings
from app.main import client_ip


class FakeRedis:
    def __init__(self):
        self.d = {}

    def incr(self, k):
        self.d[k] = self.d.get(k, 0) + 1
        return self.d[k]

    def expire(self, k, s):
        pass


def test_hit_blocks_after_limit():
    r = FakeRedis()
    for _ in range(3):
        ratelimit.hit("ip:1.2.3.4", 3, 3600, "stop", client=r)
    with pytest.raises(ratelimit.RateLimited) as exc:
        ratelimit.hit("ip:1.2.3.4", 3, 3600, "stop", client=r)
    assert 0 < exc.value.retry_after <= 3600
    ratelimit.hit("ip:5.6.7.8", 3, 3600, "stop", client=r)  # autre IP non affectée


def test_client_ip_ignores_spoofed_left_entries():
    class Req:
        def __init__(self, headers):
            self.headers = headers
            self.client = None

    assert client_ip(Req({"x-forwarded-for": "6.6.6.6, 41.85.1.2"})) == "41.85.1.2"
    assert client_ip(Req({"true-client-ip": "41.85.1.2"})) == "41.85.1.2"


def test_paas_urls_are_normalized():
    s = Settings(database_url="postgres://u:p@h:5432/db", redis_host="red-x", redis_port=6380)
    assert s.database_url == "postgresql+psycopg://u:p@h:5432/db"
    assert s.redis_url == "redis://red-x:6380/0"
