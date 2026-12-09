import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="surfacescan-test-")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ.setdefault("CELERY_EAGER", "true")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
os.environ.setdefault("STATIC_DIR", f"{_tmp}/no-static")
