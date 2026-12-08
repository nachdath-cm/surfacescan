import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="surfacescan-test-")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ.setdefault("REPORTS_DIR", f"{_tmp}/reports")
os.environ.setdefault("CELERY_EAGER", "true")
