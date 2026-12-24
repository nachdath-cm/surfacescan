#!/bin/bash
# Démarrage du conteneur.
#   EMBEDDED_WORKER=true : site + worker Celery dans le même conteneur
#   (hébergement gratuit avec un seul service). Sinon : site seul.
set -e

python -c "from app.db import init_db; init_db()"

if [ "${EMBEDDED_WORKER:-false}" = "true" ]; then
  # Pool « solo » : un scan à la fois, mémoire minimale (offre gratuite = 512 Mo).
  # Options without-* : moins de connexions Redis (50 max en gratuit).
  celery -A app.worker.celery_app worker --pool=solo --concurrency=1 \
    --without-gossip --without-mingle --without-heartbeat --loglevel=info &
  uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" \
    --proxy-headers --forwarded-allow-ips='*' &
  # Si l'un des deux s'arrête, on arrête le conteneur : la plateforme le redémarre.
  wait -n
  exit 1
fi

exec uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" \
  --proxy-headers --forwarded-allow-ips='*'
