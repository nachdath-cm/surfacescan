# --- Front ---------------------------------------------------------------
FROM node:20-alpine AS front
WORKDIR /front
COPY frontend/package*.json ./
RUN npm ci --fetch-retries=5 --fetch-timeout=120000
COPY frontend/ ./
RUN npm run build

# --- API + worker ----------------------------------------------------------
FROM python:3.12-slim

ARG SUBFINDER_VERSION=2.6.6
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates \
 && curl -fsSL --retry 5 -o /tmp/sf.zip \
    "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" \
 && unzip /tmp/sf.zip subfinder -d /usr/local/bin && rm /tmp/sf.zip \
 && apt-get purge -y unzip && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir --default-timeout=120 --retries 10 -r requirements.txt
COPY backend/app ./app
COPY --from=front /front/dist ./static

RUN useradd -m scanner
USER scanner
ENV STATIC_DIR=/app/static PYTHONUNBUFFERED=1

# Les PaaS injectent PORT ; 8000 par défaut en local.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips='*'"]
