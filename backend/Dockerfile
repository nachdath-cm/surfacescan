FROM python:3.12-slim

ARG SUBFINDER_VERSION=2.6.6
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates \
 && curl -fsSL -o /tmp/sf.zip \
    "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" \
 && unzip /tmp/sf.zip subfinder -d /usr/local/bin && rm /tmp/sf.zip \
 && apt-get purge -y unzip && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --default-timeout=120 --retries 10 -r requirements.txt
COPY app ./app

RUN useradd -m scanner && mkdir -p /data/reports && chown scanner /data/reports
USER scanner
ENV REPORTS_DIR=/data/reports
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
