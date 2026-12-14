FROM python:3.13-slim

WORKDIR /srv/ai-artifacts

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

ENV DATA_DIR=/srv/ai-artifacts/data \
    HOST=0.0.0.0 \
    PORT=8080

RUN mkdir -p /srv/ai-artifacts/data && useradd -r -m artifact && chown -R artifact /srv/ai-artifacts
USER artifact
VOLUME /srv/ai-artifacts/data
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,os; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\",8080)}/healthz', timeout=4)"

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*"]
