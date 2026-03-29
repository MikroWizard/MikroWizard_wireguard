FROM python:3.11-slim-bookworm

RUN apt-get update && apt-get install -y \
    wireguard-tools \
    iproute2 \
    curl \
    iptables \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir fastapi uvicorn pydantic qrcode[pil]

COPY app.py /app.py

# Poll /health instead of magic sleep
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8000/health || exit 1

CMD ["python", "/app.py"]