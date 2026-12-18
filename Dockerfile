# RAVXOR NYX4R4 single-node image. Single process, non-root user, no build step for the UI.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NYX4R4_DATA=/data NYX4R4_HOST=0.0.0.0 \
    NYX4R4_PORT=9999 NYX4R4_SCHEDULER=1 NYX4R4_ALLOW_PUBLIC_BIND=1
RUN useradd --system --home-dir /data --shell /usr/sbin/nologin nyx4r4 \
    && install -d -m 0750 -o nyx4r4 -g nyx4r4 /data /app
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend ./backend
COPY frontend ./frontend
COPY agent ./agent
COPY detections ./detections
COPY playbooks ./playbooks
COPY deploy ./deploy
COPY LICENSE README.md ./
USER nyx4r4
VOLUME ["/data"]
EXPOSE 9999
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9999/healthz',timeout=3)" || exit 1
CMD ["sh", "-c", "PYTHONPATH=/app/backend python -m nyx4r4 serve --host 0.0.0.0 --port 9999"]
