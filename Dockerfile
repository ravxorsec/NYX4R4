# Official Alpine Python base. Apply distribution security fixes at build time.
FROM docker.io/library/python:3.12-alpine@sha256:8c37df459620ab644e3142a181e01740087b8ad1b0fe52b82529949098fb8e10
# hadolint ignore=DL3018
RUN apk upgrade --no-cache && apk add --no-cache openssl
COPY requirements.txt /tmp/nyxara-requirements.txt
RUN python -m pip install --no-cache-dir --only-binary=:all: -r /tmp/nyxara-requirements.txt && python -m pip check
# Runtime installations are unsupported. Rebuild from verified dependencies.
RUN python -m pip uninstall -y pip
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 NYX4R4_DATA=/data NYX4R4_HOST=0.0.0.0 \
    NYX4R4_PORT=9999 NYX4R4_SCHEDULER=1 NYX4R4_ALLOW_PUBLIC_BIND=1 \
    NYX4R4_CHECK_UPDATES=0 NYX4R4_AI_DISABLED=1 PYTHONPATH=/app/backend
RUN addgroup -g 10001 nyx4r4 && adduser -u 10001 -D -H -h /data -G nyx4r4 nyx4r4 \
    && mkdir /data && chmod 0750 /data && chown 10001:10001 /data
WORKDIR /app
COPY backend ./backend
COPY frontend ./frontend
COPY agent ./agent
COPY detections ./detections
COPY playbooks ./playbooks
COPY deploy ./deploy
COPY LICENSE NOTICE README.md THIRD_PARTY_NOTICES.md ./
USER 10001:10001
VOLUME ["/data"]
EXPOSE 9999
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import urllib.request;urllib.request.urlopen('http://127.0.0.1:9999/readyz',timeout=3)"]
CMD ["python", "-m", "nyx4r4", "serve"]
