# syntax=docker/dockerfile:1

FROM golang:1.22-alpine AS gobuild
WORKDIR /src
COPY go-core/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/morphoobd ./cmd/morphoobd

FROM python:3.12-slim
# Note: default image does not bundle Chromium/Playwright; pass --no-browser
# when scanning from this container, or extend the image with playwright install.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MORPHOOB_ENGINE_BIN=/usr/local/bin/morphoobd \
    MORPHOOB_HISTORY_FILE=/app/out/scan-history.jsonl \
    MORPHOOB_TEMPLATE_DIR=/app/out/nuclei-templates
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md LICENSE ./
COPY python/src ./python/src
RUN pip install --no-cache-dir .
COPY --from=gobuild /out/morphoobd /usr/local/bin/morphoobd
RUN groupadd --gid 10001 morphoob \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin morphoob \
    && mkdir -p /app/out \
    && chown -R 10001:10001 /app
USER 10001:10001
EXPOSE 9091
ENTRYPOINT ["morphoob"]
CMD ["--help"]
