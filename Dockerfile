FROM rust:1.98.1-alpine AS rust-builder

RUN apk add --no-cache musl-dev gcc

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release --bin passi-monitor

FROM alpine:3.25 AS runtime

ARG OS_PATCH_RUN_ID=local
RUN echo "os-patch-run=${OS_PATCH_RUN_ID}" >/dev/null \
    && apk upgrade --no-cache \
    && apk add --no-cache ca-certificates curl mimalloc2 \
    && adduser -D -u 1001 appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /data

WORKDIR /app
COPY --from=rust-builder /src/target/release/passi-monitor /usr/local/bin/passi-monitor
COPY web /app/public

ENV LD_PRELOAD=/usr/lib/libmimalloc.so.2 \
    PASSI_MONITOR_LISTEN=0.0.0.0:5096 \
    PASSI_MONITOR_DB_PATH=/data/monitor.db \
    PASSI_MONITOR_WWWROOT=/app/public

USER appuser
EXPOSE 5096

HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5096/health || exit 1

ENTRYPOINT ["/usr/local/bin/passi-monitor"]
CMD ["serve"]
