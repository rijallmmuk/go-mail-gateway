FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/go-mail-gateway ./cmd/gateway \
    && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder /out/go-mail-gateway /app/go-mail-gateway
COPY --from=builder --chown=65532:65532 /out/data /data

ENV LISTEN_ADDR=0.0.0.0:8085
ENV SQLITE_PATH=/data/gateway.db

VOLUME ["/data"]
EXPOSE 8085

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/app/go-mail-gateway", "-healthcheck"]

ENTRYPOINT ["/app/go-mail-gateway"]
