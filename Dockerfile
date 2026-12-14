FROM golang:1.27-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/go-mail-gateway ./cmd/gateway

FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app
COPY --from=builder /out/go-mail-gateway /app/go-mail-gateway

ENV LISTEN_ADDR=0.0.0.0:8085
ENV SQLITE_PATH=/data/gateway.db

VOLUME ["/data"]
EXPOSE 8085

ENTRYPOINT ["/app/go-mail-gateway"]
