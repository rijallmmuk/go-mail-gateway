# go-mail-gateway (v0.2.1 — Fase 1–4 Lengkap)

Self-hosted, multi-provider email gateway ringan berbasis **Go** (`wneessen/go-mail`) dengan pilihan penyimpanan **SQLite WAL** (default 1-container bergaya GOWA) atau **MySQL 8.0+ / MariaDB 10.6+** (`FOR UPDATE SKIP LOCKED` untuk multi-replica).

## Status Implementasi & Batasan Jujur
- **Teruji otomatis (`go test -race`) + uji Docker Compose nyata dengan Mailpit (`axllent/mailpit:v1.29`) + live Gmail SMTP (`smtp.gmail.com:587`):**
  - Container `distroless/static-debian12:nonroot` (`25.6 MB`, `read_only`, `cap_drop: ALL`, `-healthcheck` bawaan) terukur berjalan di **~3.3 MiB RAM** berstatus `(healthy)`.
  - Pengiriman sinkron `multipart/form-data` + lampiran, multi-alamat `Reply-To`, replay `Idempotency-Key` (tanpa duplikasi), pemisahan kuota harian per pengirim, pencegahan suppression akibat rate-limit pengirim, dan pengiriman asinkron outbox (`202 Accepted` → worker SQLite WAL) teruji otomatis & divalidasi live pada Gmail SMTP (`v0.2.0`/`v0.2.1`).
  - Endpoint `POST /v1/accounts/verify`, `POST /v1/accounts/{id}/verify?skip_if_sent_within=120m` (anti-ban), IPv4-first dialer (`FORCE_IPV4=true`) + 1× connect retry sebelum `MAIL FROM`, kategorisasi galat terstruktur (`error_category`), dan `GET /v1/accounts/{id}/stats`.
  - Enkripsi **AES-256-GCM**, hash API key **SHA-256**, crash recovery (`processing` → `submission_unknown`), rate limiter per menit, kuota harian, retry + DLQ, suppression list, parser RFC 3464 DSN (`bounced`/`delivered`), serta webhook HMAC-SHA256 + anti-SSRF.
  - Adapter **Gmail API OAuth2** (`gmail_api`, port 443, `gmail.send`) dan **Microsoft Graph API** (`ms_graph`, port 443, `client_credentials` & `refresh_token`) teruji pada mock HTTPS `httptest.Server`.
  - Adapter **MySQL 8+/MariaDB** (`internal/adapters/mysql`): terkompilasi memenuhi `ports.Store` + teruji normalisasi DSN (`parseTime=true`, `loc=UTC`, `multiStatements=false`).
- **Belum diuji live ke layanan eksternal produksi:**
  - Pengiriman nyata ke Google Cloud Gmail API, Microsoft Entra ID / Graph API, kotak masuk IMAP nyata (`internal/adapters/imap`), dan instance server MySQL/MariaDB nyata (uji live MySQL tersedia lewat `TEST_MYSQL_DSN=... go test ./internal/adapters/mysql`).

## Pilihan Database (`DB_DRIVER`)
- `DB_DRIVER=sqlite` *(default)*: 1 container mandiri tanpa RDBMS tambahan (`SQLITE_PATH=./data/gateway.db`).
- `DB_DRIVER=mysql`: memakai MySQL 8.0+ / MariaDB 10.6+ yang sudah ada di server (wajib **database & user khusus terpisah**, jangan campur ke database aplikasi lain). Mendukung `SELECT ... FOR UPDATE SKIP LOCKED`.

## Provider yang Didukung (`GET /v1/providers`)
| Provider | Transport | Format `secret` (disimpan terenkripsi AES-256-GCM) |
|---|---|---|
| `smtp` | SMTP/STARTTLS/SSL (`go-mail`) | App Password / password SMTP string biasa |
| `gmail_api` | HTTPS 443 (`POST /gmail/v1/users/me/messages/send`) | JSON `{"client_id","client_secret","refresh_token"}` |
| `ms_graph` | HTTPS 443 (`POST /v1.0/users/{from}/sendMail`) | JSON `{"tenant_id","client_id","client_secret"}` (atau tambah `"refresh_token"` + `"use_me_path":true`) |

## Ringkasan Endpoint REST

| Method & Path | Auth | Fungsi |
|---|---|---|
| `GET /health` | Publik | Cek konektivitas DB (`sqlite` / `mysql`) |
| `GET /v1/providers` | `X-Admin-Key` | Daftar provider aktif & kapabilitasnya |
| `POST/GET/DELETE /v1/accounts` | `X-Admin-Key` | Kelola akun pengirim (secret terenkripsi, tidak pernah ditampilkan) |
| `POST /v1/accounts/verify` | `X-Admin-Key` | Uji handshake SMTP/OAuth2 nyata untuk kredensial sementara sebelum disimpan |
| `POST /v1/accounts/{id}/verify` | `X-Admin-Key` | Uji akun tersimpan; mendukung `?skip_if_sent_within=120m` (anti-ban) |
| `GET /v1/accounts/{id}/stats` | `X-Admin-Key` | Ringkasan kuota harian, terkirim 24 jam, DLQ, dan suppression akun |
| `POST/GET /v1/api-keys` | `X-Admin-Key` | Terbitkan & lihat API key aplikasi pemanggil |
| `POST /v1/messages` | `Bearer` / `X-API-Key` | Kirim email sinkron (`200`) atau antrekan asinkron (`?async=true` / `"async":true` → `202`), JSON atau `multipart/form-data` |
| `GET /v1/messages/{id}` | `Bearer` / `X-API-Key` | Cek status pesan milik API key terkait |
| `GET /v1/dlq` | `X-Admin-Key` | Daftar pesan gagal permanen di Dead-Letter Queue |
| `GET/DELETE /v1/suppressions` | `X-Admin-Key` | Lihat & hapus alamat dari suppression list |
| `POST/GET/DELETE /v1/webhooks` | `X-Admin-Key` | Kelola webhook event bertanda tangan HMAC-SHA256 |
| `POST /v1/events/dsn` | `X-Admin-Key` | Ingest laporan DSN RFC 3464 mentah untuk korelasi bounce/delivered |

## Menjalankan Lokal (dengan Mailpit)

```bash
cp .env.example .env
# Edit MASTER_KEY (openssl rand -hex 32) dan ADMIN_API_KEY
docker compose up -d --build
```
