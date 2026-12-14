# go-mail-gateway (Fase 1 + Fase 2 + Fase 3)

Self-hosted, multi-provider email gateway ringan berbasis **Go** (`wneessen/go-mail`) + **SQLite WAL** sebagai pasangan GOWA.

## Status Implementasi & Batasan Jujur
- **Teruji otomatis (`go test -race`) + smoke test biner nyata:**
  - Enkripsi AES-256-GCM & hash API key SHA-256.
  - SQLite WAL durable outbox, crash recovery (`processing` → `submission_unknown`), idempotency, rate limiter per menit, dan kuota harian.
  - Adapter **SMTP** (`wneessen/go-mail`) pada mock TCP SMTP (`250 OK`, `550`, putus setelah `DATA` → `submission_unknown`).
  - Adapter **Gmail API OAuth2** (`gmail_api`, port 443, `gmail.send`) dan **Microsoft Graph API** (`ms_graph`, port 443, `client_credentials` & `refresh_token`) pada mock HTTPS `httptest.Server` (termasuk cache token & lampiran).
  - Async worker retry + DLQ, suppression list, parser RFC 3464 DSN (`bounced`/`delivered`), serta webhook HMAC-SHA256 + anti-SSRF.
- **Belum diuji live ke layanan eksternal produksi:**
  - Adapter `gmail_api`, `ms_graph`, dan `internal/adapters/imap` (`emersion/go-imap/v2`) belum diuji terhadap kredensial Google Cloud / Microsoft Entra ID / mailbox IMAP nyata.
  - Driver `Store` **MySQL 8+/MariaDB** (Fase 4 opsional) belum dibangun; saat ini memakai SQLite WAL.

## Provider yang Didukung (`GET /v1/providers`)
| Provider | Transport | Format `secret` (disimpan terenkripsi AES-256-GCM) |
|---|---|---|
| `smtp` | SMTP/STARTTLS/SSL (`go-mail`) | App Password / password SMTP string biasa |
| `gmail_api` | HTTPS 443 (`POST /gmail/v1/users/me/messages/send`) | JSON `{"client_id","client_secret","refresh_token"}` |
| `ms_graph` | HTTPS 443 (`POST /v1.0/users/{from}/sendMail`) | JSON `{"tenant_id","client_id","client_secret"}` (atau tambah `"refresh_token"` + `"use_me_path":true`) |

## Ringkasan Endpoint REST

| Method & Path | Auth | Fungsi |
|---|---|---|
| `GET /health` | Publik | Cek konektivitas SQLite |
| `GET /v1/providers` | `X-Admin-Key` | Daftar provider aktif & kapabilitasnya |
| `POST/GET/DELETE /v1/accounts` | `X-Admin-Key` | Kelola akun pengirim (secret terenkripsi, tidak pernah ditampilkan) |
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
