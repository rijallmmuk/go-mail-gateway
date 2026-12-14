# go-mail-gateway (Fase 1 + Fase 2)

Self-hosted, multi-provider email gateway ringan berbasis **Go** (`wneessen/go-mail`) + **SQLite WAL** sebagai pasangan GOWA.

## Status Implementasi & Batasan Jujur
- **Teruji otomatis (`go test -race`):** enkripsi AES-256-GCM, SQLite WAL outbox + crash recovery, mock TCP SMTP (`250 OK`, `550`, putus setelah `DATA` → `submission_unknown`), idempotency, rate/quota limit, async worker retry + DLQ, suppression list, parser RFC 3464 DSN (`bounced`/`delivered`), serta webhook HMAC-SHA256 + anti-SSRF.
- **Terkompilasi namun belum diuji ke mailbox IMAP produksi:** adapter `internal/adapters/imap` (`emersion/go-imap/v2`) sudah terpasang sebagai implementasi `ports.DeliveryEventSource`, tetapi belum diuji terhadap server IMAP Gmail nyata.
- **Belum dibangun (Fase 3–4):** adapter Gmail API OAuth2, Microsoft Graph API, dan driver `Store` MySQL 8+/MariaDB.

## Fitur Inti
- **Hexagonal Architecture (`ports.EmailProvider`, `ports.DeliveryEventSource`, `ports.Store`).**
- **Status berbasis bukti (RFC 5321 / 3464):** `queued`, `processing`, `smtp_accepted`, `smtp_rejected`, `retry_scheduled`, `dead_letter`, `submission_unknown`, `bounced`, dan `delivered` (hanya bila ada DSN `Action: delivered` eksplisit).
- **Anti-duplikasi ketat:** `Idempotency-Key` wajib; pesan `submission_unknown` dan sisa `processing` saat crash **tidak pernah** diulang otomatis.
- **Keamanan bawaan:** kredensial SMTP & secret webhook dienkripsi **AES-256-GCM** (`MASTER_KEY` env), payload outbox terenkripsi dan otomatis dihapus setelah status terminal, API key di-hash SHA-256, validasi `From`, TLS wajib default, serta validasi URL + IP dial-time anti-SSRF pada webhook.
- **Suppression list dengan override admin:** penolakan 550/551/553 penerima tunggal (atau DSN `5.x.x`) masuk `suppressions` untuk menjaga reputasi; admin selalu dapat melepas false positive via `DELETE /v1/suppressions/{email}`.

## Ringkasan Endpoint REST

| Method & Path | Auth | Fungsi |
|---|---|---|
| `GET /health` | Publik | Cek konektivitas SQLite |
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
