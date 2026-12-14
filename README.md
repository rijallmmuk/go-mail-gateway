# go-mail-gateway (Fase 1 — MVP + Security Baseline)

Self-hosted, multi-provider email gateway ringan berbasis **Go** (`wneessen/go-mail`) + **SQLite WAL** sebagai pasangan GOWA.

## Karakteristik Arsitektur
- **Hexagonal Architecture (`ports.EmailProvider`, `ports.DeliveryEventSource`, `ports.Store`)** — siap ditambah adapter Gmail API, Microsoft Graph, IMAP bounce processor, atau driver MySQL 8+/MariaDB tanpa mengubah domain maupun HTTP API.
- **Evidence-based status (RFC 5321):** `smtp_accepted` (server SMTP memberi `250 OK`), `smtp_rejected` (penolakan eksplisit `4xx`/`5xx`), dan `submission_unknown` (koneksi putus setelah `DATA` — mencegah auto-failover ganda). Tidak mengarang status `delivered` hanya dari `250 OK`.
- **Keamanan sejak Fase 1:**
  - Kredensial akun SMTP dienkripsi **AES-256-GCM** menggunakan `MASTER_KEY` terpisah di environment.
  - API key aplikasi di-hash SHA-256 + isolasi `allowed_accounts`.
  - Header `Idempotency-Key` wajib di `POST /v1/messages`.
  - Validasi `From` terhadap alamat pengirim akun (menjaga SPF/DMARC).
  - TLS wajib secara default (`starttls` / `ssl`); `tls_mode: "none"` ditolak kecuali `ALLOW_INSECURE_SMTP=true` (untuk Mailpit lokal).
  - Rate limiter per menit + kuota harian persisten per akun.
  - Lampiran via `multipart/form-data` dengan batas ukuran ketat (`http.MaxBytesReader`).

## Menjalankan Lokal (dengan Mailpit)

```bash
cp .env.example .env
# Edit MASTER_KEY (openssl rand -hex 32) dan ADMIN_API_KEY
docker compose up -d --build
```

Atau langsung via Go (tanpa Docker):

```bash
export MASTER_KEY=$(openssl rand -hex 32)
export ADMIN_API_KEY="admin-key-super-rahasia-minimal-16"
export BOOTSTRAP_APP_KEY="gmg_lokal_tes_123456"
export ALLOW_INSECURE_SMTP=true
go run ./cmd/gateway
```

## Contoh Pemakaian API

### 1. Daftarkan akun SMTP (Admin)
```bash
curl -X POST http://127.0.0.1:8085/v1/accounts \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "gmail-utama",
    "name": "Gmail Utama",
    "from_address": "notifikasi@example.com",
    "from_name": "Layanan Notifikasi",
    "smtp_host": "smtp.gmail.com",
    "smtp_port": 587,
    "smtp_username": "notifikasi@example.com",
    "secret": "app-password-16-digit",
    "tls_mode": "starttls",
    "auth_mode": "plain",
    "daily_quota": 450,
    "rate_limit_per_min": 20
  }'
```

### 2. Terbitkan API key untuk aplikasi pemanggil (Admin)
```bash
curl -X POST http://127.0.0.1:8085/v1/api-keys \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"sinata-app","allowed_accounts":["gmail-utama"]}'
```

### 3. Kirim email JSON (dengan `Idempotency-Key` wajib)
```bash
curl -X POST http://127.0.0.1:8085/v1/messages \
  -H "Authorization: Bearer $APP_KEY" \
  -H "Idempotency-Key: order-2026-0001" \
  -H "Content-Type: application/json" \
  -d '{
    "account_id": "gmail-utama",
    "to": ["penerima@example.org"],
    "subject": "Uji Pengiriman",
    "text": "Halo dari go-mail-gateway",
    "html": "<p>Halo dari <strong>go-mail-gateway</strong></p>"
  }'
```

### 4. Kirim email dengan lampiran (`multipart/form-data`)
```bash
curl -X POST http://127.0.0.1:8085/v1/messages \
  -H "Authorization: Bearer $APP_KEY" \
  -H "Idempotency-Key: surat-2026-0002" \
  -F 'payload={"account_id":"gmail-utama","to":["penerima@example.org"],"subject":"Surat Resmi","text":"Terlampir berkas."}' \
  -F 'attachments=@./dokumen.pdf;type=application/pdf'
```
