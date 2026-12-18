<p align="center">
  <img src="web/marrow-logo.svg" alt="Marrow:VPN logo" width="84" height="84" />
</p>

<h1 align="center">Marrow:VPN</h1>

<p align="center">
  Self-hosted AmneziaWG 2.0 VPN server, commercial key backend, and web management portal written in C++20.
</p>

## Overview

Marrow:VPN compiles into a single native C++20 binary powered by Crow, SQLite (WAL mode), libsodium, jwt-cpp, and OpenSSL. It manages an AmneziaWG 2.0 interface, enforces per-peer bandwidth limits and data quotas, serves an administrator web console and customer self-service redemption portal, and exposes a REST API for storefront and Telegram bot integrations.

## Features

### AmneziaWG 2.0 protocol and traffic control
- Full AmneziaWG 2.0 obfuscation configuration: `Jc`, `Jmin`, `Jmax`, `S1` to `S4` packet padding, non-overlapping `H1` to `H4` header ranges, and `I1` to `I5` CPS mimicry packets.
- One-click obfuscation randomization with automatic `S1 + 56 != S2` collision avoidance.
- Per-key download and upload bandwidth limits enforced live on Linux via `tc` (`htb` egress classes for client download, ingress policing for client upload), adjustable per key from the table or API.
- Background enforcer that polls `awg show <iface> dump` every 15 seconds, tracks cumulative Rx/Tx across interface restarts, and disables expired or over-quota keys automatically.
- Built-in updater that checks upstream `amnezia-vpn/amneziawg-go` and `amnezia-vpn/amneziawg-tools`, compiles new binaries, swaps them atomically, and rolls back if reload fails.

### Commercial key management and multi-currency plans
- Single and bulk key generation (up to 100 keys per request) with automatic IPv4 IPAM allocation from the configured subnet.
- Commercial plans with duration, data cap, default download/upload bandwidth caps, and pricing in **USD**, **MMK (Myanmar Kyat)**, and **THB (Thai Baht)**.
- Customer self-service portal at `/portal` (or `/portal?code=AWG-...`) displaying status, expiry, bandwidth limit, data usage, QR code, and `.conf` download.
- Scoped Storefront API keys (`X-API-Key`) for automated provisioning from checkout webhooks or bots.

### Scale, performance, and UI
- Designed for multi-million-row datasets: SQLite `WAL` mode, 64 MB page cache, 256 MB memory-mapped I/O, composite B-Tree indexes (`status, id DESC`, license, name, order ID, IP, public key, enforcer, handshake, audit fields), and server-side pagination (`page`, `page_size` up to 200, plus `after_id` keyset cursor pagination on keys).
- Responsive light-mode web interface for desktop and mobile with individual scrollable table containers, sticky headers, and pagination controls on every table.

### Security
- **5-digit login captcha**: Cryptographically random 5-digit SVG challenge (`GET /api/v1/auth/captcha`), single-use and constant-time verified on `POST /api/v1/auth/login`.
- **SMTP and Email 2FA**: Native OpenSSL SMTP client (`STARTTLS`, implicit `SSL/TLS`, plain TCP, `AUTH LOGIN`) configured in **Settings -> SMTP & 2FA** with test-email delivery and 6-digit login verification codes.
- **Tiered per-IP rate limiter**: Applied globally to all `/api/*` routes with `429 Too Many Requests`, `Retry-After`, and `X-RateLimit-*` headers (`10/min` on login and 2FA, `30/min` on captcha and public redemption, `60/min` on writes, `180/min` on reads).
- **Audited cryptography and HTTP headers**: Argon2id password hashing and Curve25519 keypairs via `libsodium`, HS256 JWT verification via `jwt-cpp`, and `nosniff`, `DENY`, `no-referrer`, `no-store` response headers on every request.

## Quick start (Docker on Linux VPS)

1. Copy `.env.example` to `.env` and set your public endpoint, admin password, and a random `JWT_SECRET` (at least 32 bytes):

   ```bash
   cp .env.example .env
   ```

2. Build and start the container:

   ```bash
   docker compose up -d --build
   ```

3. For automatic Let's Encrypt HTTPS via Caddy 2, set `PORTAL_DOMAIN` in `.env` and run:

   ```bash
   docker compose --profile prod up -d --build
   ```

4. Open the portals:
   - Administrator portal: `http://YOUR_SERVER_IP:8080/`
   - Customer key redemption: `http://YOUR_SERVER_IP:8080/portal`

Ensure your firewall allows UDP port `51820` (or your configured `AWG_PORT`) and TCP ports `80`/`443` (or `8080`).

## Local build (Windows or Linux)

### Prerequisites
- C++20 compiler (MSVC 2022, GCC 11+, or Clang 14+)
- CMake 3.20+
- OpenSSL 3, SQLite 3, libsodium, zlib

### Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

On Windows with conda libraries installed, pass `-DCMAKE_PREFIX_PATH=<path-to-Library>` during configure. Set `MOCK_MODE=true` when testing the UI and API locally without a Linux TUN interface (see [run_local.ps1](run_local.ps1)).

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listen port for Crow |
| `DB_PATH` | `/data/portal.db` | SQLite database file path |
| `WEB_ROOT` | `/opt/awg-portal/web` | Static frontend directory |
| `SCRIPTS_DIR` | `/opt/awg-portal/scripts` | Updater and entrypoint scripts directory |
| `ADMIN_USERNAME` | `admin` | Initial admin username seeded on first boot |
| `ADMIN_PASSWORD` | `changeme123` | Initial admin password (change before production) |
| `JWT_SECRET` | `change-this-to-a-long-random-secret` | Signing secret for admin JWTs |
| `AWG_INTERFACE` | `awg0` | AmneziaWG interface name |
| `AWG_ENDPOINT` | `YOUR_SERVER_IP` | Public IP or domain written into client configs |
| `AWG_PORT` | `51820` | UDP listen port |
| `AWG_SUBNET` | `10.66.66.0/24` | Tunnel IPv4 CIDR pool for client IPAM |
| `AWG_SERVER_IP` | `10.66.66.1` | Tunnel IPv4 address of the server |
| `AWG_DNS` | `1.1.1.1,1.0.0.1` | DNS servers written into client configs |
| `MOCK_MODE` | `false` | Disables Linux `awg`/`tc` execution for local UI/API testing |

## API reference

Authenticate admin requests with `Authorization: Bearer <jwt>` or storefront requests with `X-API-Key: awgk_<key>`.

### Authentication
- `GET /api/v1/auth/captcha` returns `captcha_id` and a 5-digit SVG challenge.
- `POST /api/v1/auth/login` verifies `username`, `password`, `captcha_id`, and `captcha_code`. Returns a JWT or `{ "requires_2fa": true, "challenge_id": "..." }` when Email 2FA is enabled.
- `POST /api/v1/auth/verify-2fa` verifies `challenge_id` and 6-digit `code`, returning a JWT.
- `POST /api/v1/auth/resend-2fa` sends a fresh 6-digit code for an active challenge.

### Keys, bandwidth, and plans
- `GET /api/v1/keys?status=all&search=&page=1&page_size=25&after_id=0` lists paginated keys.
- `POST /api/v1/keys` provisions 1 to 100 keys with optional `plan_id`, `duration_days`, `data_limit_gb`, `download_limit_mbps`, and `upload_limit_mbps`.
- `PUT /api/v1/keys/{id}/bandwidth` updates per-key `download_limit_mbps` and `upload_limit_mbps` live.
- `POST /api/v1/keys/{id}/renew` extends expiry and optionally resets traffic.
- `POST /api/v1/keys/{id}/suspend`, `POST /api/v1/keys/{id}/resume`, `DELETE /api/v1/keys/{id}`.
- `GET /api/v1/plans?page=1&page_size=25` and `POST /api/v1/plans` (`currency`: `USD`, `MMK`, or `THB`).
- `GET /api/v1/redeem/{license_code}` and `GET /api/v1/redeem/{license_code}/download` (public customer redemption).

### Settings, SMTP, updater, and audit
- `GET /api/v1/settings`, `PUT /api/v1/settings`, `POST /api/v1/settings/randomize`
- `GET /api/v1/settings/smtp`, `PUT /api/v1/settings/smtp`, `POST /api/v1/settings/smtp/test`
- `POST /api/v1/system/restart-tunnel`, `GET /api/v1/system/amneziawg/status?check=1`, `POST /api/v1/system/amneziawg/update`
- `GET /api/v1/api-keys`, `POST /api/v1/api-keys`, `DELETE /api/v1/api-keys/{id}`
- `GET /api/v1/audit-logs?search=&page=1&page_size=50`

### Storefront provisioning example

```bash
curl -X POST https://vpn.example.com/api/v1/keys \
  -H "X-API-Key: awgk_YOUR_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "buyer@example.com",
    "order_id": "ORD-2026-0042",
    "plan_id": 1,
    "download_limit_mbps": 50,
    "upload_limit_mbps": 50
  }'
```

## Project layout

```text
src/
  main.cpp         Server bootstrap, Crow setup, signal handling
  config.cpp/.hpp  Environment variable configuration loader
  crypto.cpp/.hpp  libsodium Curve25519, Argon2id, CSPRNG, and jwt-cpp
  database.cpp/.hpp SQLite WAL schema, indexes, migrations, and paginated queries
  amneziawg.cpp/.hpp AmneziaWG 2.0 config generation, live peer sync, Linux tc shaping, enforcer
  security.cpp/.hpp Per-IP tiered rate limiter, security headers, 5-digit SVG captcha, 2FA store
  smtp.cpp/.hpp    OpenSSL SMTP client (STARTTLS, SSL/TLS, AUTH LOGIN)
  updater.cpp/.hpp Upstream AmneziaWG version check and atomic update runner
  api.cpp/.hpp     REST API and static file routes
web/
  index.html       Administrator console
  portal.html      Customer key redemption page
  style.css        Marrow:VPN design tokens and responsive layout
  app.js           Frontend state, pagination, bandwidth modal, captcha, and 2FA client
  marrow-logo.svg  Marrow brand mark
scripts/
  entrypoint.sh    Container startup script
  update_amneziawg.sh Atomic upstream compiler and rollback script
```
