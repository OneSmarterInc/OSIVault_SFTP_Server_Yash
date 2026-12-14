# OSIVault.SFTP — Zero-Trust Multi-Organization SFTP & MFT Server

**Carrier-grade, self-hosted Managed File Transfer (MFT), multi-organization SFTP gateway, zero-trust encrypted storage core, and scheduled batch dispatch engine.**

---

## Core Architecture & Enterprise Capabilities

| Layer | Implementation Details |
| :--- | :--- |
| **In-Transit Security** | AsyncSSH SSH2 transport (`osi_sftp/core/server.py`) with Ed25519 host keys, OpenSSH `statvfs@openssh.com` & `posix-rename@openssh.com` extensions, and `backlog=2048` burst support. |
| **At-Rest Zero-Trust Vault** | Per-upload on-the-fly **AES-256-GCM** encryption (`osi_sftp/security/crypto.py`): `OSIVAULT` v1 (`<= 4 MB`) and chunked streaming v2 (`> 4 MB`) with HKDF-derived scope keys and O(1) random-access seek decryption. Physical vault files store zero plaintext. |
| **3-Tier Multi-Organization IAM** | Strict hierarchical tenancy: **Platform Super Admin** -> **Organizations** (isolated vault keys, storage quota, plan tier, max users/connections, custom domains) -> **Org Clients & Groups** (`org_slug/username` or `username@org_slug` namespace isolation). |
| **Database Engine (Dual Backend)** | Primary **PostgreSQL 18** (`osi_sftp/database/pg_adapter.py` over `psycopg` v3, `BIGINT`/`BIGSERIAL`, connection pooling, serialized audit locks) with full **SQLite WAL** compatibility for standalone/embedded deployments and `scripts/migrate_sqlite_to_postgres.py`. |
| **Automated & Scheduled MFT** | Event-driven upload triggers (`COPY`, `MOVE`, Superuser-approved `CROSS_ORG_TRANSFER`) plus a zero-dependency **Cron & Interval Scheduler** (`osi_sftp/core/scheduler.py`) with rate-controlled parallel workers (`FANOUT_TO_USERS`, `FANOUT_TO_GROUP`) tested up to 2,000+ clients per organization. |
| **Access Control & Hardening** | Dual authentication (Ed25519/RSA SSH public keys & PBKDF2 600k + RFC 6238 TOTP MFA with replay defense), NAT-safe account + IP brute-force throttling, Org & User CIDR IP whitelists, longest-prefix Group/User Folder ACLs (`list`, `read`, `write`, `delete`, `mkdir`, `rename`), strict `VFSJail` chroot, symlink blocking, live session killswitch, and SSRF-safe HMAC-SHA256 webhooks. |
| **Audit & Disaster Recovery** | Cryptographic tamper-evident SHA-256 hash-chained `audit_logs`, formula-injection-safe CSV export, online snapshot backups, and `.tar.gz` encrypted disaster recovery with SHA-256 `manifest.json` verification. |
| **React 18 Web Consoles** | Built-in responsive web consoles: Platform Super Admin (`/admin`), Organization Admin Console (`/org/{slug}/admin`), Client Vault Explorer (`/client/portal`), Password/Download-Capped External Share Links (`/s/{token}`), and External Encrypted Upload Inboxes (`/inbox/{token}`). |

---

## Verified Benchmarks

Verified across our automated integration and scale test suites (`tests/`):
- **PostgreSQL 18 Multi-Org Scale (`tests/test_postgres_1000_orgs_2000_clients.py`)**: 1,000 Organizations and 2,001,000 Users (`1,000 x 2,000` clients) with sub-15ms identity lookups, 1-in-2M user search in `15.9ms`, and **2,000-client scheduled encrypted fan-out in ~2.06 seconds (0 errors)**.
- **Lifecycle & Security QA (`tests/test_enterprise_e2e_250.py`, `tests/test_qa_filescom_adversarial.py`, `tests/test_prelaunch_deep_qa.py`)**: 280+ edge-case cryptographic, SFTP RFC, quota, ACL metadata isolation, IDOR, traversal, MITM, and audit chain tamper checks.

---

## Quick Start

### 1. Install Dependencies
```bash
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure Database & Settings
Copy the sanitized config template and configure your database connection:
```bash
cp config.example.json config.json
```
Or configure via environment variables (takes precedence over `config.json`):
```bash
export OSI_DATABASE_URL="postgresql://postgres:YOUR_PASSWORD@localhost:5432/SFTP_SERVER_DB"
export OSI_DEFAULT_ADMIN_PASSWORD="StrongAdminPassword#2026"
```

### 3. Migrate Existing SQLite Data to PostgreSQL (Optional)
If upgrading from an existing `./storage/vault_master.db`:
```bash
python scripts/migrate_sqlite_to_postgres.py
```

### 4. Launch Server
```bash
python run_server.py
```

Default service endpoints:
- **SFTP Daemon:** `sftp://0.0.0.0:2222`
- **Platform Super Admin:** `http://localhost:8081/login`
- **Organization Admin Portal:** `http://localhost:8081/org/login`
- **Client Web Explorer:** `http://localhost:8081/client/login`
- **Health Check:** `http://localhost:8081/healthz`

> **Security Note:** Change default Super Admin credentials immediately via `python manage_vault.py reset-admin-password` and keep `config.json`, `storage/keys/`, and `.env` out of version control.

---

## Environment Variables Reference

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `OSI_HOST` | `0.0.0.0` | Bind host for SFTP and FastAPI web server |
| `OSI_SFTP_PORT` | `2222` | SSH/SFTP listener port |
| `OSI_WEB_PORT` | `8081` | Web UI & REST API listener port |
| `OSI_DATABASE_URL` | *(from `config.json`)* | PostgreSQL DSN (`postgresql://...`); overrides SQLite when set |
| `OSI_DB_PATH` | `./storage/vault_master.db` | Explicit SQLite database file path when not using PostgreSQL |
| `OSI_PG_SCHEMA` | `public` | PostgreSQL schema name |
| `OSI_DB_POOL_SIZE` | `64` | PostgreSQL connection pool size |
| `OSI_STORAGE_DIR` | `./storage` | Root directory for `vault/` and `keys/` |
| `OSI_STORAGE_BACKEND` | `local` | Pluggable storage backend (`local` or `s3`) |
| `OSI_SFTP_BACKLOG` | `2048` | TCP SYN accept backlog for concurrent SFTP connection bursts |
| `OSI_THREAD_WORKERS` | `64` | Worker thread pool size for auth and streaming crypto |
| `OSI_UPLOAD_RAM_SPOOL_BYTES` | `2097152` | Per-upload RAM spool threshold before spilling to temp disk |
| `OSI_AUDIT_HMAC_KEY` | `""` | Optional HMAC secret key for audit ledger hash chaining |
| `OSI_WEBHOOK_SECRET` | `osi_vault_secret` | Signing key for `X-OSI-Signature` webhook payloads |
| `OSI_TRUSTED_PROXIES` | `127.0.0.1,::1` | Trusted proxy IPs for forwarded client IP resolution |

---

## CLI & Administration (`manage_vault.py` & `scripts/`)

```bash
# Production preflight check & audit chain verification
python manage_vault.py preflight
python manage_vault.py verify-audit

# Super Admin & Superuser (Max 3 with TOTP MFA) management
python manage_vault.py reset-admin-password
python manage_vault.py create-superuser
python manage_vault.py list-superusers

# Zero-trust RAM decryption viewer & vault inspection
python manage_vault.py list-files
python manage_vault.py view-files

# Disaster recovery backup (.tar.gz + SHA-256 manifest) & restore
python manage_vault.py backup --dest ./backups
python manage_vault.py restore ./backups/osivault_backup_YYYYMMDD_HHMMSS.tar.gz

# Standalone helper utilities
python scripts/create_superuser.py
python scripts/create_client.py
python scripts/migrate_sqlite_to_postgres.py
```

---

## Production Deployment

### Docker Compose
```bash
docker compose up -d --build
docker compose ps
```

### Linux VPS / AWS EC2
Deployment templates are provided in `deploy/`:
- `deploy/deploy_aws.sh` — Automated Linux provisioning, virtualenv setup, systemd, firewall, and logrotate
- `deploy/osi-sftp.service` — Systemd service unit
- `deploy/nginx.conf` — TCP SFTP stream proxy (`2222`) + HTTPS reverse proxy (`443` -> `8081`) with `50G` body size limit
- `deploy/osi-sftp.logrotate` — Daily compressed log rotation

---

## Running Automated Tests

```bash
# Core enterprise QA & security suite (280+ checks)
python -u tests/test_enterprise_e2e_250.py

# Multi-org lifecycle & 2,000-client scheduled batch dispatch
python -u tests/test_lifecycle_2000_clients_integration.py

# Adversarial Files.com parity, ACL, IDOR & Org Admin console tests
python -u tests/test_qa_filescom_adversarial.py

# Pre-launch security, TOTP replay & SSH key authentication suite
python -u tests/test_prelaunch_deep_qa.py

# Multi-org isolation & share-link E2E
python -u tests/test_filescom_multi_org_e2e.py

# 4,000-org / 10,500-user scale & custom domain benchmark
python -u tests/test_scale_4000_orgs_benchmark.py

# Live PostgreSQL 18 scale suite (1,000 Orgs x 2,000 Clients = 2,001,000 Users)
python -u tests/test_postgres_1000_orgs_2000_clients.py

# Disaster recovery backup & tamper verification
python -u tests/legacy/test_backup_restore.py
```

---

## Repository Structure

```text
SFTP_SERVER/
├── osi_sftp/
│   ├── cli/                        # CLI entrypoints & disaster recovery wizards
│   │   ├── __init__.py
│   │   ├── __main__.py
│   │   └── commands.py
│   ├── core/                       # SSH/SFTP daemon, automations, scheduler & IAM routing
│   │   ├── automations.py          # Event-driven validation gates & cross-org routing
│   │   ├── identity.py             # Multi-org identity resolver & ACL evaluator
│   │   ├── key_manager.py          # Ed25519 SSH host key manager
│   │   ├── plans.py                # Commercial SaaS plan presets & expiry validation
│   │   ├── scheduler.py            # Zero-dependency cron/interval scheduler & batch fan-out
│   │   ├── server.py               # AsyncSSH daemon, MFA auth & rate limiting
│   │   ├── sftp_handler.py         # Virtual chroot SFTP subsystem & streaming AEAD hooks
│   │   └── webhooks.py             # SSRF-safe signed webhook dispatcher
│   ├── database/                   # Dual-backend persistence (PostgreSQL 18 + SQLite WAL)
│   │   ├── db_manager.py           # Pool manager, tenants, sessions & hash-chained audit logs
│   │   ├── org_store.py            # Multi-org IAM, groups, ACLs, schedules, jobs & workspaces
│   │   ├── pg_adapter.py           # psycopg v3 query translator, _FlexRow & COPY helper
│   │   └── share_store.py          # External share links store
│   ├── security/                   # Cryptography & jail enforcement
│   │   ├── auth.py                 # PBKDF2 hashing, TOTP MFA, SSH key parser & CIDR validation
│   │   ├── crypto.py               # AES-256-GCM AEAD v1/v2 streaming encryption & HKDF keys
│   │   ├── rate_limiter.py         # Account & IP brute-force lockouts
│   │   ├── vfs.py                  # Virtual path sanitizer & quota enforcement
│   │   └── viewer.py               # Ephemeral RAM file viewer with 0x00 zero-wipe
│   ├── storage/                    # Pluggable vault storage drivers
│   │   ├── base.py
│   │   ├── local.py
│   │   └── s3.py
│   └── web/                        # FastAPI web gateway & React 18 UI templates
│       ├── app.py                  # Core web routes (/admin, /client, /downloads, /healthz)
│       ├── org_routes.py           # Organization Admin & Inbox routes (/org/{slug}/admin)
│       ├── share_routes.py         # Public external share links (/s/{token})
│       └── templates/              # Responsive dark/light React 18 UI consoles
├── deploy/                         # Production scripts, systemd unit, nginx & logrotate
├── scripts/                        # DB migration & account provisioning scripts
├── tests/                          # Unit, adversarial, lifecycle & PostgreSQL scale suites
│   └── legacy/                     # Standalone legacy verification scripts
├── config.example.json             # Sanitized server configuration template
├── docker-compose.yml              # Container orchestration config
├── Dockerfile                      # Production Python container definition
├── manage_vault.py                 # Main administrative CLI entrypoint
├── requirements.txt                # Pinned Python dependencies
├── run_server.py                   # Combined SFTP + Web + Scheduler server launcher
└── README.md                       # Documentation
```
