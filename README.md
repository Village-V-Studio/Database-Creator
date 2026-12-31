# DBC - Database Creator

**DBC** (Database Creator) is a lightweight, cross-platform multi-engine database manager (**MariaDB / MySQL**, **PostgreSQL**, **Redis**, and **Valkey**) designed for developers, system administrators, and microservice architectures.

DBC runs isolated database instances without requiring a central daemon installation and is available in two synchronized distributions:
- **☕ Java Edition (`DBC.jar`)**: Bundled with embedded MariaDB engine binaries and automatic portable PostgreSQL 17 / Redis & system Valkey support. Requires **Java 17+**.
- **🐍 Python Edition (`DBC.pyz`)**: Universal single-file cross-platform ZipApp. Requires **Python 3.10+**.

---

## 🌟 Why DBC?

Setting up isolated databases for multiple applications or microservices typically requires installing heavy database servers, managing system services, creating users manually, and writing bash scripts for backups.

**DBC solves all of this:**
- **Multi-Engine Per Database:** Pick `engine = "mariadb" | "postgresql" | "redis" | "valkey"` individually for each `[database.<name>]` entry (defaults to `"mariadb"` when omitted for full backward compatibility).
- **Zero Complex Setup:** Run isolated databases out of the box on **Windows, Linux (x86_64 & ARM64), and macOS**.
- **Process Isolation:** Each database runs as an independent, isolated process on its own port. If one instance encounters issues, other databases remain unaffected.
- **Self-Healing Watchdog:** An internal watchdog monitors database responsiveness every 30 seconds and automatically recovers failed processes.
- **Built-in TLS 1.3 & mTLS:** Optional per-database TLS 1.3 encryption and mutual TLS (`REQUIRE X509`) with an auto-managed shared Root CA (`certs/ca.pem`), ready-to-use PKCS#8 client certificates, and automatic SAN updates (uses the system `openssl` CLI, zero native Python dependencies).
- **Encrypted Multi-Cloud Backups:** Automated and manual logical backups with **AES-256 ZIP encryption**. Supports local retention, Google Drive (via `rclone`), and remote servers via SFTP (built-in JSch in Java; `paramiko`, OpenSSH `sftp`, or `rclone` in Python).
- **Single TOML Config:** Everything is controlled from a single `config.toml` file with automatic `0600`/ACL security permissions.

---

## ⚙️ Configuration (`config.toml`)

When launched for the first time, DBC generates a secure `config.toml` with restricted file permissions:

```toml
time-zone = "local" # App and database timezone ("local", "UTC", or IANA e.g. "Europe/Kyiv")
log-level = "warn" # Log verbosity: debug, info, warn, error
logs = true # Daily session logging to logs/latest.log
backup-type = "local" # Options: local, google-drive, server
password = "super_secure_password" # AES-256 archive encryption password

[google-drive]
rclone-path = "rclone" # Path to rclone executable
drive-token = "token"
client-id = "id"
client-secret = "secret"
drive-folder = "DBC_Backups/"

[server]
ip = "192.168.1.10"
port = 22
username = "admin"
password = "server_password"
remote-folder = "/backups"

[database.example]
engine = "mariadb" # Options: "mariadb" (default, alias "mysql"), "postgresql" (aliases "postgres", "pgsql"), "redis", "valkey"
ip = "127.0.0.1"
port = 3306 # Defaults to 3306 (MariaDB), 5432 (PostgreSQL), 6379 (Redis/Valkey)
username = "root" # Defaults to "root" (MariaDB), "postgres" (PostgreSQL), "default" (Redis/Valkey)
password = "strong_password"
auto-start = false
auto-backup = false
backup-interval = 24 # in hours
max-local-backups = 7 # local file retention limit (0 = keep all local backups)
allowed-hosts = "" # Optional comma-separated MariaDB/PostgreSQL client hosts (e.g. "10.0.0.1,192.168.1.%"); empty = "%" for non-loopback ip, local-only for loopback
ssl = false # Enable TLS encryption for this database
tls-version = "TLSv1.3" # Supports "TLSv1.3" or "TLSv1.2,TLSv1.3"
require-secure-transport = true # Reject plaintext TCP when ssl = true
require-x509 = false # mTLS: REQUIRE X509 (MariaDB), clientcert=verify-ca (PostgreSQL), or tls-auth-clients yes (Redis/Valkey)
ssl-san = "" # Extra SANs, e.g. "IP:203.0.113.10,DNS:db.example.com"
ssl-ca = "" # Optional custom CA PEM path (empty = auto certs/ca.pem)
ssl-cert = "" # Optional custom server cert PEM path
ssl-key = "" # Optional custom server key PEM path
```

### 🐘 PostgreSQL Support
Each `[database.<name>]` can independently use `engine = "postgresql"` (aliases `"postgres"`, `"pgsql"`):
- **Binaries:** Automatically links a system-installed PostgreSQL (`postgres`, `initdb`, `pg_ctl`, plus `pg_dump` when available), optionally installs via package manager (`DBC_AUTO_INSTALL_POSTGRES=1`), or downloads and SHA-256-verifies portable **PostgreSQL 17.12** (Linux glibc/musl x64 & ARM64, macOS Intel & Apple Silicon, Windows x64) into `postgres_binaries/` and caches it in `~/.dbc/postgres_binaries`.
- **Authentication & Security:** `initdb` runs locally with UTF-8 encoding and no temporary `--pwfile`; roles, SCRAM-SHA-256 passwords, database ownership, and stale username revocation run offline via `postgres --single -j` over `stdin`. On-disk `postgresql.conf` and `pg_hba.conf` (`0600`) contain zero credentials.
- **TLS 1.3 & mTLS:** Enabled out of the box on Linux, macOS, and Windows with `hostnossl ... reject` when `require-secure-transport = true` and `clientcert=verify-ca` when `require-x509 = true`.
- **Backups:** Uses `pg_dump` (`.sql` logical backup) when a system PostgreSQL client is installed, or streams a native PostgreSQL `BASE_BACKUP` (`.tar` full cluster backup) into the standard **AES-256 encrypted `.zip`** format with local rotation and Google Drive / SFTP uploads.

### ⚡ Redis / Valkey Support
Each `[database.<name>]` can independently use `engine = "redis"` or `engine = "valkey"`:
- **Authentication:** Credentials (ACL users on Redis/Valkey 6+ with `user default off` for dedicated usernames, or `requirepass` on Redis 5.x) are supplied **in-memory via `stdin` (`redis-server -`)** at startup so `databases/<name>/redis.conf` on disk never stores plaintext passwords or password hashes.
- **Backups:** Running `backup` triggers an authenticated RESP `SAVE` snapshot and archives `dump.rdb` into the standard **AES-256 encrypted `.zip`** format with local rotation and Google Drive / SFTP uploads.
- **TLS 1.3 & mTLS:** Works out of the box on **Linux & macOS** (both portable Redis 6.2 and system Valkey/Redis). On **Windows**, the portable Redis 5.0 binary is built without TLS, so `ssl = true` requires a TLS-capable Redis 6+ or Valkey binary.
- **Safety:** DBC refuses to start an engine over an existing data directory from another engine (protecting MariaDB, PostgreSQL, and Redis/Valkey data directories from accidental mixing).

### 🔐 TLS 1.3 & Mutual TLS (mTLS) Certificate Layout
When `ssl = true` with empty custom PEM paths, DBC automatically creates and manages certificates with strict `0700`/`0600` (or Windows ACL) permissions using the `openssl` CLI:
- `certs/ca.pem` & `certs/ca-key.pem` — Shared Root CA (ECDSA P-384, SHA-384, 10 years) reused across all TLS databases.
- `certs/client/client-cert.pem` & `certs/client/client-key.pem` — Shared mTLS client certificate (unencrypted PKCS#8 PEM, directly compatible with Java/JDBC, Python, and Node.js clients).
- `databases/<name>/certs/server-cert.pem` & `server-key.pem` — Per-database server certificate (825 days) with SANs for `localhost`, `127.0.0.1`, `::1`, configured `ip`, and extra `ssl-san`. Automatically regenerated if `ip` or `ssl-san` changes.

> **Note:** For strict mTLS (`require-x509 = true`), use a dedicated non-root database `username` (DBC keeps local `root` operable without X509 for internal backups and maintenance). Custom PEM files can also be supplied via `ssl-ca`, `ssl-cert`, and `ssl-key`.

---

## 🚀 Interactive Commands

Control running databases via the built-in CLI shell:
- `create [name] [--engine <mariadb|postgresql|redis|valkey>]` — Interactively create a new database (prompts for engine, IP, port, username, confirmed password, auto-start/backup, optional TLS 1.3 & mTLS) and add it to `config.toml`.
- `delete <name> [--force]` — Stop and remove a database from `config.toml`, moving its data to `trash/` for 7 days (auto-deleted after 7 days) or permanently deleting immediately with `--force` (`-f`).
- `tls <name|all> <status|init|rotate> [--client] [--per-db-client]` — Inspect TLS/mTLS status and cert expiry/SANs (`status`), generate certs and enable `ssl = true` (`init`), or rotate leaf server certificates while keeping the shared Root CA intact (`rotate`; add `--client` to rotate the shared client cert or `--per-db-client` to issue a dedicated per-DB client cert).
- `enable [name1,name2]` — Start one or multiple databases (separated by commas).
- `disable [name1,name2]` — Stop one or multiple databases.
- `reload [name1,name2]` — Reload configuration and apply changes. If no names provided, applies to all databases.
- `backup [name1,name2]` — Run a manual backup. Double-tap `backup` within 5 seconds to back up all active databases.
- `status` — Show the real-time status, port, auto-backup, and TLS state of all databases.
- `stop` — Safely stop all databases and exit (requires double-tap confirmation).
- `help` — Show available commands.

---

## 🛠️ Build and Run

> 💡 You don't need to build from source! Ready-to-run executables are automatically compiled for all platforms and available for download on the **[Releases](https://github.com/Village-V-Studio/Database-Creator/releases)** page.

### 1. Java (`DBC.jar`)
Requires JDK 17+ and Maven:
```bash
# Build from source
cd java
mvn clean package -Drevision=$(cat ../VERSION)

# Run
java -jar target/DBC.jar
```

### 2. Python (`DBC.pyz`)
Requires Python 3.10+:
```bash
# Build single-file executable archive
cd python
python build_pyz.py

# Run
python DBC.pyz
```

---

## 📄 License
This project is licensed under the terms of the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).