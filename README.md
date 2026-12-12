# DBC - Database Creator

**DBC** (Database Creator) is a lightweight, cross-platform MySQL (MariaDB) database manager designed for developers, system administrators, and microservice architectures.

DBC runs isolated databases without requiring a central MySQL daemon installation and is available in two synchronized distributions:
- **☕ Java Edition (`DBC.jar`)**: Bundled with embedded MariaDB engine binaries. Requires **Java 17+**.
- **🐍 Python Edition (`DBC.pyz`)**: Universal single-file cross-platform ZipApp. Requires **Python 3.10+**.

---

## 🌟 Why DBC?

Setting up isolated databases for multiple applications or microservices typically requires installing a heavy MySQL server, managing system services, creating users manually, and writing bash scripts for backups.

**DBC solves all of this:**
- **Zero Complex Setup:** Run isolated databases out of the box on **Windows, Linux (x86_64 & ARM64), and macOS**.
- **Process Isolation:** Each database runs as an independent, isolated process on its own port. If one instance encounters issues, other databases remain unaffected.
- **Self-Healing Watchdog:** An internal watchdog monitors database responsiveness every 30 seconds and automatically recovers failed processes.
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
ip = "127.0.0.1"
port = 3306
username = "root"
password = "strong_password"
auto-start = false
auto-backup = false
backup-interval = 24 # in hours
max-local-backups = 7 # local file retention limit (0 = keep all local backups)
```

---

## 🚀 Interactive Commands

Control running databases via the built-in CLI shell:
- `create [name]` — Interactively create a new database (prompts for IP, port, username, confirmed password, auto-start/backup) and add it to `config.toml`.
- `delete <name> [--force]` — Stop and remove a database from `config.toml`, moving its data to `trash/` for 7 days (auto-deleted after 7 days) or permanently deleting immediately with `--force` (`-f`).
- `enable [name1,name2]` — Start one or multiple databases (separated by commas).
- `disable [name1,name2]` — Stop one or multiple databases.
- `reload [name1,name2]` — Reload configuration and apply changes. If no names provided, applies to all databases.
- `backup [name1,name2]` — Run a manual backup. Double-tap `backup` within 5 seconds to back up all active databases.
- `status` — Show the real-time status, port, and auto-backup state of all databases.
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