import os
import stat
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict


@dataclass
class GoogleDriveConfig:
    rclone_path: str = "rclone"
    drive_token: str = ""
    client_id: str = ""
    client_secret: str = ""
    drive_folder: str = "DBC_Backups/"


@dataclass
class ServerConfig:
    ip: str = ""
    port: int = 22
    username: str = ""
    password: str = ""
    remote_folder: str = "/backups"


@dataclass
class DatabaseConfig:
    ip: str = "127.0.0.1"
    port: int = 3000
    username: str = "root"
    password: str = "password"
    auto_start: bool = False
    auto_backup: bool = False
    backup_interval: int = 24
    max_local_backups: int = 7


@dataclass
class AppConfig:
    time_zone: str = "UTC"
    log_level: str = "warn"
    logs: bool = True
    backup_type: str = "local"
    password: str = ""
    google_drive: GoogleDriveConfig = field(default_factory=GoogleDriveConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    databases: Dict[str, DatabaseConfig] = field(default_factory=dict)


DEFAULT_TOML = """time-zone = "UTC"
log-level = "warn"
logs = true
backup-type = "local"
password = ""

[server]
ip = ""
port = 22
username = ""
password = ""
remote-folder = "/backups"

[google-drive]
rclone-path = "rclone"
drive-token = ""
client-id = ""
client-secret = ""
drive-folder = "DBC_Backups/"

[database.example]
ip = "127.0.0.1"
port = 3000
username = "root"
password = "password"
auto-start = false
auto-backup = false
backup-interval = 24
max-local-backups = 7
"""


class ConfigManager:
    CONFIG_FILE_NAME = "config.toml"

    def __init__(self):
        self.current_config: AppConfig | None = None

    def load_config(self) -> bool:
        config_file = Path(self.CONFIG_FILE_NAME)
        if not config_file.exists():
            self._create_default_config(config_file)
        if config_file.exists():
            self._secure_file(config_file)

        try:
            raw = tomllib.loads(config_file.read_text(encoding="utf-8"))
            gd_raw = raw.get("google-drive", {})
            if not isinstance(gd_raw, dict):
                gd_raw = {}
            srv_raw = raw.get("server", {})
            if not isinstance(srv_raw, dict):
                srv_raw = {}
            dbs_raw = raw.get("database", {})
            if not isinstance(dbs_raw, dict):
                dbs_raw = {}

            gd = GoogleDriveConfig(
                rclone_path=str(gd_raw.get("rclone-path", "rclone")).strip() or "rclone",
                drive_token=str(gd_raw.get("drive-token", "")),
                client_id=str(gd_raw.get("client-id", "")),
                client_secret=str(gd_raw.get("client-secret", "")),
                drive_folder=str(gd_raw.get("drive-folder", "DBC_Backups/")) or "DBC_Backups/",
            )
            srv_port = int(srv_raw.get("port", 22))
            if not (1 <= srv_port <= 65535):
                srv_port = 22
            srv = ServerConfig(
                ip=str(srv_raw.get("ip", "")).strip(),
                port=srv_port,
                username=str(srv_raw.get("username", "")).strip(),
                password=str(srv_raw.get("password", "")),
                remote_folder=str(srv_raw.get("remote-folder", "/backups")) or "/backups",
            )
            databases: Dict[str, DatabaseConfig] = {}
            for db_name, db_val in dbs_raw.items():
                if isinstance(db_val, dict):
                    db_port = int(db_val.get("port", 3000))
                    if not (1 <= db_port <= 65535):
                        db_port = 3000
                    db_interval = max(1, int(db_val.get("backup-interval", 24)))
                    databases[db_name] = DatabaseConfig(
                        ip=str(db_val.get("ip", "127.0.0.1")).strip() or "127.0.0.1",
                        port=db_port,
                        username=str(db_val.get("username", "root")).strip() or "root",
                        password=str(db_val.get("password", "password")),
                        auto_start=bool(db_val.get("auto-start", False)),
                        auto_backup=bool(db_val.get("auto-backup", False)),
                        backup_interval=db_interval,
                        max_local_backups=int(db_val.get("max-local-backups", 7)),
                    )

            self.current_config = AppConfig(
                time_zone=str(raw.get("time-zone", "UTC")).strip() or "UTC",
                log_level=str(raw.get("log-level", "warn")).strip() or "warn",
                logs=bool(raw.get("logs", True)),
                backup_type=str(raw.get("backup-type", "local")).strip() or "local",
                password=str(raw.get("password", "")),
                google_drive=gd,
                server=srv,
                databases=databases,
            )
            print("Configuration loaded successfully.")
            return True
        except Exception as e:
            print(f"Failed to load configuration file: {e}", file=sys.stderr)
            if self.current_config is None:
                print("Critical error during initial startup. Shutting down.", file=sys.stderr)
                sys.exit(1)
            else:
                print("Keeping the previous configuration.", file=sys.stderr)
            return False

    def get_config(self) -> AppConfig:
        assert self.current_config is not None
        return self.current_config

    def _create_default_config(self, config_file: Path) -> None:
        try:
            config_file.write_text(DEFAULT_TOML, encoding="utf-8")
            print(f"Generated default configuration file: {self.CONFIG_FILE_NAME}")
        except Exception as e:
            print(f"Failed to generate default configuration: {e}", file=sys.stderr)

    def _secure_file(self, file_path: Path) -> None:
        try:
            if os.name != "nt":
                os.chmod(file_path, stat.S_IRUSR | stat.S_IWUSR)
            else:
                username = os.environ.get("USERNAME", "")
                if username:
                    subprocess.run(
                        ["icacls", str(file_path), "/inheritance:r", "/grant:r", f"{username}:(R,W)"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
        except Exception:
            print(f"Warning: Failed to set strict file permissions for {file_path.name}", file=sys.stderr)
