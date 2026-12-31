import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib  # pyright: ignore[reportMissingImports]

from dbc.core.security import secure_path

SUPPORTED_ENGINES = ("mariadb", "postgresql", "redis", "valkey")


def normalize_engine(raw: str | None) -> str:
    if raw is None:
        return "mariadb"
    norm = str(raw).strip().lower()
    if not norm:
        return "mariadb"
    if norm == "mysql":
        return "mariadb"
    if norm in ("postgres", "pgsql"):
        return "postgresql"
    if norm in SUPPORTED_ENGINES:
        return norm
    raise ValueError(
        f"Unsupported database engine {raw!r}. Supported: {', '.join(SUPPORTED_ENGINES)}"
    )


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


@dataclass(init=False)
class DatabaseConfig:
    engine: str
    ip: str
    port: int
    username: str
    password: str
    auto_start: bool
    auto_backup: bool
    backup_interval: int
    max_local_backups: int
    allowed_hosts: str
    ssl: bool
    tls_version: str
    require_secure_transport: bool
    require_x509: bool
    ssl_san: str
    ssl_ca: str
    ssl_cert: str
    ssl_key: str

    def __init__(
        self,
        engine: str = "mariadb",
        ip: str = "127.0.0.1",
        port: int | None = None,
        username: str | None = None,
        password: str = "password",
        auto_start: bool = False,
        auto_backup: bool = False,
        backup_interval: int = 24,
        max_local_backups: int = 7,
        allowed_hosts: str = "",
        ssl: bool = False,
        tls_version: str = "TLSv1.3",
        require_secure_transport: bool = True,
        require_x509: bool = False,
        ssl_san: str = "",
        ssl_ca: str = "",
        ssl_cert: str = "",
        ssl_key: str = "",
    ) -> None:
        raw_eng = engine.strip().lower() if isinstance(engine, str) else ""
        is_redis = raw_eng in ("redis", "valkey")
        is_pg = raw_eng in ("postgresql", "postgres", "pgsql")
        default_port = 6379 if is_redis else (5432 if is_pg else 3306)
        default_user = "default" if is_redis else ("postgres" if is_pg else "root")
        self.engine = engine
        self.ip = ip
        self.port = default_port if port is None else port
        self.username = (
            default_user
            if (username is None or not str(username).strip())
            else username
        )
        self.password = password
        self.auto_start = auto_start
        self.auto_backup = auto_backup
        self.backup_interval = backup_interval
        self.max_local_backups = max_local_backups
        self.allowed_hosts = allowed_hosts
        self.ssl = ssl
        self.tls_version = tls_version
        self.require_secure_transport = require_secure_transport
        self.require_x509 = require_x509
        self.ssl_san = ssl_san
        self.ssl_ca = ssl_ca
        self.ssl_cert = ssl_cert
        self.ssl_key = ssl_key

    def is_redis_family(self) -> bool:
        return normalize_engine(self.engine) in ("redis", "valkey")

    def is_postgres(self) -> bool:
        return normalize_engine(self.engine) == "postgresql"

    def is_mariadb(self) -> bool:
        return normalize_engine(self.engine) == "mariadb"

    def display_engine(self) -> str:
        norm = normalize_engine(self.engine)
        if norm == "redis":
            return "Redis"
        if norm == "valkey":
            return "Valkey"
        if norm == "postgresql":
            return "PostgreSQL"
        return "MariaDB"

    def copy(self) -> "DatabaseConfig":
        return DatabaseConfig(
            engine=self.engine,
            ip=self.ip,
            port=self.port,
            username=self.username,
            password=self.password,
            auto_start=self.auto_start,
            auto_backup=self.auto_backup,
            backup_interval=self.backup_interval,
            max_local_backups=self.max_local_backups,
            allowed_hosts=self.allowed_hosts,
            ssl=self.ssl,
            tls_version=self.tls_version,
            require_secure_transport=self.require_secure_transport,
            require_x509=self.require_x509,
            ssl_san=self.ssl_san,
            ssl_ca=self.ssl_ca,
            ssl_cert=self.ssl_cert,
            ssl_key=self.ssl_key,
        )


@dataclass
class AppConfig:
    time_zone: str = "local"
    log_level: str = "warn"
    logs: bool = True
    backup_type: str = "local"
    password: str = ""
    google_drive: GoogleDriveConfig = field(default_factory=GoogleDriveConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    databases: Dict[str, DatabaseConfig] = field(default_factory=dict)


DEFAULT_TOML = """time-zone = "local"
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
engine = "mariadb"
ip = "127.0.0.1"
port = 3306
username = "root"
password = "password"
auto-start = false
auto-backup = false
backup-interval = 24
max-local-backups = 7
allowed-hosts = ""
ssl = false
tls-version = "TLSv1.3"
require-secure-transport = true
require-x509 = false
ssl-san = ""
ssl-ca = ""
ssl-cert = ""
ssl-key = ""
"""


def _parse_bool(val, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, int):
        return bool(val)
    if isinstance(val, str):
        norm = val.strip().lower()
        if norm in ("true", "1", "yes"):
            return True
        if norm in ("false", "0", "no", ""):
            return False
    raise ValueError(f"Invalid boolean value: {val!r}")


def _escape_toml_basic_string(value: str) -> str:
    out: list[str] = []
    for ch in value:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\u{ord(ch):04X}")
        else:
            out.append(ch)
    return "".join(out)


def format_database_toml(name: str, db: DatabaseConfig) -> str:
    engine = normalize_engine(db.engine)
    return (
        f"[database.{name}]\n"
        f'engine = "{_escape_toml_basic_string(engine)}"\n'
        f'ip = "{_escape_toml_basic_string(db.ip)}"\n'
        f"port = {db.port}\n"
        f'username = "{_escape_toml_basic_string(db.username)}"\n'
        f'password = "{_escape_toml_basic_string(db.password)}"\n'
        f"auto-start = {'true' if db.auto_start else 'false'}\n"
        f"auto-backup = {'true' if db.auto_backup else 'false'}\n"
        f"backup-interval = {max(1, db.backup_interval)}\n"
        f"max-local-backups = {db.max_local_backups}\n"
        f'allowed-hosts = "{_escape_toml_basic_string(db.allowed_hosts)}"\n'
        f"ssl = {'true' if db.ssl else 'false'}\n"
        f'tls-version = "{_escape_toml_basic_string(db.tls_version or "TLSv1.3")}"\n'
        f"require-secure-transport = {'true' if db.require_secure_transport else 'false'}\n"
        f"require-x509 = {'true' if db.require_x509 else 'false'}\n"
        f'ssl-san = "{_escape_toml_basic_string(db.ssl_san)}"\n'
        f'ssl-ca = "{_escape_toml_basic_string(db.ssl_ca)}"\n'
        f'ssl-cert = "{_escape_toml_basic_string(db.ssl_cert)}"\n'
        f'ssl-key = "{_escape_toml_basic_string(db.ssl_key)}"\n'
    )


def format_database_archive_toml(name: str, db: DatabaseConfig) -> str:
    engine = normalize_engine(db.engine)
    return (
        "# Password omitted for security\n"
        f"[database.{name}]\n"
        f'engine = "{_escape_toml_basic_string(engine)}"\n'
        f'ip = "{_escape_toml_basic_string(db.ip)}"\n'
        f"port = {db.port}\n"
        f'username = "{_escape_toml_basic_string(db.username)}"\n'
        'password = ""\n'
        f"auto-start = {'true' if db.auto_start else 'false'}\n"
        f"auto-backup = {'true' if db.auto_backup else 'false'}\n"
        f"backup-interval = {max(1, db.backup_interval)}\n"
        f"max-local-backups = {db.max_local_backups}\n"
        f'allowed-hosts = "{_escape_toml_basic_string(db.allowed_hosts)}"\n'
        f"ssl = {'true' if db.ssl else 'false'}\n"
        f'tls-version = "{_escape_toml_basic_string(db.tls_version or "TLSv1.3")}"\n'
        f"require-secure-transport = {'true' if db.require_secure_transport else 'false'}\n"
        f"require-x509 = {'true' if db.require_x509 else 'false'}\n"
        f'ssl-san = "{_escape_toml_basic_string(db.ssl_san)}"\n'
        'ssl-ca = ""\n'
        'ssl-cert = ""\n'
        'ssl-key = ""\n'
    )


def _extract_toml_table_header(line: str) -> str | None:
    trimmed = line.strip()
    if not trimmed.startswith("["):
        return None
    is_array = trimmed.startswith("[[")
    start = 2 if is_array else 1
    in_double = False
    in_single = False
    escaped = False

    for i in range(start, len(trimmed)):
        ch = trimmed[i]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "]":
                after = i + 1
                if is_array:
                    if after >= len(trimmed) or trimmed[after] != "]":
                        return None
                    after += 1
                rest = trimmed[after:].strip()
                if not rest or rest.startswith("#"):
                    return trimmed[start:i].strip()
                return None
    return None


def _parse_toml_dotted_key(key: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_double = False
    in_single = False
    escaped = False
    has_token = False

    for ch in key:
        if in_double:
            if escaped:
                cur.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            else:
                cur.append(ch)
        elif in_single:
            if ch == "'":
                in_single = False
            else:
                cur.append(ch)
        else:
            if ch == '"':
                in_double = True
                has_token = True
            elif ch == "'":
                in_single = True
                has_token = True
            elif ch == ".":
                parts.append("".join(cur).strip())
                cur.clear()
                has_token = False
            elif not ch.isspace():
                cur.append(ch)
                has_token = True

    if has_token or parts:
        parts.append("".join(cur).strip())
    return parts


def _is_target_database_header(header_content: str, target_db_name: str) -> bool:
    segments = _parse_toml_dotted_key(header_content)
    return len(segments) >= 2 and segments[0] == "database" and segments[1] == target_db_name


def _update_multiline_string_state(line: str, state: int) -> int:
    i = 0
    length = len(line)
    in_basic = False
    in_literal = False
    while i < length:
        ch = line[i]
        if state == 1:
            if ch == "\\":
                i += 2
                continue
            if line.startswith('"""', i):
                state = 0
                i += 3
                continue
            i += 1
        elif state == 2:
            if line.startswith("'''", i):
                state = 0
                i += 3
                continue
            i += 1
        elif in_basic:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_basic = False
            i += 1
        elif in_literal:
            if ch == "'":
                in_literal = False
            i += 1
        else:
            if ch == "#":
                break
            if line.startswith('"""', i):
                state = 1
                i += 3
                continue
            if line.startswith("'''", i):
                state = 2
                i += 3
                continue
            if ch == '"':
                in_basic = True
            elif ch == "'":
                in_literal = True
            i += 1
    return state


def replace_database_section_in_toml(toml_text: str, target_db_name: str, replacement_section: str) -> str:
    normalized = toml_text.replace("\r\n", "\n").replace("\r", "\n")
    replacement = replacement_section.replace("\r\n", "\n").replace("\r", "\n").rstrip(" \t\n")
    repl_lines = replacement.split("\n") if replacement else []
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    out: list[str] = []
    skipping = False
    replaced = False
    multiline_state = 0

    for line in lines:
        if multiline_state == 0:
            header = _extract_toml_table_header(line)
            if header is not None:
                if _is_target_database_header(header, target_db_name):
                    if not replaced:
                        out.extend(repl_lines)
                        replaced = True
                    skipping = True
                    continue
                if skipping:
                    if out and out[-1].strip():
                        out.append("")
                    skipping = False
        multiline_state = _update_multiline_string_state(line, multiline_state)
        if not skipping:
            out.append(line)

    if not replaced and repl_lines:
        while out and not out[-1].strip():
            out.pop()
        if out:
            out.append("")
        out.extend(repl_lines)

    while out and not out[-1].strip():
        out.pop()
    return ("\n".join(out) + "\n") if out else ""


def remove_database_section_from_toml(toml_text: str, target_db_name: str) -> str:
    normalized = toml_text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()

    kept: list[str] = []
    skipping = False
    saw_skipped = False
    multiline_state = 0

    for line in lines:
        if multiline_state == 0:
            header = _extract_toml_table_header(line)
            if header is not None:
                if _is_target_database_header(header, target_db_name):
                    skipping = True
                    saw_skipped = True
                    while kept and not kept[-1].strip():
                        kept.pop()
                    continue
                if skipping and saw_skipped and kept and kept[-1].strip():
                    kept.append("")
                skipping = False
        multiline_state = _update_multiline_string_state(line, multiline_state)
        if not skipping:
            kept.append(line)

    while kept and not kept[-1].strip():
        kept.pop()
    return ("\n".join(kept) + "\n") if kept else ""


class ConfigManager:
    CONFIG_FILE_NAME = "config.toml"

    def __init__(self):
        self.current_config: AppConfig | None = None
        self._lock = threading.Lock()

    @staticmethod
    def _parse_raw_toml(toml_text: str) -> AppConfig:
        raw = tomllib.loads(toml_text)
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
            drive_folder=str(gd_raw.get("drive-folder", "DBC_Backups/")).strip() or "DBC_Backups/",
        )
        srv_port = int(srv_raw.get("port", 22))
        if not (1 <= srv_port <= 65535):
            srv_port = 22
        srv = ServerConfig(
            ip=str(srv_raw.get("ip", "")).strip(),
            port=srv_port,
            username=str(srv_raw.get("username", "")).strip(),
            password=str(srv_raw.get("password", "")),
            remote_folder=str(srv_raw.get("remote-folder", "/backups")).strip() or "/backups",
        )
        databases: Dict[str, DatabaseConfig] = {}
        for db_name, db_val in dbs_raw.items():
            if isinstance(db_val, dict):
                raw_engine = db_val.get("engine")
                if raw_engine is None:
                    raw_engine = db_val.get("type")
                engine = normalize_engine(raw_engine)
                is_redis = engine in ("redis", "valkey")
                is_pg = engine == "postgresql"
                default_port = 6379 if is_redis else (5432 if is_pg else 3306)
                default_username = "default" if is_redis else ("postgres" if is_pg else "root")
                raw_port = db_val.get("port")
                db_port = int(raw_port) if raw_port is not None else default_port
                if not (1 <= db_port <= 65535):
                    db_port = default_port
                raw_username = db_val.get("username")
                db_username = str(raw_username).strip() if raw_username is not None else ""
                if not db_username:
                    db_username = default_username
                db_interval = max(1, int(db_val.get("backup-interval", 24)))
                databases[db_name] = DatabaseConfig(
                    engine=engine,
                    ip=str(db_val.get("ip", "127.0.0.1")).strip() or "127.0.0.1",
                    port=db_port,
                    username=db_username,
                    password=str(db_val.get("password", "password")),
                    auto_start=_parse_bool(db_val.get("auto-start"), False),
                    auto_backup=_parse_bool(db_val.get("auto-backup"), False),
                    backup_interval=db_interval,
                    max_local_backups=int(db_val.get("max-local-backups", 7)),
                    allowed_hosts=str(db_val.get("allowed-hosts", "")).strip(),
                    ssl=_parse_bool(db_val.get("ssl"), False),
                    tls_version=str(db_val.get("tls-version", "TLSv1.3")).strip() or "TLSv1.3",
                    require_secure_transport=_parse_bool(db_val.get("require-secure-transport"), True),
                    require_x509=_parse_bool(db_val.get("require-x509"), False),
                    ssl_san=str(db_val.get("ssl-san", "")).strip(),
                    ssl_ca=str(db_val.get("ssl-ca", "")).strip(),
                    ssl_cert=str(db_val.get("ssl-cert", "")).strip(),
                    ssl_key=str(db_val.get("ssl-key", "")).strip(),
                )

        return AppConfig(
            time_zone=str(raw.get("time-zone", "local")).strip() or "local",
            log_level=str(raw.get("log-level", "warn")).strip() or "warn",
            logs=_parse_bool(raw.get("logs"), True),
            backup_type=str(raw.get("backup-type", "local")).strip() or "local",
            password=str(raw.get("password", "")),
            google_drive=gd,
            server=srv,
            databases=databases,
        )

    def load_config(self) -> bool:
        with self._lock:
            config_file = Path(self.CONFIG_FILE_NAME)
            if not config_file.exists():
                self._create_default_config(config_file)
            if config_file.exists():
                secure_path(config_file, is_dir=False)

            try:
                self.current_config = self._parse_raw_toml(config_file.read_text(encoding="utf-8"))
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

    def reload_for_targets(self, raw_targets: str) -> tuple[AppConfig, list[str]] | None:
        with self._lock:
            config_file = Path(self.CONFIG_FILE_NAME)
            if not config_file.exists():
                self._create_default_config(config_file)
            if config_file.exists():
                secure_path(config_file, is_dir=False)

            try:
                disk_cfg = self._parse_raw_toml(config_file.read_text(encoding="utf-8"))
            except Exception as e:
                print(f"Failed to load configuration file: {e}", file=sys.stderr)
                if self.current_config is None:
                    print("Critical error during initial startup. Shutting down.", file=sys.stderr)
                    sys.exit(1)
                else:
                    print("Keeping the previous configuration.", file=sys.stderr)
                return None

            if self.current_config is None:
                self.current_config = disk_cfg
                print("Configuration loaded successfully.")
                resolved_all = [n for n in dict.fromkeys(t.strip() for t in raw_targets.split(",")) if n]
                return (self.current_config, [n for n in resolved_all if n in disk_cfg.databases])

            resolved: list[str] = []
            for raw in raw_targets.split(","):
                name = raw.strip()
                if not name or name in resolved:
                    continue
                if name in self.current_config.databases or name in disk_cfg.databases:
                    resolved.append(name)
                else:
                    print(f"Database '{name}' not found in config. Skipping.")

            merged_dbs = dict(self.current_config.databases)
            for name in resolved:
                if name in disk_cfg.databases:
                    merged_dbs[name] = disk_cfg.databases[name]
                else:
                    merged_dbs.pop(name, None)

            self.current_config = AppConfig(
                time_zone=disk_cfg.time_zone,
                log_level=disk_cfg.log_level,
                logs=disk_cfg.logs,
                backup_type=disk_cfg.backup_type,
                password=disk_cfg.password,
                google_drive=disk_cfg.google_drive,
                server=disk_cfg.server,
                databases=merged_dbs,
            )
            print("Configuration loaded successfully.")
            return (self.current_config, resolved)

    def peek_disk_config(self) -> AppConfig | None:
        with self._lock:
            config_file = Path(self.CONFIG_FILE_NAME)
            if not config_file.exists():
                return None
            return self._parse_raw_toml(config_file.read_text(encoding="utf-8"))

    def add_database(self, name: str, db_config: DatabaseConfig) -> bool:
        with self._lock:
            try:
                config_file = Path(self.CONFIG_FILE_NAME)
                if not config_file.exists():
                    self._create_default_config(config_file)
                existing = config_file.read_text(encoding="utf-8")
                parsed_existing = self._parse_raw_toml(existing)
                if name in parsed_existing.databases:
                    print(f"Database '{name}' already exists in {self.CONFIG_FILE_NAME}.", file=sys.stderr)
                    return False

                section = format_database_toml(name, db_config)
                trimmed = existing.rstrip(" \t\r\n")
                updated = f"{trimmed}\n\n{section}" if trimmed else section

                parsed_updated = self._parse_raw_toml(updated)
                if name not in parsed_updated.databases:
                    raise RuntimeError("Validation failed: newly added database was not parsed from config.")

                self._write_config_atomically(config_file, updated)
                if self.current_config is None:
                    self.current_config = parsed_updated
                else:
                    new_dbs = dict(self.current_config.databases)
                    new_dbs[name] = parsed_updated.databases[name]
                    self.current_config.databases = new_dbs
                return True
            except Exception as e:
                print(f"Failed to add database '{name}' to {self.CONFIG_FILE_NAME}: {e}", file=sys.stderr)
                return False

    def update_database(self, name: str, db_config: DatabaseConfig) -> bool:
        with self._lock:
            try:
                config_file = Path(self.CONFIG_FILE_NAME)
                if not config_file.exists():
                    print(f"Configuration file {self.CONFIG_FILE_NAME} does not exist.", file=sys.stderr)
                    return False
                existing = config_file.read_text(encoding="utf-8")
                parsed_existing = self._parse_raw_toml(existing)
                if name not in parsed_existing.databases:
                    print(f"Database '{name}' does not exist in {self.CONFIG_FILE_NAME}.", file=sys.stderr)
                    return False

                section = format_database_toml(name, db_config)
                updated = replace_database_section_in_toml(existing, name, section)

                parsed_updated = self._parse_raw_toml(updated)
                if name not in parsed_updated.databases:
                    raise RuntimeError(f"Validation failed: updated database '{name}' was not parsed from config.")

                self._write_config_atomically(config_file, updated)
                if self.current_config is None:
                    self.current_config = parsed_updated
                else:
                    new_dbs = dict(self.current_config.databases)
                    new_dbs[name] = parsed_updated.databases[name]
                    self.current_config.databases = new_dbs
                return True
            except Exception as e:
                print(f"Failed to update database '{name}' in {self.CONFIG_FILE_NAME}: {e}", file=sys.stderr)
                return False

    def remove_database(self, name: str) -> bool:
        with self._lock:
            try:
                config_file = Path(self.CONFIG_FILE_NAME)
                if not config_file.exists():
                    print(f"Configuration file {self.CONFIG_FILE_NAME} does not exist.", file=sys.stderr)
                    return False
                existing = config_file.read_text(encoding="utf-8")
                self._parse_raw_toml(existing)
                updated = remove_database_section_from_toml(existing, name)

                parsed_updated = self._parse_raw_toml(updated)
                if name in parsed_updated.databases:
                    raise RuntimeError(
                        f"Could not cleanly remove [database.{name}] from {self.CONFIG_FILE_NAME}. "
                        "Please check if it is defined using inline table syntax."
                    )

                self._write_config_atomically(config_file, updated)
                if self.current_config is None:
                    self.current_config = parsed_updated
                else:
                    new_dbs = dict(self.current_config.databases)
                    new_dbs.pop(name, None)
                    self.current_config.databases = new_dbs
                return True
            except Exception as e:
                print(f"Failed to remove database '{name}' from {self.CONFIG_FILE_NAME}: {e}", file=sys.stderr)
                return False

    @staticmethod
    def _write_config_atomically(config_file: Path, content: str) -> None:
        parent = config_file.resolve().parent
        fd, tmp_str = tempfile.mkstemp(prefix="config_tmp_", suffix=".toml", dir=str(parent))
        tmp_path = Path(tmp_str)
        try:
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            secure_path(tmp_path, is_dir=False)

            last_err: Exception | None = None
            for _ in range(5):
                try:
                    os.replace(tmp_path, config_file)
                    secure_path(config_file, is_dir=False)
                    return
                except OSError as e:
                    last_err = e
                    time.sleep(0.2)
            if last_err is not None:
                raise last_err
        finally:
            tmp_path.unlink(missing_ok=True)

    def get_config(self) -> AppConfig:
        assert self.current_config is not None
        return self.current_config

    def _create_default_config(self, config_file: Path) -> None:
        try:
            fd = os.open(config_file, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(DEFAULT_TOML)
            secure_path(config_file, is_dir=False)
            print(f"Generated default configuration file: {self.CONFIG_FILE_NAME}")
        except Exception as e:
            print(f"Failed to generate default configuration: {e}", file=sys.stderr)
