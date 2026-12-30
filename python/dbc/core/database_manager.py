import getpass
import hashlib
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict

from dbc.config.manager import AppConfig, DatabaseConfig
from dbc.core.binary_manager import BinaryManager
from dbc.core.log_manager import LogManager
from dbc.core.security import (
    escape_sql_literal,
    mariadb_client_auth,
    resolve_unix_socket_path,
    secure_path,
)
from dbc.core.tls_manager import TlsManager


@dataclass(frozen=True)
class ClientTarget:
    transport_args: list[str]
    ssl_ca: Path | None
    verify_server_cert: bool


class DatabaseManager:
    MAX_ERROR_LOG_BYTES = 10 * 1024 * 1024
    INIT_MARKER_NAME = ".dbc_initializing"

    def __init__(self, app_config: AppConfig | None = None):
        self.active_processes: Dict[str, subprocess.Popen] = {}
        self.active_configs: Dict[str, DatabaseConfig] = {}
        self.active_ca_paths: Dict[str, Path] = {}
        self.active_tls_fingerprints: Dict[str, tuple[str, str, str]] = {}
        self.databases_dir = Path("databases")
        self.databases_dir.mkdir(parents=True, exist_ok=True)
        secure_path(self.databases_dir, is_dir=True)
        self.tls_manager = TlsManager(certs_dir=Path("certs"), databases_dir=self.databases_dir)
        self.binaries_dir = BinaryManager.resolve_binaries_dir(Path("mariaDB_binaries"))
        BinaryManager.ensure_binaries(self.binaries_dir)
        self._map_lock = threading.Lock()
        self._db_locks: Dict[str, threading.RLock] = {}
        self._starting_ports: Dict[int, str] = {}
        self._stop_event = threading.Event()
        self._cleanup_zombies()
        self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True, name="dbc-watchdog")
        self._watchdog_thread.start()

    def get_active_config(self, name: str) -> DatabaseConfig | None:
        with self._map_lock:
            cfg = self.active_configs.get(name)
            return cfg.copy() if cfg is not None else None

    def get_active_ca_path(self, name: str) -> Path | None:
        with self._map_lock:
            return self.active_ca_paths.get(name)

    def _resolve_tls_file_paths(self, name: str, cfg: DatabaseConfig) -> tuple[Path, Path, Path]:
        if cfg.ssl_ca.strip() or cfg.ssl_cert.strip() or cfg.ssl_key.strip():
            return (
                Path(cfg.ssl_ca).resolve(),
                Path(cfg.ssl_cert).resolve(),
                Path(cfg.ssl_key).resolve(),
            )
        return (
            self.tls_manager.ca_cert_path,
            self.tls_manager.get_db_server_cert_path(name),
            self.tls_manager.get_db_server_key_path(name),
        )

    @staticmethod
    def _read_tls_fingerprints(paths: tuple[Path, Path, Path]) -> tuple[str, str, str]:
        vals: list[str] = []
        for idx, p in enumerate(paths):
            try:
                if idx < 2:
                    vals.append(hashlib.sha256(p.read_bytes()).hexdigest())
                else:
                    st = p.stat()
                    vals.append(f"{st.st_mtime_ns}:{st.st_size}")
            except OSError:
                vals.append("missing")
        return (vals[0], vals[1], vals[2])

    def has_active_tls_files_changed(self, name: str) -> bool:
        with self._map_lock:
            cfg = self.active_configs.get(name)
            recorded = self.active_tls_fingerprints.get(name)
        if cfg is None or not cfg.ssl or recorded is None:
            return False
        current = self._read_tls_fingerprints(self._resolve_tls_file_paths(name, cfg))
        return current != recorded

    def resolve_internal_client_target(
        self,
        name: str | None,
        config: DatabaseConfig,
        override_ca_path: Path | None = None,
    ) -> ClientTarget:
        if not BinaryManager.is_windows() and name:
            try:
                socket_file = resolve_unix_socket_path(config.port, name)
                if socket_file.exists():
                    return ClientTarget(["--protocol=socket", f"--socket={socket_file}"], None, True)
            except Exception:
                pass
        host = self.resolve_connect_host(config.ip)
        ca_path: Path | None = None
        if config.ssl:
            if override_ca_path is not None:
                ca_path = override_ca_path
            elif name and name in self.active_ca_paths:
                ca_path = self.active_ca_paths[name]
            elif config.ssl_ca.strip():
                ca_path = Path(config.ssl_ca).resolve()
            else:
                ca_path = self.tls_manager.ca_cert_path
        return ClientTarget(["--protocol=tcp", "-h", host, f"--port={config.port}"], ca_path, False)

    def _get_db_lock(self, name: str) -> threading.RLock:
        with self._map_lock:
            if name not in self._db_locks:
                self._db_locks[name] = threading.RLock()
            return self._db_locks[name]

    @staticmethod
    def normalize_bind_address(configured_ip: str | None) -> str:
        if not configured_ip or not configured_ip.strip():
            return "127.0.0.1"
        ip = configured_ip.strip()
        if ip.startswith("[") and ip.endswith("]") and len(ip) > 2:
            ip = ip[1:-1].strip()
        return ip or "127.0.0.1"

    @classmethod
    def resolve_connect_host(cls, configured_ip: str | None) -> str:
        ip = cls.normalize_bind_address(configured_ip)
        if ip in ("0.0.0.0", "%", "localhost", "127.0.0.1"):
            return "127.0.0.1"
        if ip in ("::", "::1"):
            return "::1"
        return ip

    def _cleanup_zombies(self) -> None:
        target_marker = str(self.databases_dir.resolve())
        LogManager.debug(f"Scanning for orphaned database processes matching: {target_marker}")
        try:
            if BinaryManager.is_windows():
                safe_marker = target_marker.replace("'", "''")
                subprocess.run(
                    [
                        "powershell", "-NoProfile", "-Command",
                        f"Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -and ($_.CommandLine.Contains('{safe_marker}\\') -or $_.CommandLine.Contains('{safe_marker} ') -or $_.CommandLine.EndsWith('{safe_marker}')) -and ($_.Name -like 'mysqld*' -or $_.Name -like 'mariadbd*') }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            else:
                res = subprocess.run(
                    ["ps", "-eo", "pid=,args="],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                for line in res.stdout.splitlines():
                    parts = line.strip().split(None, 1)
                    if len(parts) < 2:
                        continue
                    pid_str, args = parts[0], parts[1]
                    if not pid_str.isdigit() or int(pid_str) == os.getpid():
                        continue
                    args_lower = args.lower()
                    is_db_bin = any(b in args_lower for b in ("mariadbd", "mysqld"))
                    matches_marker = (
                        f"{target_marker}{os.sep}" in args
                        or f"{target_marker} " in args
                        or args.endswith(target_marker)
                    )
                    if is_db_bin and matches_marker:
                        pid = int(pid_str)
                        print(f"Cleaning up orphaned database process from previous run: {pid}")
                        try:
                            os.kill(pid, signal.SIGTERM)
                            for _ in range(6):
                                time.sleep(0.5)
                                os.kill(pid, 0)
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        except Exception:
                            subprocess.run(["kill", "-9", pid_str], check=False)
        except Exception as e:
            LogManager.debug(f"Zombie cleanup check skipped: {e}")

    @staticmethod
    def is_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except Exception:
            return False

    @classmethod
    def _is_port_open(cls, host: str, port: int, timeout: float = 0.5) -> bool:
        return cls.is_port_open(host, port, timeout)

    def _check_database_responsive_once(
        self,
        name: str,
        config: DatabaseConfig,
        override_ca_path: Path | None = None,
    ) -> bool:
        host = self.resolve_connect_host(config.ip)
        ext = ".exe" if BinaryManager.is_windows() else ""
        mysqladmin = self.binaries_dir / "bin" / f"mysqladmin{ext}"
        if not mysqladmin.exists():
            mysqladmin = self.binaries_dir / "bin" / f"mariadb-admin{ext}"
        if mysqladmin.exists():
            try:
                env = os.environ.copy()
                BinaryManager.configure_library_environment(env, self.binaries_dir)
                target = self.resolve_internal_client_target(name, config, override_ca_path)
                with mariadb_client_auth(
                    None,
                    env,
                    ssl_ca=target.ssl_ca,
                    ssl_verify_server_cert=target.verify_server_cert,
                ) as (auth_args, pass_fds):
                    run_kwargs: dict[str, Any] = {"pass_fds": pass_fds} if pass_fds else {}
                    res = subprocess.run(
                        [
                            str(mysqladmin.resolve()),
                            *auth_args,
                            "--connect-timeout=3",
                            *target.transport_args,
                            "ping",
                        ],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                        check=False,
                        **run_kwargs,
                    )
                if res.returncode == 0:
                    LogManager.debug(f"Healthcheck ping OK for port {config.port} (via mysqladmin)")
                    return True
            except Exception:
                pass
        try:
            with socket.create_connection((host, config.port), timeout=3.0) as sock:
                sock.settimeout(3.0)
                data = sock.recv(1)
                alive = len(data) > 0
                if alive:
                    LogManager.debug(f"Healthcheck socket greeting OK for port {config.port}")
                return alive
        except Exception:
            return False

    def _is_database_alive(self, name: str, config: DatabaseConfig) -> bool:
        proc = self.active_processes.get(name)
        if proc is not None and proc.poll() is not None:
            return False
        if self._check_database_responsive_once(name, config):
            return True
        time.sleep(1.5)
        if proc is not None and proc.poll() is not None:
            return False
        return self._check_database_responsive_once(name, config)

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(30.0):
            with self._map_lock:
                items = [
                    (n, cfg, self.active_processes.get(n))
                    for n, cfg in self.active_configs.items()
                ]
            for name, config, proc in items:
                if self._stop_event.is_set():
                    return
                if proc is None:
                    continue
                LogManager.debug(f"Watchdog checking database '{name}' on port {config.port}...")
                if not self._is_database_alive(name, config):
                    with self._get_db_lock(name):
                        if (
                            name not in self.active_configs
                            or self._stop_event.is_set()
                            or self.active_processes.get(name) is not proc
                        ):
                            continue
                        print(
                            f"\n[WATCHDOG] WARNING: Database '{name}' on port {config.port} has crashed or hung!",
                            file=sys.stderr,
                        )
                        print(f"[WATCHDOG] Attempting to restart database '{name}'...", file=sys.stderr)
                        self.stop_database(name)
                        if self.start_database(name, config):
                            print(f"[WATCHDOG] SUCCESS: Database '{name}' was successfully recovered!")
                        else:
                            print(
                                f"[WATCHDOG] ERROR: FAILED to recover database '{name}'. It will remain disabled.",
                                file=sys.stderr,
                            )

    def get_running_names(self) -> list[str]:
        with self._map_lock:
            names = list(self.active_processes.keys())
        return [n for n in names if self.is_running(n)]

    def is_running(self, name: str) -> bool:
        proc = self.active_processes.get(name)
        return proc is not None and proc.poll() is None

    def get_binaries_dir(self) -> Path:
        return self.binaries_dir.resolve()

    def _recover_misplaced_datadir_if_needed(self, data_dir: Path) -> None:
        mysql_sys_dir = data_dir / "mysql"
        if mysql_sys_dir.is_dir() and any(mysql_sys_dir.iterdir()):
            return
        misplaced_dir = self.binaries_dir / f'"{data_dir.resolve()}"'
        if (misplaced_dir / "mysql").is_dir():
            print(f"[DatabaseManager] Recovering misplaced database directory from '{misplaced_dir}' to '{data_dir.resolve()}'...")
            try:
                shutil.copytree(misplaced_dir, data_dir, dirs_exist_ok=True)
            except Exception as e:
                print(f"[DatabaseManager] Warning: failed to recover misplaced data dir: {e}", file=sys.stderr)

    @staticmethod
    def _clean_partial_init_dir(data_dir: Path) -> None:
        if not data_dir.is_dir():
            return
        for child in list(data_dir.iterdir()):
            try:
                if child.is_symlink() or child.is_file():
                    child.unlink(missing_ok=True)
                elif child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
            except Exception:
                pass

    @staticmethod
    def _is_datadir_initialized(data_dir: Path) -> bool:
        mysql_sys_dir = data_dir / "mysql"
        try:
            return mysql_sys_dir.is_dir() and any(mysql_sys_dir.iterdir())
        except OSError:
            return False

    def _initialize_datadir_if_needed(self, data_dir: Path) -> None:
        self._recover_misplaced_datadir_if_needed(data_dir)
        resolved_dir = data_dir.resolve()
        parent_dir = resolved_dir.parent
        parent_dir.mkdir(parents=True, exist_ok=True)
        legacy_marker = data_dir / self.INIT_MARKER_NAME
        sibling_marker = parent_dir / f"{self.INIT_MARKER_NAME}_{data_dir.name}"
        if legacy_marker.exists() or sibling_marker.exists():
            print(
                f"[DatabaseManager] Detected incomplete initialization for '{data_dir.name}' "
                "from an unexpected interruption. Cleaning up and re-initializing..."
            )
            self._clean_partial_init_dir(data_dir)
            sibling_marker.unlink(missing_ok=True)

        if self._is_datadir_initialized(data_dir):
            LogManager.debug(f"Data directory '{data_dir}' is already initialized.")
            return

        LogManager.debug(f"Initializing new MariaDB data directory at: {resolved_dir}")
        if data_dir.is_dir():
            self._clean_partial_init_dir(data_dir)
        if BinaryManager.is_windows():
            if data_dir.is_dir():
                try:
                    data_dir.rmdir()
                except OSError:
                    pass
        else:
            data_dir.mkdir(parents=True, exist_ok=True)
            secure_path(data_dir, is_dir=True)
        sibling_marker.write_text("initializing\n", encoding="utf-8")
        secure_path(sibling_marker, is_dir=False)

        self._run_db_installer(data_dir)
        if self._is_datadir_initialized(data_dir):
            secure_path(data_dir, is_dir=True)
            sibling_marker.unlink(missing_ok=True)
            legacy_marker.unlink(missing_ok=True)

    def _run_db_installer(self, data_dir: Path) -> None:
        ext = ".exe" if BinaryManager.is_windows() else ""
        bin_dir = self.binaries_dir / "bin"
        env = os.environ.copy()
        BinaryManager.configure_library_environment(env, self.binaries_dir)
        last_error = ""

        if BinaryManager.is_windows():
            for exe_name in ("mysql_install_db.exe", "mariadb-install-db.exe"):
                installer = bin_dir / exe_name
                if installer.exists():
                    LogManager.debug(
                        f"Running Windows DB installer: {installer.resolve()} --datadir={data_dir.resolve()}"
                    )
                    res = subprocess.run(
                        [str(installer.resolve()), f"--datadir={data_dir.resolve()}"],
                        cwd=str(self.binaries_dir.resolve()),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=120,
                        check=False,
                    )
                    if res.returncode == 0 and self._is_datadir_initialized(data_dir):
                        LogManager.debug("Windows DB initialization completed successfully.")
                        return
                    last_error = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()
                    self._clean_partial_init_dir(data_dir)
                    try:
                        if data_dir.is_dir():
                            data_dir.rmdir()
                    except OSError:
                        pass
                    raise RuntimeError(f"Failed to initialize MariaDB data directory: {last_error}")

        for rel_candidate in (
            f"./scripts/mariadb-install-db{ext}",
            f"./bin/mariadb-install-db{ext}",
            f"./scripts/mysql_install_db{ext}",
            f"./bin/mysql_install_db{ext}",
        ):
            candidate = self.binaries_dir / rel_candidate[2:]
            if candidate.exists():
                LogManager.debug(f"Running POSIX DB installer: {candidate.resolve()}")
                res = subprocess.run(
                    [
                        rel_candidate,
                        "--no-defaults",
                        "--force",
                        "--skip-name-resolve",
                        f"--datadir={data_dir.resolve()}",
                        "--basedir=.",
                        "--auth-root-authentication-method=normal",
                    ],
                    cwd=str(self.binaries_dir.resolve()),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                if res.returncode == 0 and self._is_datadir_initialized(data_dir):
                    LogManager.debug("POSIX DB initialization completed successfully.")
                    return
                last_error = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()
                LogManager.debug(f"DB installer candidate '{rel_candidate}' failed: {last_error}")
                self._clean_partial_init_dir(data_dir)

        mysqld = bin_dir / f"mariadbd{ext}"
        if not mysqld.exists():
            mysqld = bin_dir / f"mysqld{ext}"
        LogManager.debug(f"Running fallback initialization via: {mysqld.resolve()} --initialize-insecure")
        res = subprocess.run(
            [
                str(mysqld.resolve()),
                "--no-defaults",
                "--initialize-insecure",
                f"--datadir={data_dir.resolve()}",
                f"--basedir={self.binaries_dir.resolve()}",
            ],
            cwd=str(self.binaries_dir.resolve()),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if res.returncode != 0 or not self._is_datadir_initialized(data_dir):
            fallback_err = (res.stderr or res.stdout or last_error or f"exit code {res.returncode}").strip()
            self._clean_partial_init_dir(data_dir)
            raise RuntimeError(f"Database initialization failed: {fallback_err}")

    def _execute_sql_securely(
        self,
        db_name: str,
        config: DatabaseConfig,
        sql: str,
        admin_user: str,
        password: str | None,
        override_ca_path: Path | None = None,
    ) -> None:
        ext = ".exe" if BinaryManager.is_windows() else ""
        mysql_exe = self.binaries_dir / "bin" / f"mariadb{ext}"
        if not mysql_exe.exists():
            mysql_exe = self.binaries_dir / "bin" / f"mysql{ext}"

        target = self.resolve_internal_client_target(db_name, config, override_ca_path)
        env = os.environ.copy()
        BinaryManager.configure_library_environment(env, self.binaries_dir)
        with mariadb_client_auth(
            password,
            env,
            ssl_ca=target.ssl_ca,
            ssl_verify_server_cert=target.verify_server_cert,
        ) as (auth_args, pass_fds):
            cmd = [
                str(mysql_exe.resolve()),
                *auth_args,
                *target.transport_args,
                "-u", admin_user,
                "-e", sql,
            ]
            run_kwargs: dict[str, Any] = {"pass_fds": pass_fds} if pass_fds else {}
            res = subprocess.run(
                cmd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
                **run_kwargs,
            )
            if res.returncode != 0:
                raise RuntimeError(f"SQL exited with code {res.returncode}")

    @staticmethod
    def _is_loopback_bind_address(clean_bind_ip: str | None) -> bool:
        if not clean_bind_ip or not clean_bind_ip.strip():
            return True
        lower = clean_bind_ip.strip().lower()
        return lower in ("localhost", "127.0.0.1", "::1") or lower.startswith("127.")

    @staticmethod
    def _parse_allowed_hosts(allowed_hosts: str | None) -> list[str]:
        hosts: list[str] = []
        if not allowed_hosts or not allowed_hosts.strip():
            return hosts
        for raw in allowed_hosts.split(","):
            host = raw.strip()
            if not host:
                continue
            if host.startswith("[") and host.endswith("]") and len(host) > 2:
                host = host[1:-1].strip()
            if len(host) > 255 or not re.fullmatch(r"[a-zA-Z0-9.:_%/-]+", host):
                raise ValueError(
                    f"Invalid allowed-hosts entry '{raw.strip()}'. "
                    "Allowed characters: letters, digits, '.', ':', '_', '%', '/', '-'."
                )
            if host not in hosts:
                hosts.append(host)
        return hosts

    @classmethod
    def _build_bootstrap_sql(
        cls,
        db_name: str,
        safe_user: str,
        password: str,
        clean_bind_ip: str,
        ssl: bool = False,
        require_secure_transport: bool = True,
        require_x509: bool = False,
        allowed_hosts: str = "",
    ) -> str:
        safe_pass = escape_sql_literal(password or "")
        sys_user = getpass.getuser()
        try:
            local_hostname = socket.gethostname()
        except Exception:
            local_hostname = ""

        configured_allowed = cls._parse_allowed_hosts(allowed_hosts)
        if configured_allowed:
            remote_grant_hosts = configured_allowed
        elif not cls._is_loopback_bind_address(clean_bind_ip):
            remote_grant_hosts = ["%"]
        else:
            remote_grant_hosts = []

        # First statement must flush privileges to exit --bootstrap skip-grant-tables mode.
        lines: list[str] = [
            "FLUSH PRIVILEGES;",
            f"CREATE DATABASE IF NOT EXISTS `{db_name}`;",
            "DROP USER IF EXISTS ''@'localhost';",
            "DROP USER IF EXISTS ''@'%';",
        ]
        if local_hostname:
            lines.append(f"DROP USER IF EXISTS ''@'{escape_sql_literal(local_hostname)}';")
        lines.append("DELETE FROM mysql.global_priv WHERE User='';")
        lines.append("DELETE FROM mysql.db WHERE User='';")
        if local_hostname and local_hostname not in ("localhost", "127.0.0.1", "::1"):
            lines.append(f"DROP USER IF EXISTS 'root'@'{escape_sql_literal(local_hostname)}';")
        lines.append("DELETE FROM mysql.global_priv WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');")
        lines.append("DELETE FROM mysql.db WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');")
        if sys_user.lower() != "root" and sys_user.lower() != safe_user.lower():
            esc_sys = escape_sql_literal(sys_user)
            lines.append(f"DROP USER IF EXISTS '{esc_sys}'@'localhost';")
            lines.append(f"DELETE FROM mysql.global_priv WHERE User='{esc_sys}';")
            lines.append(f"DELETE FROM mysql.db WHERE User='{esc_sys}';")
        lines.append("FLUSH PRIVILEGES;")

        root_hosts = ["localhost", "127.0.0.1", "::1"]
        if clean_bind_ip not in ("0.0.0.0", "%", "::", "localhost", "127.0.0.1", "::1"):
            root_hosts.append(clean_bind_ip)
        for h in root_hosts:
            eh = escape_sql_literal(h)
            lines.append(f"CREATE USER IF NOT EXISTS 'root'@'{eh}' IDENTIFIED BY '{safe_pass}' REQUIRE NONE;")
            lines.append(f"ALTER USER IF EXISTS 'root'@'{eh}' IDENTIFIED BY '{safe_pass}' REQUIRE NONE;")
            lines.append(f"GRANT ALL PRIVILEGES ON *.* TO 'root'@'{eh}' WITH GRANT OPTION;")

        if safe_user.lower() == "root":
            remote_root_req = "REQUIRE SSL" if (ssl and require_secure_transport) else "REQUIRE NONE"
            for h in remote_grant_hosts:
                if h in root_hosts:
                    continue
                eh = escape_sql_literal(h)
                lines.append(f"CREATE USER IF NOT EXISTS 'root'@'{eh}' IDENTIFIED BY '{safe_pass}' {remote_root_req};")
                lines.append(f"ALTER USER IF EXISTS 'root'@'{eh}' IDENTIFIED BY '{safe_pass}' {remote_root_req};")
                lines.append(f"GRANT ALL PRIVILEGES ON `{db_name}`.* TO 'root'@'{eh}';")
        else:
            if ssl and require_x509:
                app_req_clause = "REQUIRE X509"
            elif ssl and require_secure_transport:
                app_req_clause = "REQUIRE SSL"
            else:
                app_req_clause = "REQUIRE NONE"
            app_hosts: list[str] = []
            for h in (*remote_grant_hosts, "127.0.0.1", "localhost", "::1"):
                if h not in app_hosts:
                    app_hosts.append(h)

            quoted_hosts = ", ".join(f"'{escape_sql_literal(h)}'" for h in app_hosts)
            esc_safe_user = escape_sql_literal(safe_user)
            lines.append(
                f"DELETE FROM mysql.global_priv WHERE User='{esc_safe_user}' "
                f"AND Host NOT IN ({quoted_hosts});"
            )
            lines.append(
                f"DELETE FROM mysql.db WHERE User='{esc_safe_user}' "
                f"AND Host NOT IN ({quoted_hosts});"
            )
            lines.append("FLUSH PRIVILEGES;")

            for h in app_hosts:
                eh = escape_sql_literal(h)
                lines.append(f"CREATE USER IF NOT EXISTS '{safe_user}'@'{eh}' IDENTIFIED BY '{safe_pass}' {app_req_clause};")
                lines.append(f"ALTER USER IF EXISTS '{safe_user}'@'{eh}' IDENTIFIED BY '{safe_pass}' {app_req_clause};")
                lines.append(f"GRANT ALL PRIVILEGES ON `{db_name}`.* TO '{safe_user}'@'{eh}';")

        lines.append("FLUSH PRIVILEGES;")
        return "\n".join(lines) + "\n"

    def _apply_bootstrap_sql(
        self,
        data_dir: Path,
        mysqld: Path,
        db_name: str,
        safe_user: str,
        password: str,
        clean_bind_ip: str,
        ssl: bool = False,
        require_secure_transport: bool = True,
        require_x509: bool = False,
        allowed_hosts: str = "",
    ) -> None:
        sql = self._build_bootstrap_sql(
            db_name,
            safe_user,
            password,
            clean_bind_ip,
            ssl=ssl,
            require_secure_transport=require_secure_transport,
            require_x509=require_x509,
            allowed_hosts=allowed_hosts,
        )
        cmd = [
            str(mysqld.resolve()),
            "--no-defaults",
            f"--basedir={self.binaries_dir.resolve()}",
            f"--datadir={data_dir.resolve()}",
            "--bootstrap",
        ]
        env = os.environ.copy()
        BinaryManager.configure_library_environment(env, self.binaries_dir)
        res = subprocess.run(
            cmd,
            cwd=str(self.binaries_dir.resolve()),
            env=env,
            input=sql,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=30,
        )
        if res.returncode != 0:
            details = (res.stderr or res.stdout or "").strip()
            msg = f"MariaDB bootstrap failed (exit {res.returncode}) for {db_name}"
            if details:
                msg += f": {details}"
            raise RuntimeError(msg)

    def _prepare_error_log(self, data_dir: Path) -> Path:
        err_log_path = data_dir / "mariadb_error.log"
        try:
            if err_log_path.exists() and err_log_path.stat().st_size > self.MAX_ERROR_LOG_BYTES:
                old_log = data_dir / "mariadb_error.log.old"
                shutil.move(str(err_log_path), str(old_log))
            if not err_log_path.exists():
                err_log_path.touch()
            secure_path(err_log_path, is_dir=False)
        except Exception:
            pass
        return err_log_path

    @staticmethod
    def _read_tail_from_offset(log_path: Path, offset: int) -> str:
        if not log_path.exists():
            return ""
        try:
            size = log_path.stat().st_size
            if size <= offset:
                return ""
            start = max(offset, size - 8192)
            with open(log_path, "rb") as f:
                f.seek(start)
                chunk = f.read(size - start).decode("utf-8", errors="replace").strip()
            if not chunk:
                return ""
            lines = chunk.splitlines()
            return "\n" + "\n".join(lines[-8:])
        except Exception:
            return ""

    def start_database(self, name: str, config: DatabaseConfig) -> bool:
        with self._get_db_lock(name):
            if self._stop_event.is_set():
                return False
            if self.is_running(name):
                print(f"Database {name} is already running.")
                return True
            with self._map_lock:
                self.active_processes.pop(name, None)
                self.active_configs.pop(name, None)

            if not name or len(name) > 64 or not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
                print(
                    f"Invalid database name: '{name}'. "
                    "Only 1-64 alphanumeric characters, hyphens, and underscores are allowed.",
                    file=sys.stderr,
                )
                return False
            if not (1 <= config.port <= 65535):
                print(f"Invalid port for database '{name}': {config.port}", file=sys.stderr)
                return False

            safe_user = config.username or "root"
            if len(safe_user) > 80 or not re.fullmatch(r"[a-zA-Z0-9_]+", safe_user):
                print(
                    f"Invalid username for database '{name}': "
                    "must be 1-80 alphanumeric characters and underscores.",
                    file=sys.stderr,
                )
                return False

            port_reserved = False
            with self._map_lock:
                for other_name, other_cfg in self.active_configs.items():
                    if other_name != name and other_cfg.port == config.port:
                        print(
                            f"Failed to start database {name}: Port {config.port} is already in use by active database '{other_name}'.",
                            file=sys.stderr,
                        )
                        return False
                starting_owner = self._starting_ports.get(config.port)
                if starting_owner and starting_owner != name:
                    print(
                        f"Failed to start database {name}: Port {config.port} is already being claimed by '{starting_owner}'.",
                        file=sys.stderr,
                    )
                    return False
                self._starting_ports[config.port] = name
                port_reserved = True

            try:
                print(f"Starting database: {name} on port {config.port}...")
                with self._map_lock:
                    if not self.active_processes:
                        if not BinaryManager.ensure_binaries(self.binaries_dir):
                            return False
                    BinaryManager.ensure_executable_permissions(self.binaries_dir)

                clean_bind_ip = self.normalize_bind_address(config.ip)
                if not re.fullmatch(r"[a-zA-Z0-9.:_-]+", clean_bind_ip) and clean_bind_ip != "%":
                    raise ValueError("Invalid IP address or hostname in config.")
                connect_host = self.resolve_connect_host(clean_bind_ip)

                if self._is_port_open(connect_host, config.port, timeout=0.5):
                    print(
                        f"Failed to start database {name}: Port {config.port} is already in use on {connect_host}.",
                        file=sys.stderr,
                    )
                    return False

                data_dir = self.databases_dir / name
                self._initialize_datadir_if_needed(data_dir)

                tls_bundle = None
                tls_fingerprints: tuple[str, str, str] | None = None
                if config.ssl:
                    if config.require_x509 and safe_user.lower() == "root":
                        print(
                            f"[WARNING] Database '{name}' has require-x509 = true with username 'root'. "
                            "DBC keeps local root usable without X509 for internal operations; "
                            "use a dedicated non-root username for strict mTLS enforcement."
                        )
                    tls_bundle = self.tls_manager.ensure_database_tls(name, config)
                    tls_fingerprints = self._read_tls_fingerprints(
                        (tls_bundle.ca_path, tls_bundle.server_cert_path, tls_bundle.server_key_path)
                    )

                ext = ".exe" if BinaryManager.is_windows() else ""
                mysqld = self.binaries_dir / "bin" / f"mariadbd{ext}"
                if not mysqld.exists():
                    mysqld = self.binaries_dir / "bin" / f"mysqld{ext}"
                if not mysqld.exists():
                    raise FileNotFoundError(f"Could not find mariadbd or mysqld in {self.binaries_dir / 'bin'}")

                self._apply_bootstrap_sql(
                    data_dir,
                    mysqld,
                    name,
                    safe_user,
                    config.password,
                    clean_bind_ip,
                    ssl=config.ssl,
                    require_secure_transport=config.require_secure_transport,
                    require_x509=config.require_x509,
                    allowed_hosts=config.allowed_hosts,
                )

                pid_file = data_dir / "mysql.pid"
                err_log_path = self._prepare_error_log(data_dir)
                log_offset = err_log_path.stat().st_size if err_log_path.exists() else 0

                cmd = [
                    str(mysqld.resolve()),
                    "--no-defaults",
                    f"--basedir={self.binaries_dir.resolve()}",
                    f"--datadir={data_dir.resolve()}",
                    f"--port={config.port}",
                    f"--pid-file={pid_file.resolve()}",
                    "--max_allowed_packet=64M",
                    "--max-connect-errors=1000000",
                    "--console",
                ]
                if tls_bundle is not None:
                    cmd.append(f"--ssl-ca={tls_bundle.ca_path.resolve()}")
                    cmd.append(f"--ssl-cert={tls_bundle.server_cert_path.resolve()}")
                    cmd.append(f"--ssl-key={tls_bundle.server_key_path.resolve()}")
                    cmd.append(f"--tls_version={tls_bundle.tls_version}")
                    if config.require_secure_transport:
                        cmd.append("--require_secure_transport=ON")

                tz_arg = LogManager.get_mariadb_timezone_arg()
                if tz_arg is not None:
                    cmd.append(tz_arg)

                socket_file: Path | None = None
                if not BinaryManager.is_windows():
                    socket_file = resolve_unix_socket_path(config.port, name)
                    try:
                        socket_file.unlink(missing_ok=True)
                    except OSError:
                        pass
                    cmd.append(f"--socket={socket_file}")

                if clean_bind_ip != "%":
                    cmd.append(f"--bind-address={clean_bind_ip}")

                LogManager.debug(f"Launching MariaDB daemon for '{name}' at {data_dir.resolve()}")
                env = os.environ.copy()
                BinaryManager.configure_library_environment(env, self.binaries_dir)
                err_log_file = open(err_log_path, "a", encoding="utf-8")
                try:
                    proc = subprocess.Popen(
                        cmd,
                        cwd=str(self.binaries_dir.resolve()),
                        env=env,
                        stdout=err_log_file,
                        stderr=subprocess.STDOUT,
                    )
                finally:
                    err_log_file.close()

                started_ca_path = tls_bundle.ca_path if tls_bundle is not None else None
                started = False
                for _ in range(60):
                    if proc.poll() is not None:
                        break
                    if self._check_database_responsive_once(name, config, started_ca_path) and proc.poll() is None:
                        started = True
                        break
                    time.sleep(0.5)

                if not started:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                    if socket_file is not None:
                        try:
                            socket_file.unlink(missing_ok=True)
                        except OSError:
                            pass
                    details = self._read_tail_from_offset(err_log_path, log_offset)
                    raise RuntimeError(f"Database process for {name} failed to start on port {config.port}{details}")

                with self._map_lock:
                    self.active_processes[name] = proc
                    self.active_configs[name] = config.copy()
                    if started_ca_path is not None:
                        self.active_ca_paths[name] = started_ca_path
                    else:
                        self.active_ca_paths.pop(name, None)
                    if tls_fingerprints is not None:
                        self.active_tls_fingerprints[name] = tls_fingerprints
                    else:
                        self.active_tls_fingerprints.pop(name, None)
                print(f"Database {name} successfully started!")
                return True
            except Exception as e:
                print(f"Failed to start database {name}: {e}", file=sys.stderr)
                return False
            finally:
                if port_reserved:
                    with self._map_lock:
                        if self._starting_ports.get(config.port) == name:
                            self._starting_ports.pop(config.port, None)

    def stop_database(self, name: str) -> None:
        with self._get_db_lock(name):
            with self._map_lock:
                if name not in self.active_processes:
                    print(f"Database {name} is not running (already stopped).")
                    return
                proc = self.active_processes.pop(name, None)
                config = self.active_configs.pop(name, None)
                ca_path = self.active_ca_paths.pop(name, None)
                self.active_tls_fingerprints.pop(name, None)
            if proc is not None:
                print(f"Stopping database: {name}...")
                try:
                    if config is not None and proc.poll() is None:
                        ext = ".exe" if BinaryManager.is_windows() else ""
                        mysqladmin = self.binaries_dir / "bin" / f"mysqladmin{ext}"
                        if not mysqladmin.exists():
                            mysqladmin = self.binaries_dir / "bin" / f"mariadb-admin{ext}"
                        if mysqladmin.exists():
                            LogManager.debug(f"Sending graceful shutdown to '{name}' via mysqladmin on port {config.port}")
                            target = self.resolve_internal_client_target(name, config, ca_path)
                            env = os.environ.copy()
                            BinaryManager.configure_library_environment(env, self.binaries_dir)
                            with mariadb_client_auth(
                                config.password,
                                env,
                                ssl_ca=target.ssl_ca,
                                ssl_verify_server_cert=target.verify_server_cert,
                            ) as (auth_args, pass_fds):
                                run_kwargs: dict[str, Any] = {"pass_fds": pass_fds} if pass_fds else {}
                                subprocess.run(
                                    [
                                        str(mysqladmin.resolve()),
                                        *auth_args,
                                        *target.transport_args,
                                        "-u", "root",
                                        "shutdown",
                                    ],
                                    env=env,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                    timeout=10,
                                    check=False,
                                    **run_kwargs,
                                )
                        else:
                            try:
                                self._execute_sql_securely(
                                    name,
                                    config,
                                    "SHUTDOWN;",
                                    "root",
                                    config.password,
                                    override_ca_path=ca_path,
                                )
                            except Exception:
                                pass
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            pass

                    if proc.poll() is None:
                        try:
                            proc.terminate()
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            try:
                                proc.wait(timeout=5)
                            except Exception:
                                pass
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                finally:
                    if not BinaryManager.is_windows() and config is not None:
                        try:
                            socket_file = resolve_unix_socket_path(config.port, name)
                            socket_file.unlink(missing_ok=True)
                        except Exception:
                            pass
                print(f"Database {name} stopped.")

    def stop_all(self) -> None:
        self._stop_event.set()
        with self._map_lock:
            names = list(self.active_processes.keys())
        for name in names:
            self.stop_database(name)
