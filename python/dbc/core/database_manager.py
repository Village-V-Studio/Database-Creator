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
from dbc.core.postgres_engine import PostgresEngine
from dbc.core.redis_engine import RedisEngine
from dbc.core.security import (
    escape_sql_literal,
    mariadb_client_auth,
    resolve_unix_socket_path,
    secure_path,
)
from dbc.core.tls_manager import TlsBundle, TlsManager


@dataclass(frozen=True)
class ClientTarget:
    transport_args: list[str]
    ssl_ca: Path | None
    verify_server_cert: bool


class DatabaseManager:
    MAX_ERROR_LOG_BYTES = 10 * 1024 * 1024
    INIT_MARKER_NAME = ".dbc_initializing"
    MANAGED_USER_MARKER_NAME = ".dbc_managed_user"

    def __init__(self, app_config: AppConfig | None = None):
        self.active_processes: Dict[str, subprocess.Popen] = {}
        self.active_pg_pids: Dict[str, int] = {}
        self.active_configs: Dict[str, DatabaseConfig] = {}
        self.active_ca_paths: Dict[str, Path] = {}
        self.active_tls_bundles: Dict[str, TlsBundle] = {}
        self.active_tls_fingerprints: Dict[str, tuple[str, str, str]] = {}
        self.databases_dir = Path("databases")
        self.databases_dir.mkdir(parents=True, exist_ok=True)
        secure_path(self.databases_dir, is_dir=True)
        self.tls_manager = TlsManager(certs_dir=Path("certs"), databases_dir=self.databases_dir)
        self.binaries_dir = BinaryManager.resolve_binaries_dir(Path("mariaDB_binaries"))
        self.redis_binaries_dir: Path | None = None
        self.postgres_binaries_dir: Path | None = None
        should_ensure_mariadb = (
            app_config is None
            or not app_config.databases
            or any(db.is_mariadb() for db in app_config.databases.values())
        )
        if should_ensure_mariadb:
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

    def get_active_tls_bundle(self, name: str) -> TlsBundle | None:
        with self._map_lock:
            return self.active_tls_bundles.get(name)

    def get_databases_dir(self) -> Path:
        return self.databases_dir.resolve()

    def _get_or_resolve_redis_binaries_dir(self) -> Path:
        with self._map_lock:
            if self.redis_binaries_dir is None:
                self.redis_binaries_dir = RedisEngine.resolve_binaries_dir(Path("redis_binaries"))
            return self.redis_binaries_dir

    def get_postgres_binaries_dir(self) -> Path:
        with self._map_lock:
            if self.postgres_binaries_dir is None:
                self.postgres_binaries_dir = PostgresEngine.resolve_binaries_dir(Path("postgres_binaries"))
            return self.postgres_binaries_dir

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

    def _collect_pid_files(self) -> dict[int, Path]:
        pid_files: dict[int, Path] = {}
        my_pid = os.getpid()
        try:
            for sub in self.databases_dir.iterdir():
                if sub.is_symlink() or not sub.is_dir():
                    continue
                for fname in ("redis.pid", "mysql.pid", "postmaster.pid"):
                    pf = sub / fname
                    if pf.is_symlink() or not pf.is_file():
                        continue
                    try:
                        raw = pf.read_text(encoding="utf-8").strip()
                        first_line = raw.splitlines()[0].strip() if raw else ""
                        if first_line.isdigit():
                            pid = int(first_line)
                            if pid > 1 and pid != my_pid:
                                pid_files[pid] = pf
                    except OSError:
                        pass
        except OSError:
            pass
        return pid_files

    @staticmethod
    def _is_zombie_proc(pid: int) -> bool:
        try:
            stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            after = stat_text.rpartition(")")[2].lstrip()
            return after.startswith("Z")
        except OSError:
            return False

    def _cleanup_zombies(self) -> None:
        target_marker = str(self.databases_dir.resolve())
        bin_marker = str(self.binaries_dir.resolve())
        redis_bin_marker = str(Path("redis_binaries").resolve())
        postgres_bin_marker = str(Path("postgres_binaries").resolve())
        pid_files = self._collect_pid_files()
        LogManager.debug(f"Scanning for orphaned database processes matching: {target_marker}")
        try:
            if BinaryManager.is_windows():
                safe_marker = target_marker.replace("'", "''")
                safe_maria_bin = f"{bin_marker}\\".replace("'", "''")
                safe_redis_bin = f"{redis_bin_marker}\\".replace("'", "''")
                safe_pg_bin = f"{postgres_bin_marker}\\".replace("'", "''")
                pid_cond = ""
                if pid_files:
                    pid_list = ",".join(str(p) for p in pid_files)
                    pid_cond = f" -or (@({pid_list}) -contains $_.ProcessId)"
                ps_cmd = (
                    "Get-CimInstance Win32_Process | Where-Object { "
                    "($_.Name -like 'mysqld*' -or $_.Name -like 'mariadbd*' "
                    "-or $_.Name -like 'redis-server*' -or $_.Name -like 'valkey-server*' "
                    "-or $_.Name -like 'postgres*') -and ("
                    f"($_.CommandLine -and ($_.CommandLine.Contains('{safe_marker}\\') "
                    f"-or $_.CommandLine.Contains('{safe_marker} ') -or $_.CommandLine.EndsWith('{safe_marker}'))) "
                    f"-or ($_.ExecutablePath -and ($_.ExecutablePath.StartsWith('{safe_maria_bin}', [System.StringComparison]::OrdinalIgnoreCase) "
                    f"-or $_.ExecutablePath.StartsWith('{safe_redis_bin}', [System.StringComparison]::OrdinalIgnoreCase) "
                    f"-or $_.ExecutablePath.StartsWith('{safe_pg_bin}', [System.StringComparison]::OrdinalIgnoreCase)))"
                    f"{pid_cond}"
                    ") } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
                )
                subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_cmd],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
                for pf in pid_files.values():
                    if pf.name == "postmaster.pid":
                        continue
                    try:
                        pf.unlink(missing_ok=True)
                    except OSError:
                        pass
            else:
                res = subprocess.run(
                    ["ps", "-eo", "pid=,args="],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                live_pids: set[int] = set()
                cleaned_pids: set[int] = set()
                for line in res.stdout.splitlines():
                    parts = line.strip().split(None, 1)
                    if len(parts) < 2 or not parts[0].isdigit():
                        continue
                    pid = int(parts[0])
                    live_pids.add(pid)
                    args = parts[1]
                    if pid == os.getpid():
                        continue
                    args_lower = args.lower()
                    is_db_bin = any(
                        b in args_lower for b in ("mariadbd", "mysqld", "redis-server", "valkey-server", "postgres")
                    )
                    if not is_db_bin:
                        continue
                    matches_marker = (
                        f"{target_marker}{os.sep}" in args
                        or f"{target_marker} " in args
                        or args.endswith(target_marker)
                    )
                    proc_cwd: str | None = None
                    if not matches_marker:
                        try:
                            proc_cwd = os.readlink(f"/proc/{pid}/cwd")
                            if proc_cwd == target_marker or proc_cwd.startswith(f"{target_marker}{os.sep}"):
                                matches_marker = True
                        except OSError:
                            proc_cwd = None
                    if not matches_marker and pid in pid_files:
                        if proc_cwd is None:
                            # /proc unavailable (e.g., macOS) — PID file + matching DB binary name
                            matches_marker = True
                        elif (
                            proc_cwd == target_marker
                            or proc_cwd.startswith(f"{target_marker}{os.sep}")
                            or proc_cwd == bin_marker
                            or proc_cwd.startswith(f"{bin_marker}{os.sep}")
                        ):
                            matches_marker = True
                    if matches_marker:
                        print(f"Cleaning up orphaned database process from previous run: {pid}")
                        cleaned_pids.add(pid)
                        try:
                            os.kill(pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        except Exception:
                            pass

                if cleaned_pids:
                    remaining = set(cleaned_pids)
                    for _ in range(6):
                        alive: set[int] = set()
                        for pid in remaining:
                            try:
                                os.kill(pid, 0)
                                if not self._is_zombie_proc(pid):
                                    alive.add(pid)
                            except ProcessLookupError:
                                pass
                            except Exception:
                                pass
                        remaining = alive
                        if not remaining:
                            break
                        time.sleep(0.5)
                    for pid in remaining:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        except Exception:
                            subprocess.run(["kill", "-9", str(pid)], check=False)

                for pid, pf in pid_files.items():
                    if pf.name == "postmaster.pid":
                        continue
                    if pid in cleaned_pids or pid not in live_pids:
                        try:
                            pf.unlink(missing_ok=True)
                        except OSError:
                            pass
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
        override_tls_bundle: TlsBundle | None = None,
    ) -> bool:
        if config.is_redis_family():
            bundle = override_tls_bundle if override_tls_bundle is not None else self.get_active_tls_bundle(name)
            ca_path = override_ca_path if override_ca_path is not None else self.get_active_ca_path(name)
            return RedisEngine.ping(name, config, tls_bundle=bundle, override_ca_path=ca_path)
        if config.is_postgres():
            bundle = override_tls_bundle if override_tls_bundle is not None else self.get_active_tls_bundle(name)
            ca_path = override_ca_path if override_ca_path is not None else self.get_active_ca_path(name)
            return PostgresEngine.ping(name, config, tls_bundle=bundle, override_ca_path=ca_path)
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
        if not self.is_running(name):
            return False
        if self._check_database_responsive_once(name, config):
            return True
        time.sleep(1.5)
        if not self.is_running(name):
            return False
        return self._check_database_responsive_once(name, config)

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(30.0):
            with self._map_lock:
                items = [
                    (n, cfg, self.active_processes.get(n), self.active_pg_pids.get(n))
                    for n, cfg in self.active_configs.items()
                ]
            for name, config, proc, pg_pid in items:
                if self._stop_event.is_set():
                    return
                if proc is None and pg_pid is None:
                    continue
                LogManager.debug(f"Watchdog checking database '{name}' on port {config.port}...")
                if not self._is_database_alive(name, config):
                    with self._get_db_lock(name):
                        if (
                            name not in self.active_configs
                            or self._stop_event.is_set()
                            or self.active_processes.get(name) is not proc
                            or self.active_pg_pids.get(name) != pg_pid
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
            names = list(dict.fromkeys([*self.active_processes.keys(), *self.active_pg_pids.keys()]))
        return [n for n in names if self.is_running(n)]

    def is_running(self, name: str) -> bool:
        proc = self.active_processes.get(name)
        if proc is not None:
            return proc.poll() is None
        pg_pid = self.active_pg_pids.get(name)
        return PostgresEngine.is_pid_alive(pg_pid)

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
        previous_user: str = "",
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
        if (
            previous_user
            and re.fullmatch(r"[a-zA-Z0-9_]{1,80}", previous_user)
            and previous_user.lower() != "root"
            and previous_user.lower() != safe_user.lower()
        ):
            esc_prev = escape_sql_literal(previous_user)
            lines.append(f"DELETE FROM mysql.global_priv WHERE User='{esc_prev}';")
            lines.append(f"DELETE FROM mysql.db WHERE User='{esc_prev}';")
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
        marker_path = data_dir / self.MANAGED_USER_MARKER_NAME
        prev_user = ""
        if not marker_path.is_symlink() and marker_path.is_file():
            try:
                raw_prev = marker_path.read_text(encoding="utf-8").strip()
                if re.fullmatch(r"[a-zA-Z0-9_]{1,80}", raw_prev):
                    prev_user = raw_prev
            except OSError:
                prev_user = ""

        sql = self._build_bootstrap_sql(
            db_name,
            safe_user,
            password,
            clean_bind_ip,
            ssl=ssl,
            require_secure_transport=require_secure_transport,
            require_x509=require_x509,
            allowed_hosts=allowed_hosts,
            previous_user=prev_user,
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

        if marker_path.is_symlink():
            raise PermissionError(f"Refusing to write symlinked managed-user marker: {marker_path}")
        if os.name != "nt":
            fd = os.open(marker_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as mf:
                mf.write(f"{safe_user}\n")
        else:
            marker_path.write_text(f"{safe_user}\n", encoding="utf-8")
        secure_path(marker_path, is_dir=False)

    def _prepare_error_log(self, data_dir: Path, filename: str = "mariadb_error.log") -> Path:
        err_log_path = data_dir / filename
        try:
            if err_log_path.exists() and err_log_path.stat().st_size > self.MAX_ERROR_LOG_BYTES:
                old_log = data_dir / f"{filename}.old"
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
                self.active_pg_pids.pop(name, None)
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

            is_redis = config.is_redis_family()
            is_pg = config.is_postgres()
            safe_user = config.username or ("default" if is_redis else ("postgres" if is_pg else "root"))
            user_re = r"[a-zA-Z0-9_.-]+" if is_redis else r"[a-zA-Z0-9_]+"
            max_user_len = 63 if is_pg else 80
            if len(safe_user) > max_user_len or not re.fullmatch(user_re, safe_user):
                print(
                    f"Invalid username for database '{name}': "
                    + (
                        "must be 1-80 alphanumeric characters, '_', '.', or '-'."
                        if is_redis
                        else (
                            "must be 1-63 alphanumeric characters and underscores."
                            if is_pg
                            else "must be 1-80 alphanumeric characters and underscores."
                        )
                    ),
                    file=sys.stderr,
                )
                return False
            if is_pg and safe_user.lower().startswith("pg_"):
                print(
                    f"Invalid username for PostgreSQL database '{name}': role names starting with 'pg_' are reserved.",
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
                print(f"Starting {config.display_engine()} database: {name} on port {config.port}...")
                clean_bind_ip = self.normalize_bind_address(config.ip)
                if not re.fullmatch(r"[a-zA-Z0-9.:_-]+", clean_bind_ip) and clean_bind_ip != "%":
                    raise ValueError("Invalid IP address or hostname in config.")
                connect_host = self.resolve_connect_host(clean_bind_ip)

                data_dir = self.databases_dir / name
                if is_redis:
                    if (data_dir / "mysql").is_dir():
                        print(
                            f"Failed to start database {name}: directory '{data_dir}' contains MariaDB data "
                            "('mysql/'). Refusing to start as Redis/Valkey.",
                            file=sys.stderr,
                        )
                        return False
                    if (data_dir / "PG_VERSION").is_file():
                        print(
                            f"Failed to start database {name}: directory '{data_dir}' contains PostgreSQL data "
                            "('PG_VERSION'). Refusing to start as Redis/Valkey.",
                            file=sys.stderr,
                        )
                        return False
                elif is_pg:
                    if (data_dir / "mysql").is_dir():
                        print(
                            f"Failed to start database {name}: directory '{data_dir}' contains MariaDB data "
                            "('mysql/'). Refusing to start as PostgreSQL.",
                            file=sys.stderr,
                        )
                        return False
                    if (data_dir / "redis.conf").exists() or (data_dir / "dump.rdb").exists():
                        print(
                            f"Failed to start database {name}: directory '{data_dir}' contains Redis/Valkey data "
                            "('redis.conf'/'dump.rdb'). Refusing to start as PostgreSQL.",
                            file=sys.stderr,
                        )
                        return False
                else:
                    if (data_dir / "redis.conf").exists() or (data_dir / "dump.rdb").exists():
                        print(
                            f"Failed to start database {name}: directory '{data_dir}' contains Redis/Valkey data "
                            "('redis.conf'/'dump.rdb'). Refusing to start as MariaDB.",
                            file=sys.stderr,
                        )
                        return False
                    if (data_dir / "PG_VERSION").is_file():
                        print(
                            f"Failed to start database {name}: directory '{data_dir}' contains PostgreSQL data "
                            "('PG_VERSION'). Refusing to start as MariaDB.",
                            file=sys.stderr,
                        )
                        return False

                if self._is_port_open(connect_host, config.port, timeout=0.5):
                    print(
                        f"Failed to start database {name}: Port {config.port} is already in use on {connect_host}.",
                        file=sys.stderr,
                    )
                    return False

                if is_redis:
                    return self._start_redis_database(name, config, data_dir)
                if is_pg:
                    return self._start_postgres_database(name, config, data_dir, safe_user)

                with self._map_lock:
                    has_active_mariadb = any(
                        cfg.is_mariadb()
                        for n, cfg in self.active_configs.items()
                        if (p := self.active_processes.get(n)) is not None and p.poll() is None
                    )
                    if not has_active_mariadb:
                        if not BinaryManager.ensure_binaries(self.binaries_dir):
                            return False
                    BinaryManager.ensure_executable_permissions(self.binaries_dir)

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
                aborted_for_shutdown = False
                for _ in range(60):
                    if self._stop_event.is_set():
                        aborted_for_shutdown = True
                        break
                    if proc.poll() is not None:
                        break
                    if self._check_database_responsive_once(name, config, started_ca_path) and proc.poll() is None:
                        started = True
                        break
                    if self._stop_event.wait(0.5):
                        aborted_for_shutdown = True
                        break

                if not started or aborted_for_shutdown:
                    self._terminate_unregistered_process(name, config, proc, socket_file, started_ca_path, None)
                    if aborted_for_shutdown:
                        return False
                    details = self._read_tail_from_offset(err_log_path, log_offset)
                    raise RuntimeError(f"Database process for {name} failed to start on port {config.port}{details}")

                with self._map_lock:
                    if self._stop_event.is_set():
                        aborted_for_shutdown = True
                    else:
                        self.active_processes[name] = proc
                        self.active_configs[name] = config.copy()
                        if started_ca_path is not None:
                            self.active_ca_paths[name] = started_ca_path
                        else:
                            self.active_ca_paths.pop(name, None)
                        self.active_tls_bundles.pop(name, None)
                        if tls_fingerprints is not None:
                            self.active_tls_fingerprints[name] = tls_fingerprints
                        else:
                            self.active_tls_fingerprints.pop(name, None)
                if aborted_for_shutdown:
                    self._terminate_unregistered_process(name, config, proc, socket_file, started_ca_path, None)
                    return False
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

    def _start_redis_database(self, name: str, config: DatabaseConfig, data_dir: Path) -> bool:
        if config.allowed_hosts.strip():
            print(
                f"[WARNING] Database '{name}' uses {config.display_engine()}, which does not enforce "
                "allowed-hosts internally. Restrict access via bind IP and firewall rules."
            )
        redis_bin_dir = self._get_or_resolve_redis_binaries_dir()
        if not RedisEngine.ensure_binaries(redis_bin_dir, require_tls=config.ssl, preferred_engine=config.engine):
            return False
        server_exe = RedisEngine.find_server_exe(redis_bin_dir, preferred_engine=config.engine)
        if server_exe is None:
            raise FileNotFoundError(f"Could not find redis-server/valkey-server in {redis_bin_dir / 'bin'}")
        caps = RedisEngine.detect_server_capabilities(server_exe, redis_bin_dir)
        if not caps.ok:
            raise RuntimeError(f"Redis/Valkey binary failed --version check: {server_exe}")
        if config.ssl and not caps.supports_tls:
            raise RuntimeError(
                f"TLS is enabled for '{name}', but '{server_exe.name}' was built without TLS support."
            )

        data_dir.mkdir(parents=True, exist_ok=True)
        secure_path(data_dir, is_dir=True)

        tls_bundle: TlsBundle | None = None
        tls_fingerprints: tuple[str, str, str] | None = None
        if config.ssl:
            tls_bundle = self.tls_manager.ensure_database_tls(name, config)
            tls_fingerprints = self._read_tls_fingerprints(
                (tls_bundle.ca_path, tls_bundle.server_cert_path, tls_bundle.server_key_path)
            )

        socket_file: Path | None = None
        if not BinaryManager.is_windows():
            socket_file = resolve_unix_socket_path(config.port, name)
            try:
                socket_file.unlink(missing_ok=True)
            except OSError:
                pass

        err_log_path = self._prepare_error_log(data_dir, filename="redis_error.log")
        log_offset = err_log_path.stat().st_size if err_log_path.exists() else 0

        conf_path = data_dir / "redis.conf"
        RedisEngine.write_redis_conf(
            conf_path=conf_path,
            data_dir=data_dir,
            config=config,
            socket_path=socket_file,
            tls_bundle=tls_bundle,
            major_version=caps.major_version,
        )

        LogManager.debug(f"Launching {config.display_engine()} daemon for '{name}' at {data_dir.resolve()}")
        env = os.environ.copy()
        RedisEngine.configure_library_environment(env, redis_bin_dir)
        is_win = BinaryManager.is_windows()
        if is_win:
            # Windows Redis 5.0 (Win32_service.cpp) crashes when argv[1] is "-" and requires a .conf file path.
            # On-disk redis.conf contains zero credentials; auth is applied in memory over local RESP below.
            err_log_file = open(err_log_path, "a", encoding="utf-8")
            try:
                proc = subprocess.Popen(
                    [str(server_exe.resolve()), str(conf_path.resolve())],
                    cwd=str(data_dir.resolve()),
                    env=env,
                    stdout=err_log_file,
                    stderr=subprocess.STDOUT,
                )
            finally:
                err_log_file.close()
        else:
            runtime_conf = RedisEngine.build_runtime_conf_bytes(
                data_dir=data_dir,
                config=config,
                socket_path=socket_file,
                tls_bundle=tls_bundle,
                major_version=caps.major_version,
            )
            r_fd, w_fd = os.pipe()
            err_log_file = open(err_log_path, "a", encoding="utf-8")
            try:
                proc = subprocess.Popen(
                    [str(server_exe.resolve()), "-"],
                    cwd=str(data_dir.resolve()),
                    env=env,
                    stdin=r_fd,
                    stdout=err_log_file,
                    stderr=subprocess.STDOUT,
                )
            except Exception:
                os.close(w_fd)
                raise
            finally:
                os.close(r_fd)
                err_log_file.close()

            try:
                view = memoryview(runtime_conf)
                written = 0
                while written < len(runtime_conf):
                    written += os.write(w_fd, view[written:])
            except OSError:
                pass
            finally:
                os.close(w_fd)

        started_ca_path = tls_bundle.ca_path if tls_bundle is not None else None
        win_auth_applied = not is_win
        started = False
        aborted_for_shutdown = False
        for _ in range(60):
            if self._stop_event.is_set():
                aborted_for_shutdown = True
                break
            if proc.poll() is not None:
                break
            if not win_auth_applied:
                try:
                    RedisEngine.apply_runtime_auth(
                        name,
                        config,
                        caps.major_version,
                        tls_bundle=tls_bundle,
                        override_ca_path=started_ca_path,
                    )
                    win_auth_applied = True
                except (OSError, EOFError):
                    if self._stop_event.wait(0.5):
                        aborted_for_shutdown = True
                        break
                    continue
            if (
                self._check_database_responsive_once(
                    name, config, override_ca_path=started_ca_path, override_tls_bundle=tls_bundle
                )
                and proc.poll() is None
            ):
                started = True
                break
            if self._stop_event.wait(0.5):
                aborted_for_shutdown = True
                break

        if not started or aborted_for_shutdown:
            self._terminate_unregistered_process(name, config, proc, socket_file, started_ca_path, tls_bundle)
            if aborted_for_shutdown:
                return False
            details = self._read_tail_from_offset(err_log_path, log_offset)
            raise RuntimeError(
                f"{config.display_engine()} process for {name} failed to start on port {config.port}{details}"
            )

        with self._map_lock:
            if self._stop_event.is_set():
                aborted_for_shutdown = True
            else:
                self.active_processes[name] = proc
                self.active_configs[name] = config.copy()
                if started_ca_path is not None:
                    self.active_ca_paths[name] = started_ca_path
                else:
                    self.active_ca_paths.pop(name, None)
                if tls_bundle is not None:
                    self.active_tls_bundles[name] = tls_bundle
                else:
                    self.active_tls_bundles.pop(name, None)
                if tls_fingerprints is not None:
                    self.active_tls_fingerprints[name] = tls_fingerprints
                else:
                    self.active_tls_fingerprints.pop(name, None)
        if aborted_for_shutdown:
            self._terminate_unregistered_process(name, config, proc, socket_file, started_ca_path, tls_bundle)
            return False
        print(f"Database {name} ({config.display_engine()}) successfully started!")
        return True

    def _start_postgres_database(
        self,
        name: str,
        config: DatabaseConfig,
        data_dir: Path,
        safe_user: str,
    ) -> bool:
        pg_bin_dir = self.get_postgres_binaries_dir()
        if not PostgresEngine.ensure_binaries(pg_bin_dir):
            return False
        pg_exe = PostgresEngine.find_postgres_exe(pg_bin_dir)
        if pg_exe is None:
            raise FileNotFoundError(f"Could not find postgres in {pg_bin_dir / 'bin'}")

        PostgresEngine.initialize_datadir_if_needed(pg_bin_dir, data_dir)

        tls_bundle: TlsBundle | None = None
        tls_fingerprints: tuple[str, str, str] | None = None
        if config.ssl:
            tls_bundle = self.tls_manager.ensure_database_tls(name, config)
            tls_fingerprints = self._read_tls_fingerprints(
                (tls_bundle.ca_path, tls_bundle.server_cert_path, tls_bundle.server_key_path)
            )

        started_ca_path = tls_bundle.ca_path if tls_bundle is not None else None

        if BinaryManager.is_windows():
            # On Windows, postgres.exe rejects Administrator accounts directly, while pg_ctl.exe
            # uses Win32 CreateRestrictedToken to drop admin privileges safely.
            PostgresEngine.write_postgresql_conf(data_dir / "postgresql.conf", config, None, tls_bundle)
            PostgresEngine.write_windows_bootstrap_pg_hba_conf(data_dir / "pg_hba.conf", config)

            err_log_path = self._prepare_error_log(data_dir, filename="postgres_error.log")
            log_offset = err_log_path.stat().st_size if err_log_path.exists() else 0

            LogManager.debug(f"Launching PostgreSQL via pg_ctl for '{name}' at {data_dir.resolve()}")
            pg_pid = PostgresEngine.start_via_pg_ctl(pg_bin_dir, data_dir, err_log_path)
            try:
                if self._stop_event.is_set():
                    PostgresEngine.shutdown(pg_bin_dir, data_dir)
                    PostgresEngine.kill_pid(pg_pid)
                    return False
                PostgresEngine.apply_online_bootstrap_sql(
                    data_dir=data_dir,
                    db_name=name,
                    safe_user=safe_user,
                    password=config.password,
                    config=config,
                    tls_bundle=tls_bundle,
                    override_ca_path=started_ca_path,
                )
                ready = False
                aborted_for_shutdown = False
                for _ in range(20):
                    if self._stop_event.is_set():
                        aborted_for_shutdown = True
                        break
                    if not PostgresEngine.is_pid_alive(pg_pid):
                        break
                    if self._check_database_responsive_once(
                        name, config, override_ca_path=started_ca_path, override_tls_bundle=tls_bundle
                    ):
                        ready = True
                        break
                    if self._stop_event.wait(0.25):
                        aborted_for_shutdown = True
                        break
                if aborted_for_shutdown or not ready:
                    PostgresEngine.shutdown(pg_bin_dir, data_dir)
                    PostgresEngine.kill_pid(pg_pid)
                    if aborted_for_shutdown:
                        return False
                    details = self._read_tail_from_offset(err_log_path, log_offset)
                    raise RuntimeError(
                        f"PostgreSQL process for {name} failed healthcheck on port {config.port}{details}"
                    )
            except Exception:
                PostgresEngine.shutdown(pg_bin_dir, data_dir)
                PostgresEngine.kill_pid(pg_pid)
                raise

            aborted_for_shutdown = False
            with self._map_lock:
                if self._stop_event.is_set():
                    aborted_for_shutdown = True
                else:
                    self.active_processes.pop(name, None)
                    self.active_pg_pids[name] = pg_pid
                    self.active_configs[name] = config.copy()
                    if started_ca_path is not None:
                        self.active_ca_paths[name] = started_ca_path
                    else:
                        self.active_ca_paths.pop(name, None)
                    if tls_bundle is not None:
                        self.active_tls_bundles[name] = tls_bundle
                    else:
                        self.active_tls_bundles.pop(name, None)
                    if tls_fingerprints is not None:
                        self.active_tls_fingerprints[name] = tls_fingerprints
                    else:
                        self.active_tls_fingerprints.pop(name, None)
            if aborted_for_shutdown:
                PostgresEngine.shutdown(pg_bin_dir, data_dir)
                PostgresEngine.kill_pid(pg_pid)
                return False
            print(f"Database {name} (PostgreSQL) successfully started!")
            return True

        PostgresEngine.apply_bootstrap_sql(pg_bin_dir, data_dir, name, safe_user, config.password)

        socket_dir = PostgresEngine.resolve_socket_dir()
        PostgresEngine.write_postgresql_conf(data_dir / "postgresql.conf", config, socket_dir, tls_bundle)
        PostgresEngine.write_pg_hba_conf(data_dir / "pg_hba.conf", config, has_password=bool(config.password))

        err_log_path = self._prepare_error_log(data_dir, filename="postgres_error.log")
        log_offset = err_log_path.stat().st_size if err_log_path.exists() else 0

        LogManager.debug(f"Launching PostgreSQL daemon for '{name}' at {data_dir.resolve()}")
        env = os.environ.copy()
        PostgresEngine.configure_library_environment(env, pg_bin_dir)
        err_log_file = open(err_log_path, "a", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                [str(pg_exe.resolve()), "-D", str(data_dir.resolve())],
                cwd=str(data_dir.resolve()),
                env=env,
                stdout=err_log_file,
                stderr=subprocess.STDOUT,
            )
        finally:
            err_log_file.close()
        started = False
        aborted_for_shutdown = False
        for _ in range(60):
            if self._stop_event.is_set():
                aborted_for_shutdown = True
                break
            if proc.poll() is not None:
                break
            if (
                self._check_database_responsive_once(
                    name, config, override_ca_path=started_ca_path, override_tls_bundle=tls_bundle
                )
                and proc.poll() is None
            ):
                started = True
                break
            if self._stop_event.wait(0.5):
                aborted_for_shutdown = True
                break

        if not started or aborted_for_shutdown:
            self._terminate_unregistered_process(name, config, proc, None, started_ca_path, tls_bundle)
            if aborted_for_shutdown:
                return False
            details = self._read_tail_from_offset(err_log_path, log_offset)
            raise RuntimeError(
                f"PostgreSQL process for {name} failed to start on port {config.port}{details}"
            )

        with self._map_lock:
            if self._stop_event.is_set():
                aborted_for_shutdown = True
            else:
                self.active_processes[name] = proc
                self.active_configs[name] = config.copy()
                if started_ca_path is not None:
                    self.active_ca_paths[name] = started_ca_path
                else:
                    self.active_ca_paths.pop(name, None)
                if tls_bundle is not None:
                    self.active_tls_bundles[name] = tls_bundle
                else:
                    self.active_tls_bundles.pop(name, None)
                if tls_fingerprints is not None:
                    self.active_tls_fingerprints[name] = tls_fingerprints
                else:
                    self.active_tls_fingerprints.pop(name, None)
        if aborted_for_shutdown:
            self._terminate_unregistered_process(name, config, proc, None, started_ca_path, tls_bundle)
            return False
        print(f"Database {name} (PostgreSQL) successfully started!")
        return True

    @staticmethod
    def _terminate_process_tree(proc: subprocess.Popen) -> None:
        if BinaryManager.is_windows():
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                    check=False,
                )
            except Exception:
                pass
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=5)
                except Exception:
                    pass
            return
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=5)
            except Exception:
                pass

    def _wait_windows_redis_exe_unlocked(self) -> None:
        if not BinaryManager.is_windows() or self.redis_binaries_dir is None:
            return
        server_exe = RedisEngine.find_server_exe(self.redis_binaries_dir)
        if server_exe is None:
            return
        for _ in range(20):
            try:
                with open(server_exe, "r+b"):
                    return
            except OSError:
                time.sleep(0.15)

    def _terminate_unregistered_process(
        self,
        name: str,
        config: DatabaseConfig,
        proc: subprocess.Popen,
        socket_file: Path | None,
        ca_path: Path | None,
        tls_bundle: TlsBundle | None,
    ) -> None:
        try:
            if proc.poll() is None:
                if config.is_postgres():
                    PostgresEngine.shutdown(self.get_postgres_binaries_dir(), self.databases_dir / name)
                elif config.is_redis_family():
                    RedisEngine.shutdown(name, config, tls_bundle=tls_bundle, override_ca_path=ca_path)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            if proc.poll() is None:
                self._terminate_process_tree(proc)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        finally:
            if not BinaryManager.is_windows():
                try:
                    if config.is_postgres():
                        PostgresEngine.resolve_socket_file(config.port).unlink(missing_ok=True)
                    elif socket_file is not None:
                        socket_file.unlink(missing_ok=True)
                except OSError:
                    pass
            if config.is_redis_family():
                try:
                    (self.databases_dir / name / "redis.pid").unlink(missing_ok=True)
                except OSError:
                    pass
                if BinaryManager.is_windows():
                    self._wait_windows_redis_exe_unlocked()

    def stop_database(self, name: str) -> None:
        with self._get_db_lock(name):
            with self._map_lock:
                if name not in self.active_processes and name not in self.active_pg_pids:
                    print(f"Database {name} is not running (already stopped).")
                    return
                proc = self.active_processes.pop(name, None)
                pg_pid = self.active_pg_pids.pop(name, None)
                config = self.active_configs.pop(name, None)
                ca_path = self.active_ca_paths.pop(name, None)
                tls_bundle = self.active_tls_bundles.pop(name, None)
                self.active_tls_fingerprints.pop(name, None)
            if proc is None and pg_pid is not None:
                print(f"Stopping database: {name}...")
                try:
                    PostgresEngine.shutdown(self.get_postgres_binaries_dir(), self.databases_dir / name)
                    for _ in range(10):
                        if not PostgresEngine.is_pid_alive(pg_pid):
                            break
                        time.sleep(0.5)
                    if PostgresEngine.is_pid_alive(pg_pid):
                        PostgresEngine.kill_pid(pg_pid)
                except Exception:
                    PostgresEngine.kill_pid(pg_pid)
                print(f"Database {name} stopped.")
                return
            if proc is not None:
                print(f"Stopping database: {name}...")
                try:
                    if config is not None and proc.poll() is None:
                        if config.is_redis_family():
                            LogManager.debug(
                                f"Sending graceful SHUTDOWN SAVE to {config.display_engine()} '{name}' "
                                f"on port {config.port}"
                            )
                            RedisEngine.shutdown(name, config, tls_bundle=tls_bundle, override_ca_path=ca_path)
                        elif config.is_postgres():
                            LogManager.debug(
                                f"Sending graceful pg_ctl fast stop to PostgreSQL '{name}' on port {config.port}"
                            )
                            PostgresEngine.shutdown(self.get_postgres_binaries_dir(), self.databases_dir / name)
                        else:
                            ext = ".exe" if BinaryManager.is_windows() else ""
                            mysqladmin = self.binaries_dir / "bin" / f"mysqladmin{ext}"
                            if not mysqladmin.exists():
                                mysqladmin = self.binaries_dir / "bin" / f"mariadb-admin{ext}"
                            if mysqladmin.exists():
                                LogManager.debug(
                                    f"Sending graceful shutdown to '{name}' via mysqladmin on port {config.port}"
                                )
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
                        self._terminate_process_tree(proc)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                finally:
                    if not BinaryManager.is_windows() and config is not None:
                        try:
                            if config.is_postgres():
                                PostgresEngine.resolve_socket_file(config.port).unlink(missing_ok=True)
                            else:
                                socket_file = resolve_unix_socket_path(config.port, name)
                                socket_file.unlink(missing_ok=True)
                        except Exception:
                            pass
                    if config is not None and config.is_redis_family():
                        try:
                            (self.databases_dir / name / "redis.pid").unlink(missing_ok=True)
                        except Exception:
                            pass
                        if BinaryManager.is_windows():
                            self._wait_windows_redis_exe_unlocked()
                print(f"Database {name} stopped.")

    def stop_all(self) -> None:
        self._stop_event.set()
        if self._watchdog_thread.is_alive() and threading.current_thread() is not self._watchdog_thread:
            self._watchdog_thread.join(timeout=20.0)
        while True:
            with self._map_lock:
                names = list(dict.fromkeys([*self.active_processes.keys(), *self.active_pg_pids.keys()]))
            if not names:
                break
            for name in names:
                self.stop_database(name)
