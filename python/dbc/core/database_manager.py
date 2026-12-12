import getpass
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Dict

from dbc.config.manager import AppConfig, DatabaseConfig
from dbc.core.binary_manager import BinaryManager
from dbc.core.log_manager import LogManager
from dbc.core.security import (
    escape_sql_literal,
    mariadb_client_auth,
    resolve_unix_socket_path,
    secure_path,
)


class DatabaseManager:
    MAX_ERROR_LOG_BYTES = 10 * 1024 * 1024
    INIT_MARKER_NAME = ".dbc_initializing"

    def __init__(self, app_config: AppConfig | None = None):
        self.active_processes: Dict[str, subprocess.Popen] = {}
        self.active_configs: Dict[str, DatabaseConfig] = {}
        self.databases_dir = Path("databases")
        self.databases_dir.mkdir(parents=True, exist_ok=True)
        secure_path(self.databases_dir, is_dir=True)
        self.binaries_dir = BinaryManager.resolve_binaries_dir(Path("mariaDB_binaries"))
        BinaryManager.ensure_binaries(self.binaries_dir)
        self._map_lock = threading.Lock()
        self._db_locks: Dict[str, threading.RLock] = {}
        self._starting_ports: Dict[int, str] = {}
        self._stop_event = threading.Event()
        self._cleanup_zombies()
        self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True, name="dbc-watchdog")
        self._watchdog_thread.start()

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
                    ["ps", "-eo", "pid=,comm=,args="],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                for line in res.stdout.splitlines():
                    parts = line.strip().split(None, 2)
                    if len(parts) < 3:
                        continue
                    pid_str, comm, args = parts[0], parts[1].lower(), parts[2]
                    if not pid_str.isdigit() or int(pid_str) == os.getpid():
                        continue
                    is_db_bin = any(
                        comm.endswith(b) or args.split()[0].lower().endswith(b)
                        for b in ("mariadbd", "mysqld")
                    )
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

    def _check_database_responsive_once(self, config: DatabaseConfig) -> bool:
        host = self.resolve_connect_host(config.ip)
        ext = ".exe" if BinaryManager.is_windows() else ""
        mysqladmin = self.binaries_dir / "bin" / f"mysqladmin{ext}"
        if not mysqladmin.exists():
            mysqladmin = self.binaries_dir / "bin" / f"mariadb-admin{ext}"
        if mysqladmin.exists():
            try:
                env = os.environ.copy()
                BinaryManager.configure_library_environment(env, self.binaries_dir)
                res = subprocess.run(
                    [
                        str(mysqladmin.resolve()),
                        "--connect-timeout=3",
                        "--protocol=tcp",
                        "-h", host,
                        f"--port={config.port}",
                        "ping",
                    ],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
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
        if self._check_database_responsive_once(config):
            return True
        time.sleep(1.5)
        if proc is not None and proc.poll() is not None:
            return False
        return self._check_database_responsive_once(config)

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(30.0):
            with self._map_lock:
                items = list(self.active_configs.items())
            for name, config in items:
                if self._stop_event.is_set():
                    return
                LogManager.debug(f"Watchdog checking database '{name}' on port {config.port}...")
                if not self._is_database_alive(name, config):
                    with self._get_db_lock(name):
                        if name not in self.active_configs or self._stop_event.is_set():
                            continue
                        print(f"\n[WATCHDOG] WARNING: Database '{name}' on port {config.port} has crashed or hung!", file=sys.stderr)
                        print(f"[WATCHDOG] Attempting to restart database '{name}'...", file=sys.stderr)
                        self.stop_database(name)
                        if self.start_database(name, config):
                            print(f"[WATCHDOG] SUCCESS: Database '{name}' was successfully recovered!")
                        else:
                            print(f"[WATCHDOG] ERROR: FAILED to recover database '{name}'. It will remain disabled.", file=sys.stderr)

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

    def _initialize_datadir_if_needed(self, data_dir: Path) -> None:
        self._recover_misplaced_datadir_if_needed(data_dir)
        init_marker = data_dir / self.INIT_MARKER_NAME
        if init_marker.exists():
            print(
                f"[DatabaseManager] Detected incomplete initialization for '{data_dir.name}' "
                "from an unexpected interruption. Cleaning up and re-initializing..."
            )
            self._clean_partial_init_dir(data_dir)

        mysql_sys_dir = data_dir / "mysql"
        if mysql_sys_dir.is_dir() and any(mysql_sys_dir.iterdir()):
            LogManager.debug(f"Data directory '{data_dir}' is already initialized.")
            return

        LogManager.debug(f"Initializing new MariaDB data directory at: {data_dir.resolve()}")
        data_dir.mkdir(parents=True, exist_ok=True)
        secure_path(data_dir, is_dir=True)
        init_marker.write_text("initializing\n", encoding="utf-8")
        secure_path(init_marker, is_dir=False)

        self._run_db_installer(data_dir)
        if (data_dir / "mysql").is_dir():
            init_marker.unlink(missing_ok=True)

    def _run_db_installer(self, data_dir: Path) -> None:
        ext = ".exe" if BinaryManager.is_windows() else ""
        bin_dir = self.binaries_dir / "bin"
        env = os.environ.copy()
        BinaryManager.configure_library_environment(env, self.binaries_dir)

        if BinaryManager.is_windows():
            for exe_name in ("mysql_install_db.exe", "mariadb-install-db.exe"):
                installer = bin_dir / exe_name
                if installer.exists():
                    LogManager.debug(f"Running Windows DB installer: {installer.resolve()} --datadir={data_dir.resolve()}")
                    res = subprocess.run(
                        [str(installer.resolve()), f"--datadir={data_dir.resolve()}"],
                        cwd=str(self.binaries_dir.resolve()),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=120,
                        check=False,
                    )
                    if (data_dir / "mysql").is_dir():
                        LogManager.debug("Windows DB initialization completed successfully.")
                        return
                    raise RuntimeError(f"Failed to initialize MariaDB data directory: {res.stderr or res.stdout}")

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
                if (data_dir / "mysql").is_dir():
                    LogManager.debug("POSIX DB initialization completed successfully.")
                    return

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
        if not (data_dir / "mysql").is_dir():
            raise RuntimeError(f"Database initialization failed: {res.stderr or res.stdout}")

    def _execute_sql_securely(self, host: str, port: int, sql: str, admin_user: str, password: str | None) -> None:
        ext = ".exe" if BinaryManager.is_windows() else ""
        mysql_exe = self.binaries_dir / "bin" / f"mariadb{ext}"
        if not mysql_exe.exists():
            mysql_exe = self.binaries_dir / "bin" / f"mysql{ext}"

        env = os.environ.copy()
        BinaryManager.configure_library_environment(env, self.binaries_dir)
        with mariadb_client_auth(password, env) as (auth_args, pass_fds):
            cmd = [
                str(mysql_exe.resolve()),
                *auth_args,
                "--protocol=tcp",
                "-h", host,
                "-P", str(port),
                "-u", admin_user,
                "-e", sql,
            ]
            run_kwargs = {"pass_fds": pass_fds} if pass_fds else {}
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
    def _build_bootstrap_sql(db_name: str, safe_user: str, password: str, clean_bind_ip: str) -> str:
        safe_pass = escape_sql_literal(password or "")
        sys_user = getpass.getuser()
        try:
            local_hostname = socket.gethostname()
        except Exception:
            local_hostname = ""
        grant_host = "%" if clean_bind_ip in ("0.0.0.0", "%", "::") else clean_bind_ip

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
        if local_hostname and local_hostname not in ("localhost", "127.0.0.1", "::1"):
            lines.append(f"DROP USER IF EXISTS 'root'@'{escape_sql_literal(local_hostname)}';")
        lines.append("DELETE FROM mysql.global_priv WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');")
        if sys_user.lower() != "root" and sys_user.lower() != safe_user.lower():
            esc_sys = escape_sql_literal(sys_user)
            lines.append(f"DROP USER IF EXISTS '{esc_sys}'@'localhost';")
            lines.append(f"DELETE FROM mysql.global_priv WHERE User='{esc_sys}';")
        lines.append("FLUSH PRIVILEGES;")

        root_hosts = ["localhost", "127.0.0.1", "::1"]
        if clean_bind_ip not in ("0.0.0.0", "%", "::", "localhost", "127.0.0.1", "::1"):
            root_hosts.append(clean_bind_ip)
        for h in root_hosts:
            eh = escape_sql_literal(h)
            lines.append(f"CREATE USER IF NOT EXISTS 'root'@'{eh}' IDENTIFIED BY '{safe_pass}';")
            lines.append(f"ALTER USER IF EXISTS 'root'@'{eh}' IDENTIFIED BY '{safe_pass}';")
            lines.append(f"GRANT ALL PRIVILEGES ON *.* TO 'root'@'{eh}' WITH GRANT OPTION;")

        if safe_user.lower() == "root":
            if grant_host == "%":
                lines.append(f"CREATE USER IF NOT EXISTS 'root'@'%' IDENTIFIED BY '{safe_pass}';")
                lines.append(f"ALTER USER IF EXISTS 'root'@'%' IDENTIFIED BY '{safe_pass}';")
                lines.append(f"GRANT ALL PRIVILEGES ON `{db_name}`.* TO 'root'@'%';")
        else:
            app_hosts: list[str] = []
            for h in (grant_host, "127.0.0.1", "localhost", "::1"):
                if h not in app_hosts:
                    app_hosts.append(h)
            for h in app_hosts:
                eh = escape_sql_literal(h)
                lines.append(f"CREATE USER IF NOT EXISTS '{safe_user}'@'{eh}' IDENTIFIED BY '{safe_pass}';")
                lines.append(f"ALTER USER IF EXISTS '{safe_user}'@'{eh}' IDENTIFIED BY '{safe_pass}';")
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
    ) -> None:
        sql = self._build_bootstrap_sql(db_name, safe_user, password, clean_bind_ip)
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

            if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
                print(f"Invalid database name: '{name}'. Only alphanumeric characters, hyphens, and underscores are allowed.", file=sys.stderr)
                return False
            if not (1 <= config.port <= 65535):
                print(f"Invalid port for database '{name}': {config.port}", file=sys.stderr)
                return False

            safe_user = config.username or "root"
            if not re.fullmatch(r"[a-zA-Z0-9_]+", safe_user):
                print(f"Invalid username for database '{name}': must only contain alphanumeric characters and underscores.", file=sys.stderr)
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

                ext = ".exe" if BinaryManager.is_windows() else ""
                mysqld = self.binaries_dir / "bin" / f"mariadbd{ext}"
                if not mysqld.exists():
                    mysqld = self.binaries_dir / "bin" / f"mysqld{ext}"
                if not mysqld.exists():
                    raise FileNotFoundError(f"Could not find mariadbd or mysqld in {self.binaries_dir / 'bin'}")

                self._apply_bootstrap_sql(data_dir, mysqld, name, safe_user, config.password, clean_bind_ip)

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
                if not BinaryManager.is_windows():
                    socket_file = resolve_unix_socket_path(config.port, name)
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

                started = False
                for _ in range(60):
                    if proc.poll() is not None:
                        break
                    if self._check_database_responsive_once(config) and proc.poll() is None:
                        started = True
                        break
                    time.sleep(0.5)

                if not started:
                    proc.kill()
                    details = self._read_tail_from_offset(err_log_path, log_offset)
                    raise RuntimeError(f"Database process for {name} failed to start on port {config.port}{details}")

                with self._map_lock:
                    self.active_processes[name] = proc
                    self.active_configs[name] = config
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
            if proc is not None:
                print(f"Stopping database: {name}...")
                try:
                    if config is not None and proc.poll() is None:
                        connect_host = self.resolve_connect_host(config.ip)
                        ext = ".exe" if BinaryManager.is_windows() else ""
                        mysqladmin = self.binaries_dir / "bin" / f"mysqladmin{ext}"
                        if not mysqladmin.exists():
                            mysqladmin = self.binaries_dir / "bin" / f"mariadb-admin{ext}"
                        if mysqladmin.exists():
                            LogManager.debug(f"Sending graceful shutdown to '{name}' via mysqladmin on port {config.port}")
                            env = os.environ.copy()
                            BinaryManager.configure_library_environment(env, self.binaries_dir)
                            with mariadb_client_auth(config.password, env) as (auth_args, pass_fds):
                                run_kwargs = {"pass_fds": pass_fds} if pass_fds else {}
                                subprocess.run(
                                    [
                                        str(mysqladmin.resolve()),
                                        *auth_args,
                                        "--protocol=tcp",
                                        "-u", "root",
                                        f"--port={config.port}",
                                        "-h", connect_host,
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
                                    connect_host,
                                    config.port,
                                    "SHUTDOWN;",
                                    "root",
                                    config.password,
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
