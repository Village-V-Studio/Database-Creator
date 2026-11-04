import getpass
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict

from dbc.config.manager import AppConfig, DatabaseConfig
from dbc.core.binary_manager import BinaryManager
from dbc.core.log_manager import LogManager


class DatabaseManager:
    def __init__(self, app_config: AppConfig | None = None):
        self.active_processes: Dict[str, subprocess.Popen] = {}
        self.active_configs: Dict[str, DatabaseConfig] = {}
        self.last_known_passwords: Dict[str, str] = {}
        self.databases_dir = Path("databases")
        self.databases_dir.mkdir(parents=True, exist_ok=True)
        self.binaries_dir = BinaryManager.resolve_binaries_dir(Path("mariaDB_binaries"))
        BinaryManager.ensure_binaries(self.binaries_dir)
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._cleanup_zombies()
        self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True, name="dbc-watchdog")
        self._watchdog_thread.start()

    @staticmethod
    def resolve_connect_host(configured_ip: str | None) -> str:
        if not configured_ip or not configured_ip.strip():
            return "127.0.0.1"
        ip = configured_ip.strip()
        if ip in ("0.0.0.0", "%", "localhost", "127.0.0.1", "::", "::1"):
            return "127.0.0.1"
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
                        f"Get-CimInstance Win32_Process | Where-Object {{ $_.CommandLine -and $_.CommandLine.Contains('{safe_marker}') -and ($_.Name -like 'mysqld*' -or $_.Name -like 'mariadbd*') }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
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
                    if is_db_bin and target_marker in args:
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
    def _is_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except Exception:
            return False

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
            for name, config in list(self.active_configs.items()):
                if self._stop_event.is_set():
                    return
                LogManager.debug(f"Watchdog checking database '{name}' on port {config.port}...")
                if not self._is_database_alive(name, config):
                    with self._lock:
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

    def _initialize_datadir_if_needed(self, data_dir: Path) -> None:
        self._recover_misplaced_datadir_if_needed(data_dir)
        mysql_sys_dir = data_dir / "mysql"
        if mysql_sys_dir.is_dir() and any(mysql_sys_dir.iterdir()):
            LogManager.debug(f"Data directory '{data_dir}' is already initialized.")
            return

        LogManager.debug(f"Initializing new MariaDB data directory at: {data_dir.resolve()}")
        data_dir.mkdir(parents=True, exist_ok=True)

        ext = ".exe" if BinaryManager.is_windows() else ""
        bin_dir = self.binaries_dir / "bin"
        scripts_dir = self.binaries_dir / "scripts"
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

        fd, cnf_path_str = tempfile.mkstemp(prefix="dbc_sql_", suffix=".cnf")
        cnf_path = Path(cnf_path_str)
        try:
            if os.name != "nt":
                os.chmod(cnf_path, stat.S_IRUSR | stat.S_IWUSR)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("[client]\n")
                if password:
                    escaped = password.replace("\\", "\\\\").replace('"', '\\"')
                    f.write(f'password="{escaped}"\n')

            cmd = [
                str(mysql_exe.resolve()),
                f"--defaults-file={cnf_path.resolve()}",
                "--protocol=tcp",
                "-h", host,
                "-P", str(port),
                "-u", admin_user,
                "-e", sql,
            ]
            env = os.environ.copy()
            BinaryManager.configure_library_environment(env, self.binaries_dir)
            res = subprocess.run(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
            if res.returncode != 0:
                raise RuntimeError(f"SQL exited with code {res.returncode}")
        finally:
            cnf_path.unlink(missing_ok=True)

    def start_database(self, name: str, config: DatabaseConfig) -> bool:
        with self._lock:
            if self._stop_event.is_set():
                return False
            if self.is_running(name):
                print(f"Database {name} is already running.")
                return True
            self.active_processes.pop(name, None)
            self.active_configs.pop(name, None)

            if not re.match(r"^[a-zA-Z0-9_-]+$", name):
                print(f"Invalid database name: '{name}'. Only alphanumeric characters, hyphens, and underscores are allowed.", file=sys.stderr)
                return False
            if not (1 <= config.port <= 65535):
                print(f"Invalid port for database '{name}': {config.port}", file=sys.stderr)
                return False

            for other_name, other_cfg in self.active_configs.items():
                if other_name != name and other_cfg.port == config.port:
                    print(
                        f"Failed to start database {name}: Port {config.port} is already in use by active database '{other_name}'.",
                        file=sys.stderr,
                    )
                    return False

            try:
                print(f"Starting database: {name} on port {config.port}...")
                if not self.active_processes:
                    if not BinaryManager.ensure_binaries(self.binaries_dir):
                        return False
                BinaryManager.ensure_executable_permissions(self.binaries_dir)

                bind_ip = config.ip if config.ip else "127.0.0.1"
                if not re.match(r"^[a-zA-Z0-9.:_-]+$", bind_ip) and bind_ip != "%":
                    raise ValueError("Invalid IP address or hostname in config.")
                connect_host = self.resolve_connect_host(bind_ip)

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

                pid_file = data_dir / "mysql.pid"
                err_log_path = data_dir / "mariadb_error.log"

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
                    socket_file = Path(tempfile.gettempdir()) / f"dbc_{config.port}_{name}.sock"
                    cmd.append(f"--socket={socket_file}")

                if bind_ip != "%":
                    cmd.append(f"--bind-address={bind_ip}")

                LogManager.debug(f"Launching MariaDB daemon: {' '.join(cmd)}")
                env = os.environ.copy()
                BinaryManager.configure_library_environment(env, self.binaries_dir)
                err_log_file = open(err_log_path, "w", encoding="utf-8")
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
                    details = ""
                    if err_log_path.exists():
                        lines = err_log_path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
                        if lines:
                            details = "\n" + "\n".join(lines[-8:])
                    raise RuntimeError(f"Database process for {name} failed to start on port {config.port}{details}")

                if not re.match(r"^[a-zA-Z0-9_]+$", config.username):
                    proc.kill()
                    raise ValueError("Username must only contain alphanumeric characters and underscores.")

                safe_user = config.username
                safe_pass = config.password.replace("\\", "\\\\").replace("'", "''")
                grant_host = "%" if bind_ip == "0.0.0.0" else bind_ip

                sql_parts = [
                    f"CREATE DATABASE IF NOT EXISTS `{name}`;",
                    "DELETE FROM mysql.user WHERE User='';",
                ]
                if safe_user != "root" or len(config.password) > 0:
                    for host in (grant_host, "127.0.0.1", "localhost"):
                        sql_parts.append(f"CREATE USER IF NOT EXISTS '{safe_user}'@'{host}' IDENTIFIED BY '{safe_pass}';")
                        sql_parts.append(f"GRANT ALL PRIVILEGES ON `{name}`.* TO '{safe_user}'@'{host}';")
                        sql_parts.append(f"ALTER USER IF EXISTS '{safe_user}'@'{host}' IDENTIFIED BY '{safe_pass}';")
                        sql_parts.append(f"GRANT RELOAD, SHUTDOWN, LOCK TABLES, PROCESS, SUPER, BINLOG MONITOR ON *.* TO '{safe_user}'@'{host}';")
                    if len(config.password) > 0:
                        for r_host in ("localhost", "127.0.0.1", "::1"):
                            sql_parts.append(f"ALTER USER IF EXISTS 'root'@'{r_host}' IDENTIFIED BY '{safe_pass}';")
                sql_parts.append("FLUSH PRIVILEGES;")
                sql = " ".join(sql_parts)

                sys_user = getpass.getuser()
                admin_candidates = ["root", safe_user] if BinaryManager.is_windows() else [sys_user, "root", safe_user]
                pass_candidates: list[str | None] = [None]
                prev_pw = self.last_known_passwords.get(name)
                if prev_pw and prev_pw not in pass_candidates:
                    pass_candidates.append(prev_pw)
                if config.password and config.password not in pass_candidates:
                    pass_candidates.append(config.password)

                privileges_updated = False
                for admin_user in admin_candidates:
                    for pw in pass_candidates:
                        try:
                            self._execute_sql_securely(connect_host, config.port, sql, admin_user, pw)
                            LogManager.debug(f"Privileges configured for '{name}' using user '{admin_user}'")
                            privileges_updated = True
                            break
                        except Exception:
                            continue
                    if privileges_updated:
                        break

                if not privileges_updated:
                    print("Warning: Failed to update user privileges. If you changed the password in config, you might need to update it manually.", file=sys.stderr)
                elif config.password:
                    self.last_known_passwords[name] = config.password

                self.active_processes[name] = proc
                self.active_configs[name] = config
                print(f"Database {name} successfully started!")
                return True
            except Exception as e:
                print(f"Failed to start database {name}: {e}", file=sys.stderr)
                return False

    def stop_database(self, name: str) -> None:
        with self._lock:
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
                            fd, cnf_str = tempfile.mkstemp(prefix="myadmin_", suffix=".cnf")
                            cnf = Path(cnf_str)
                            try:
                                if os.name != "nt":
                                    os.chmod(cnf, stat.S_IRUSR | stat.S_IWUSR)
                                with os.fdopen(fd, "w", encoding="utf-8") as f:
                                    f.write("[client]\n")
                                    if config.password:
                                        escaped = config.password.replace("\\", "\\\\").replace('"', '\\"')
                                        f.write(f'password="{escaped}"\n')
                                LogManager.debug(f"Sending graceful shutdown to '{name}' via mysqladmin on port {config.port}")
                                env = os.environ.copy()
                                BinaryManager.configure_library_environment(env, self.binaries_dir)
                                subprocess.run(
                                    [
                                        str(mysqladmin.resolve()),
                                        f"--defaults-file={cnf.resolve()}",
                                        "--protocol=tcp",
                                        "-u", config.username or "root",
                                        f"--port={config.port}",
                                        "-h", connect_host,
                                        "shutdown",
                                    ],
                                    env=env,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL,
                                    timeout=10,
                                    check=False,
                                )
                            finally:
                                cnf.unlink(missing_ok=True)
                        else:
                            try:
                                self._execute_sql_securely(
                                    connect_host,
                                    config.port,
                                    "SHUTDOWN;",
                                    config.username or "root",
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
                        socket_file = Path(tempfile.gettempdir()) / f"dbc_{config.port}_{name}.sock"
                        socket_file.unlink(missing_ok=True)
                print(f"Database {name} stopped.")

    def stop_all(self) -> None:
        self._stop_event.set()
        with self._lock:
            for name in list(self.active_processes.keys()):
                self.stop_database(name)
