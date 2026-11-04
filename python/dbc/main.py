import atexit
import os
import pkgutil
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

from dbc.config.manager import AppConfig, ConfigManager
from dbc.console.manager import ConsoleManager
from dbc.core.backup_manager import BackupManager
from dbc.core.database_manager import DatabaseManager
from dbc.core.log_manager import LogManager
from dbc.core.scheduler import Scheduler


def get_version() -> str:
    try:
        data = pkgutil.get_data("dbc", "VERSION")
        if data:
            v = data.decode("utf-8").strip()
            if v:
                return v
    except Exception:
        pass

    for candidate in (Path("VERSION"), Path("../VERSION"), Path("../../VERSION")):
        if candidate.is_file():
            try:
                v = candidate.read_text(encoding="utf-8").strip()
                if v:
                    return v
            except Exception:
                pass
    return "UNKNOWN"


def _fix_working_directory() -> None:
    try:
        if Path("config.toml").is_file():
            return
        if getattr(sys, "frozen", False):
            os.chdir(Path(sys.executable).resolve().parent)
        elif sys.argv and sys.argv[0]:
            main_file = Path(sys.argv[0]).resolve()
            if main_file.is_file() and main_file.suffix.lower() == ".pyz":
                os.chdir(main_file.parent)
    except Exception:
        pass


def _acquire_app_lock(lock_path: Path):
    lock_file = open(lock_path, "a+", encoding="utf-8")
    try:
        if os.name == "nt":
            import msvcrt
            lock_file.seek(0)
            if lock_path.stat().st_size == 0:
                lock_file.write("1")
                lock_file.flush()
                lock_file.seek(0)
            msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock_file
    except Exception:
        try:
            lock_file.close()
        except Exception:
            pass
        print("[CRITICAL] Another instance of Database Creator is already running in this directory.", file=sys.stderr)
        print("Only one instance is allowed to prevent database corruption and port conflicts.", file=sys.stderr)
        sys.exit(1)


def _check_rclone(config: AppConfig) -> None:
    btype = config.backup_type.lower()
    if btype not in ("google-drive", "gdrive", "server"):
        return
    rclone_path = config.google_drive.rclone_path or "rclone"
    p = Path(rclone_path)
    if p.name not in ("rclone", "rclone.exe") or (
        rclone_path not in ("rclone", "rclone.exe") and not (p.is_absolute() and p.exists())
    ):
        print("\n[WARNING] Security: rclone-path must be 'rclone', 'rclone.exe', or a valid absolute path.")
        print("[WARNING] Cloud/remote backups will be disabled.\n")
        return
    try:
        res = subprocess.run([rclone_path, "version"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        if res.returncode == 0:
            print("Rclone detected! Cloud backups are available.")
        else:
            raise RuntimeError()
    except Exception:
        print("\n[WARNING] 'rclone' is not installed or not found in PATH!")
        print("[WARNING] Cloud/remote backups will not work.")
        print("[WARNING] Local encrypted .zip backups will still be created.\n")


def main() -> int:
    _fix_working_directory()
    lock_handle = None
    lock_path = Path("dbc.lock")

    try:
        print(f"Starting Database Creator v{get_version()}...")
        lock_handle = _acquire_app_lock(lock_path)

        config_manager = ConfigManager()
        config_manager.load_config()
        config = config_manager.get_config()

        tz_name = config.time_zone.strip()
        if tz_name.upper() != "UTC":
            try:
                from zoneinfo import ZoneInfo
                ZoneInfo(tz_name)
            except Exception:
                print(f"[CRITICAL] Invalid time-zone in config.toml: '{config.time_zone}'", file=sys.stderr)
                print("Please specify a valid IANA time zone (e.g. 'Europe/Kyiv' or 'UTC').", file=sys.stderr)
                try:
                    lock_handle.close()
                    lock_path.unlink(missing_ok=True)
                except Exception:
                    pass
                sys.exit(1)

        os.environ["TZ"] = tz_name
        if hasattr(time, "tzset"):
            try:
                time.tzset()
            except Exception:
                pass

        LogManager.init(config.logs, config.log_level)
        print(f"Current timezone set to: {config.time_zone}")
        print(f"Log level set to: {config.log_level.upper()}")

        _check_rclone(config)

        db_manager = DatabaseManager(config)
        backup_manager = BackupManager(db_manager)
        scheduler = Scheduler(config_manager, backup_manager)

        shutting_down = False

        def _shutdown():
            nonlocal shutting_down
            if not shutting_down:
                shutting_down = True
                print("\n[SHUTDOWN] Stopping scheduler and active databases safely...")
                scheduler.stop()
                db_manager.stop_all()
                try:
                    if lock_handle is not None:
                        lock_handle.close()
                    lock_path.unlink(missing_ok=True)
                except Exception:
                    pass

        def _sig_handler(sig, frame):
            if not shutting_down:
                sys.exit(0)

        atexit.register(_shutdown)
        signal.signal(signal.SIGTERM, _sig_handler)
        if hasattr(signal, "SIGHUP"):
            signal.signal(signal.SIGHUP, _sig_handler)
        if hasattr(signal, "SIGBREAK"):
            signal.signal(signal.SIGBREAK, _sig_handler)

        for db_name, db_cfg in config.databases.items():
            if db_cfg.auto_start:
                db_manager.start_database(db_name, db_cfg)

        scheduler.start()

        console = ConsoleManager(config_manager, db_manager, backup_manager)
        console.start()

        _shutdown()
        print("Goodbye!")
        return 0
    except SystemExit:
        raise
    except Exception as e:
        print(f"\n[FATAL ERROR] An unexpected error occurred: {e}", file=sys.stderr)
        traceback.print_exc()
        if sys.stdin and sys.stdin.isatty():
            try:
                input("\nPress Enter to exit...")
            except Exception:
                pass
        return 1
