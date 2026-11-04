import concurrent.futures
import sys
import threading
import time
from typing import Dict, Set

from dbc.config.manager import ConfigManager
from dbc.core.backup_manager import BackupManager


class Scheduler:
    def __init__(self, config_manager: ConfigManager, backup_manager: BackupManager):
        self.config_manager = config_manager
        self.backup_manager = backup_manager
        self._stop_event = threading.Event()
        self._backup_executor = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        self._last_backup_times: Dict[str, float] = {}
        self._active_backups: Set[str] = set()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, daemon=True, name="dbc-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._backup_executor.shutdown(wait=True)

    def _loop(self) -> None:
        while not self._stop_event.wait(60.0):
            self._check_backups()

    def _check_backups(self) -> None:
        try:
            config = self.config_manager.get_config()
            if not config:
                return
            now = time.time()
            for db_name, db_config in config.databases.items():
                if not db_config or not db_config.auto_backup:
                    continue
                if not self.backup_manager.is_database_running(db_name):
                    continue

                last_backup = self._last_backup_times.get(db_name)
                if last_backup is None:
                    disk_last = self.backup_manager.get_latest_backup_time(db_name)
                    if disk_last is not None:
                        last_backup = disk_last
                        self._last_backup_times[db_name] = disk_last

                elapsed_minutes = (now - last_backup) / 60.0 if last_backup is not None else float("inf")
                interval_minutes = max(1, db_config.backup_interval) * 60.0
                if elapsed_minutes >= interval_minutes:
                    with self._lock:
                        if db_name in self._active_backups:
                            continue
                        self._active_backups.add(db_name)

                    def _task(n=db_name, dc=db_config, ac=config):
                        try:
                            if self.backup_manager.run_backup(n, dc, ac, False):
                                self._last_backup_times[n] = time.time()
                        finally:
                            with self._lock:
                                self._active_backups.discard(n)

                    self._backup_executor.submit(_task)
        except Exception as e:
            print(f"Error during scheduled backup check: {e}", file=sys.stderr)
