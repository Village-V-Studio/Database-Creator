import concurrent.futures
import sys
import threading
import time
from typing import Dict, Set

from dbc.config.manager import ConfigManager
from dbc.core.backup_manager import BackupManager
from dbc.core.trash_manager import TrashManager


class Scheduler:
    RETRY_BACKOFF_MINUTES = 15.0
    TRASH_CLEANUP_INTERVAL_SECONDS = 3600.0

    def __init__(
        self,
        config_manager: ConfigManager,
        backup_manager: BackupManager,
        trash_manager: TrashManager | None = None,
    ):
        self.config_manager = config_manager
        self.backup_manager = backup_manager
        self.trash_manager = trash_manager or TrashManager()
        self._stop_event = threading.Event()
        self._backup_executor = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        self._last_backup_times: Dict[str, float] = {}
        self._last_attempt_times: Dict[str, float] = {}
        self._last_trash_cleanup: float = 0.0
        self._active_backups: Set[str] = set()
        self._futures: Set[concurrent.futures.Future] = set()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self.trash_manager.cleanup_expired_trash()
        self._last_trash_cleanup = time.time()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="dbc-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            pending = set(self._futures)
        if pending:
            concurrent.futures.wait(pending, timeout=30.0)
        self._backup_executor.shutdown(wait=False, cancel_futures=True)

    def _loop(self) -> None:
        while not self._stop_event.wait(60.0):
            self._check_backups()

    def _check_backups(self) -> None:
        try:
            config = self.config_manager.get_config()
            if not config:
                return
            now = time.time()
            if (now - self._last_trash_cleanup) >= self.TRASH_CLEANUP_INTERVAL_SECONDS:
                self.trash_manager.cleanup_expired_trash()
                self._last_trash_cleanup = now
            for db_name, db_config in config.databases.items():
                if not db_config or not db_config.auto_backup:
                    continue
                if not self.backup_manager.is_database_running(db_name):
                    continue

                last_attempt = self._last_attempt_times.get(db_name)
                if last_attempt is not None and (now - last_attempt) / 60.0 < self.RETRY_BACKOFF_MINUTES:
                    continue

                has_pending = self.backup_manager.has_pending_upload(db_name)
                last_backup = self._last_backup_times.get(db_name)
                if last_backup is None or has_pending:
                    disk_last = self.backup_manager.get_latest_backup_time(db_name)
                    if disk_last is not None and (last_backup is None or disk_last > last_backup):
                        last_backup = disk_last
                        self._last_backup_times[db_name] = disk_last

                elapsed_minutes = (now - last_backup) / 60.0 if last_backup is not None else float("inf")
                interval_minutes = max(1, db_config.backup_interval) * 60.0
                due_full_backup = last_backup is None or elapsed_minutes >= interval_minutes
                due_upload_retry = (not due_full_backup) and has_pending
                if due_full_backup or due_upload_retry:
                    with self._lock:
                        if db_name in self._active_backups or self._stop_event.is_set():
                            continue
                        self._active_backups.add(db_name)

                    def _task(n=db_name, dc=db_config, ac=config, full=due_full_backup):
                        try:
                            if full:
                                if self.backup_manager.run_backup(n, dc, ac, False):
                                    self._last_backup_times[n] = time.time()
                                elif self.backup_manager.has_pending_upload(n):
                                    disk_after = self.backup_manager.get_latest_backup_time(n)
                                    if disk_after is not None:
                                        self._last_backup_times[n] = disk_after
                            else:
                                self.backup_manager.retry_pending_upload(n, ac)
                        finally:
                            with self._lock:
                                self._last_attempt_times[n] = time.time()
                                self._active_backups.discard(n)

                    fut = self._backup_executor.submit(_task)
                    with self._lock:
                        self._futures.add(fut)
                    fut.add_done_callback(lambda f: self._discard_future(f))
        except Exception as e:
            print(f"Error during scheduled backup check: {e}", file=sys.stderr)

    def _discard_future(self, fut: concurrent.futures.Future) -> None:
        with self._lock:
            self._futures.discard(fut)
