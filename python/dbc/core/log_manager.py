import datetime
import re
import shutil
import sys
import threading
from pathlib import Path


class LogManager:
    LOG_DIR = Path("logs")
    LATEST_LOG = LOG_DIR / "latest.log"
    _lock = threading.Lock()
    _log_file = None
    _log_level = "warn"
    _main_thread_id: int | None = None
    _current_log_date: datetime.date | None = None
    _logs_enabled: bool = False
    in_prompt = False

    LEVEL_WEIGHTS = {
        "debug": 10,
        "info": 20,
        "warn": 30,
        "warning": 30,
        "error": 40,
    }

    @classmethod
    def set_log_level(cls, level: str) -> None:
        if level:
            cls._log_level = level.strip().lower()

    @classmethod
    def is_debug(cls) -> bool:
        return cls.LEVEL_WEIGHTS.get(cls._log_level, 30) <= 10

    @classmethod
    def debug(cls, message: str) -> None:
        if cls.is_debug():
            print(f"[DEBUG] {message}")

    @classmethod
    def log_command(cls, cmd_line: str) -> None:
        with cls._lock:
            cls._ensure_daily_rotation_locked()
            if cls._log_file:
                try:
                    cls._log_file.write(f"> {cmd_line}\n")
                    cls._log_file.flush()
                except Exception:
                    pass

    @classmethod
    def init(cls, enable_logs: bool, log_level: str = "warn") -> None:
        cls._main_thread_id = threading.get_ident()
        cls.set_log_level(log_level)
        cls._logs_enabled = enable_logs
        if not enable_logs:
            return
        cls.LOG_DIR.mkdir(parents=True, exist_ok=True)
        with cls._lock:
            cls._rotate_if_new_day()
            try:
                cls._current_log_date = datetime.date.today()
                if cls.LATEST_LOG.exists() and cls.LATEST_LOG.stat().st_size > 0:
                    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    sep = (
                        "\n============================================================\n"
                        f"  NEW SESSION STARTED AT: {now_str}\n"
                        "============================================================\n"
                    )
                    with open(cls.LATEST_LOG, "a", encoding="utf-8") as f:
                        f.write(sep)

                cls._log_file = open(cls.LATEST_LOG, "a", encoding="utf-8", buffering=1)
                sys.stdout = _DualStream(sys.__stdout__, is_err=False)
                sys.stderr = _DualStream(sys.__stderr__, is_err=True)
            except Exception as e:
                print(f"Failed to initialize file logger: {e}", file=sys.__stderr__)

    @classmethod
    def _ensure_daily_rotation_locked(cls) -> None:
        if not cls._logs_enabled or cls._log_file is None:
            return
        today = datetime.date.today()
        if cls._current_log_date is not None and cls._current_log_date != today:
            try:
                cls._log_file.flush()
                cls._log_file.close()
            except Exception:
                pass
            cls._log_file = None
            cls._rotate_archive_for_date(cls._current_log_date)
            try:
                cls._current_log_date = today
                cls._log_file = open(cls.LATEST_LOG, "a", encoding="utf-8", buffering=1)
            except Exception:
                pass

    @classmethod
    def _rotate_if_new_day(cls) -> None:
        if not cls.LATEST_LOG.exists():
            return
        try:
            mtime = datetime.date.fromtimestamp(cls.LATEST_LOG.stat().st_mtime)
            if mtime != datetime.date.today():
                cls._rotate_archive_for_date(mtime)
        except Exception as e:
            print(f"Failed to rotate logs: {e}", file=sys.__stderr__)

    @classmethod
    def _rotate_archive_for_date(cls, date_val: datetime.date) -> None:
        if not cls.LATEST_LOG.exists():
            return
        try:
            date_str = date_val.strftime("%Y-%m-%d")
            archive = cls.LOG_DIR / f"{date_str}.log"
            counter = 1
            while archive.exists():
                archive = cls.LOG_DIR / f"{date_str}_{counter}.log"
                counter += 1
            shutil.move(str(cls.LATEST_LOG), str(archive))
        except Exception as e:
            print(f"Failed to rotate logs: {e}", file=sys.__stderr__)


class _DualStream:
    ANSI_ESCAPE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

    def __init__(self, console_stream, is_err: bool = False):
        self.console_stream = console_stream
        self.is_err = is_err

    def write(self, message: str) -> int:
        if not message:
            return 0

        if not self.is_err and LogManager._log_level == "error":
            if message.startswith("[DEBUG]"):
                return len(message)

        with LogManager._lock:
            self.console_stream.write(message)
            self.console_stream.flush()

            if (
                LogManager.in_prompt
                and threading.get_ident() == LogManager._main_thread_id
                and not self.is_err
                and message == "> "
            ):
                return len(message)

            LogManager._ensure_daily_rotation_locked()
            if LogManager._log_file:
                clean_text = self.ANSI_ESCAPE.sub("", message).replace("\r\n", "\n").replace("\r", "")
                if clean_text:
                    LogManager._log_file.write(clean_text)
                    LogManager._log_file.flush()
        return len(message)

    def flush(self) -> None:
        with LogManager._lock:
            self.console_stream.flush()
            if LogManager._log_file:
                LogManager._log_file.flush()

    def isatty(self) -> bool:
        return getattr(self.console_stream, "isatty", lambda: False)()

    @property
    def encoding(self) -> str:
        return getattr(self.console_stream, "encoding", "utf-8")

    def fileno(self) -> int:
        return self.console_stream.fileno()
