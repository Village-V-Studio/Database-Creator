import datetime
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import TextIO, cast
from zoneinfo import ZoneInfo

from dbc.core.security import secure_path

_INITIAL_TZ_ENV: str | None = os.environ.get("TZ")
_INITIAL_LOCAL_TZ: datetime.tzinfo | None = datetime.datetime.now().astimezone().tzinfo


def _detect_local_zone_label() -> str:
    if _INITIAL_TZ_ENV:
        return _INITIAL_TZ_ENV
    try:
        lt = Path("/etc/localtime")
        if lt.is_symlink():
            resolved = str(lt.resolve())
            if "/zoneinfo/" in resolved:
                return resolved.split("/zoneinfo/", 1)[1]
    except Exception:
        pass
    name = datetime.datetime.now(_INITIAL_LOCAL_TZ).tzname()
    return name or "system"


class LogManager:
    LOG_DIR = Path("logs")
    LATEST_LOG = LOG_DIR / "latest.log"
    _lock = threading.Lock()
    _log_file: TextIO | None = None
    _log_level = "warn"
    _main_thread_id: int | None = None
    _current_log_date: datetime.date | None = None
    _logs_enabled: bool = False
    _zone_info: datetime.tzinfo | None = _INITIAL_LOCAL_TZ
    _is_local_tz: bool = True
    in_prompt = False

    LEVEL_WEIGHTS = {
        "debug": 10,
        "info": 20,
        "warn": 30,
        "warning": 30,
        "error": 40,
    }

    @classmethod
    def apply_time_zone(cls, tz_name: str) -> str:
        tz = (tz_name or "local").strip() or "local"
        if tz.lower() == "local":
            cls._is_local_tz = True
            if _INITIAL_TZ_ENV is None:
                os.environ.pop("TZ", None)
            elif os.name != "nt":
                os.environ["TZ"] = _INITIAL_TZ_ENV
            if os.name != "nt":
                tzset_fn = getattr(time, "tzset", None)
                if callable(tzset_fn):
                    try:
                        tzset_fn()
                    except Exception:
                        pass
            cls._zone_info = datetime.datetime.now().astimezone().tzinfo or _INITIAL_LOCAL_TZ
            return f"{_detect_local_zone_label()} (local)"

        zi = ZoneInfo("UTC") if tz.upper() == "UTC" else ZoneInfo(tz)
        cls._is_local_tz = False
        if os.name != "nt":
            os.environ["TZ"] = tz
            tzset_fn = getattr(time, "tzset", None)
            if callable(tzset_fn):
                try:
                    tzset_fn()
                except Exception:
                    pass
        cls._zone_info = zi
        return tz

    @classmethod
    def get_mariadb_timezone_arg(cls) -> str | None:
        if os.name != "nt" or cls._is_local_tz:
            return None
        offset = cls.now().utcoffset()
        if offset is None:
            return None
        total_min = int(offset.total_seconds() // 60)
        sign = "+" if total_min >= 0 else "-"
        abs_min = abs(total_min)
        return f"--default-time-zone={sign}{abs_min // 60:02d}:{abs_min % 60:02d}"

    @classmethod
    def set_time_zone(cls, tz_name: str) -> None:
        if not tz_name:
            return
        try:
            cls.apply_time_zone(tz_name)
        except Exception:
            pass

    @classmethod
    def now(cls) -> datetime.datetime:
        if cls._zone_info is not None:
            return datetime.datetime.now(cls._zone_info)
        return datetime.datetime.now()

    @classmethod
    def set_log_level(cls, level: str) -> None:
        if level:
            cls._log_level = level.strip().lower()

    @classmethod
    def _current_weight(cls) -> int:
        return cls.LEVEL_WEIGHTS.get(cls._log_level, 30)

    @classmethod
    def is_debug(cls) -> bool:
        return cls._current_weight() <= 10

    @classmethod
    def debug(cls, message: str) -> None:
        if cls._current_weight() <= 10:
            print(f"[DEBUG] {message}")

    @classmethod
    def info(cls, message: str) -> None:
        if cls._current_weight() <= 20:
            print(f"[INFO] {message}")

    @classmethod
    def warn(cls, message: str) -> None:
        if cls._current_weight() <= 30:
            print(f"[WARN] {message}")

    @classmethod
    def error(cls, message: str) -> None:
        if cls._current_weight() <= 40:
            print(f"[ERROR] {message}", file=sys.stderr)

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
        with cls._lock:
            cls._logs_enabled = enable_logs
            if sys.__stdout__ is not None and sys.stdout is sys.__stdout__:
                sys.stdout = cast(TextIO, _DualStream(sys.__stdout__, is_err=False))
            if sys.__stderr__ is not None and sys.stderr is sys.__stderr__:
                sys.stderr = cast(TextIO, _DualStream(sys.__stderr__, is_err=True))
            if not enable_logs:
                return
            cls._enable_file_logging_locked()

    @classmethod
    def update_config(cls, enable_logs: bool, log_level: str = "warn") -> None:
        cls.set_log_level(log_level)
        with cls._lock:
            cls._logs_enabled = enable_logs
            if enable_logs:
                if cls._log_file is None:
                    cls._enable_file_logging_locked()
            else:
                cls._close_file_only_locked()

    @classmethod
    def close(cls) -> None:
        with cls._lock:
            cls._logs_enabled = False
            cls._close_locked()

    @classmethod
    def _enable_file_logging_locked(cls) -> None:
        if cls._log_file is not None:
            return
        cls.LOG_DIR.mkdir(parents=True, exist_ok=True)
        secure_path(cls.LOG_DIR, is_dir=True)
        cls._rotate_if_new_day()
        try:
            cls._current_log_date = cls.now().date()
            if cls.LATEST_LOG.exists() and cls.LATEST_LOG.stat().st_size > 0:
                now_str = cls.now().strftime("%Y-%m-%d %H:%M:%S")
                sep = (
                    "\n============================================================\n"
                    f"  NEW SESSION STARTED AT: {now_str}\n"
                    "============================================================\n"
                )
                with open(cls.LATEST_LOG, "a", encoding="utf-8") as f:
                    f.write(sep)

            cls._log_file = open(cls.LATEST_LOG, "a", encoding="utf-8", buffering=1)
            secure_path(cls.LATEST_LOG, is_dir=False)
            if sys.__stdout__ is not None and sys.stdout is sys.__stdout__:
                sys.stdout = cast(TextIO, _DualStream(sys.__stdout__, is_err=False))
            if sys.__stderr__ is not None and sys.stderr is sys.__stderr__:
                sys.stderr = cast(TextIO, _DualStream(sys.__stderr__, is_err=True))
        except Exception as e:
            print(f"Failed to initialize file logger: {e}", file=sys.__stderr__)

    @classmethod
    def _close_file_only_locked(cls) -> None:
        if cls._log_file is not None:
            try:
                cls._log_file.flush()
                cls._log_file.close()
            except Exception:
                pass
            cls._log_file = None

    @classmethod
    def _close_locked(cls) -> None:
        if isinstance(sys.stdout, _DualStream) and sys.__stdout__ is not None:
            sys.stdout = sys.__stdout__
        if isinstance(sys.stderr, _DualStream) and sys.__stderr__ is not None:
            sys.stderr = sys.__stderr__
        cls._close_file_only_locked()

    @classmethod
    def _ensure_daily_rotation_locked(cls) -> None:
        if not cls._logs_enabled or cls._log_file is None:
            return
        today = cls.now().date()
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
                secure_path(cls.LATEST_LOG, is_dir=False)
            except Exception:
                pass

    @classmethod
    def _rotate_if_new_day(cls) -> None:
        if not cls.LATEST_LOG.exists():
            return
        try:
            ts = cls.LATEST_LOG.stat().st_mtime
            if cls._zone_info is not None:
                mtime = datetime.datetime.fromtimestamp(ts, cls._zone_info).date()
            else:
                mtime = datetime.date.fromtimestamp(ts)
            if mtime != cls.now().date():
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
            secure_path(archive, is_dir=False)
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

        with LogManager._lock:
            if self.console_stream is not None:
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
            if self.console_stream is not None:
                self.console_stream.flush()
            if LogManager._log_file:
                LogManager._log_file.flush()

    def writelines(self, lines) -> None:
        for line in lines:
            self.write(line)

    def writable(self) -> bool:
        return True

    def isatty(self) -> bool:
        return getattr(self.console_stream, "isatty", lambda: False)()

    @property
    def encoding(self) -> str:
        return getattr(self.console_stream, "encoding", "utf-8")

    def fileno(self) -> int:
        return self.console_stream.fileno()

    def __getattr__(self, name: str):
        if self.console_stream is None:
            raise AttributeError(name)
        return getattr(self.console_stream, name)
