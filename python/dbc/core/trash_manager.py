import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from dbc.config.manager import DatabaseConfig, format_database_archive_toml
from dbc.core.log_manager import LogManager
from dbc.core.security import secure_path


class DeleteOutcome(Enum):
    MOVED_TO_TRASH = "moved_to_trash"
    PERMANENTLY_DELETED = "permanently_deleted"
    NO_DATA_DIR = "no_data_dir"


@dataclass
class DeleteResult:
    outcome: DeleteOutcome
    trash_path: Path | None = None


class TrashManager:
    RETENTION_DAYS = 7
    RETENTION_SECONDS = RETENTION_DAYS * 24 * 60 * 60
    META_FILE_NAME = ".dbc_trash_meta"
    CONFIG_BACKUP_NAME = "config_backup.toml"

    def __init__(self, databases_dir: Path | None = None, trash_dir: Path | None = None):
        self.databases_dir = (databases_dir or Path("databases")).resolve()
        self.trash_dir = (trash_dir or Path("trash")).resolve()

    def delete_database_data(
        self,
        db_name: str,
        old_config: DatabaseConfig | None,
        permanent: bool,
    ) -> DeleteResult:
        if not db_name or len(db_name) > 64 or not re.match(r"^[a-zA-Z0-9_-]+$", db_name):
            raise ValueError(f"Invalid database name: {db_name!r}")

        data_dir = (self.databases_dir / db_name).resolve()
        if data_dir.parent != self.databases_dir:
            raise PermissionError(f"Refusing to operate outside databases directory: {data_dir}")
        if (self.databases_dir / db_name).is_symlink():
            raise PermissionError(f"Refusing to follow symlinked database directory: {data_dir}")
        if not data_dir.exists():
            return DeleteResult(DeleteOutcome.NO_DATA_DIR, None)

        if permanent:
            self._delete_tree_with_retry(data_dir)
            return DeleteResult(DeleteOutcome.PERMANENTLY_DELETED, None)

        self.trash_dir.mkdir(parents=True, exist_ok=True)
        secure_path(self.trash_dir, is_dir=True)

        date_str = LogManager.now().strftime("%Y-%m-%d_%H-%M-%S")
        dest_dir = (self.trash_dir / f"{db_name}_{date_str}").resolve()
        counter = 1
        while dest_dir.exists():
            dest_dir = (self.trash_dir / f"{db_name}_{date_str}_{counter}").resolve()
            counter += 1
        if dest_dir.parent != self.trash_dir:
            raise PermissionError(f"Invalid trash destination path: {dest_dir}")

        self._move_tree_with_retry(data_dir, dest_dir)
        secure_path(dest_dir, is_dir=True)

        now_epoch = int(time.time())
        expires_at = now_epoch + self.RETENTION_SECONDS
        meta_file = dest_dir / self.META_FILE_NAME
        meta_file.write_text(
            f"db_name={db_name}\ndeleted_at={now_epoch}\nexpires_at={expires_at}\n",
            encoding="utf-8",
        )
        secure_path(meta_file, is_dir=False)

        if old_config is not None:
            cfg_backup = dest_dir / self.CONFIG_BACKUP_NAME
            cfg_backup.write_text(format_database_archive_toml(db_name, old_config), encoding="utf-8")
            secure_path(cfg_backup, is_dir=False)

        return DeleteResult(DeleteOutcome.MOVED_TO_TRASH, dest_dir)

    def cleanup_expired_trash(self, now_epoch_seconds: int | None = None) -> int:
        if not self.trash_dir.is_dir() or self.trash_dir.is_symlink():
            return 0
        now_sec = int(time.time()) if now_epoch_seconds is None else int(now_epoch_seconds)
        deleted_count = 0
        try:
            for child in list(self.trash_dir.iterdir()):
                if child.is_symlink() or not child.is_dir():
                    continue
                resolved = child.resolve()
                if resolved.parent != self.trash_dir:
                    continue
                if resolved.name.startswith(".staging_"):
                    try:
                        if now_sec - int(resolved.lstat().st_mtime) >= 3600:
                            self._delete_tree_with_retry(resolved)
                    except Exception:
                        pass
                    continue
                if resolved.name.startswith("."):
                    continue
                expires_at = self._resolve_expires_at(resolved)
                if now_sec >= expires_at:
                    try:
                        self._delete_tree_with_retry(resolved)
                        print(f"[TRASH] Permanently deleted expired database archive: {resolved.name}")
                        deleted_count += 1
                    except Exception as e:
                        print(
                            f"[TRASH] Warning: failed to delete expired archive '{resolved.name}': {e}",
                            file=sys.stderr,
                        )
        except Exception as e:
            LogManager.debug(f"Trash cleanup scan failed: {e}")
        return deleted_count

    def count_trash_items(self) -> int:
        if not self.trash_dir.is_dir() or self.trash_dir.is_symlink():
            return 0
        try:
            return sum(
                1 for p in self.trash_dir.iterdir()
                if not p.is_symlink() and p.is_dir() and not p.name.startswith(".")
            )
        except Exception:
            return 0

    def _resolve_expires_at(self, trash_entry_dir: Path) -> int:
        meta_file = trash_entry_dir / self.META_FILE_NAME
        if meta_file.is_file() and not meta_file.is_symlink():
            try:
                deleted_at: int | None = None
                expires_at: int | None = None
                for raw_line in meta_file.read_text(encoding="utf-8").splitlines():
                    line = raw_line.strip()
                    if line.startswith("expires_at="):
                        expires_at = int(line.split("=", 1)[1].strip())
                    elif line.startswith("deleted_at="):
                        deleted_at = int(line.split("=", 1)[1].strip())
                if expires_at is not None:
                    return expires_at
                if deleted_at is not None:
                    return deleted_at + self.RETENTION_SECONDS
            except Exception:
                pass
        try:
            return int(trash_entry_dir.lstat().st_mtime) + self.RETENTION_SECONDS
        except Exception:
            return sys.maxsize

    @staticmethod
    def _delete_tree_with_retry(target: Path) -> None:
        last_err: Exception | None = None
        for _ in range(5):
            try:
                if target.is_symlink() or target.is_file():
                    target.unlink(missing_ok=True)
                elif target.is_dir():
                    shutil.rmtree(target)
                return
            except Exception as e:
                last_err = e
                time.sleep(0.3)
        if last_err is not None:
            raise last_err

    @classmethod
    def _move_tree_with_retry(cls, source: Path, target: Path) -> None:
        last_err: Exception | None = None
        staging = target.parent / f".staging_{target.name}_{os.getpid()}"
        for _ in range(5):
            try:
                shutil.move(str(source), str(target))
                return
            except Exception as e:
                last_err = e
                try:
                    if staging.exists():
                        cls._delete_tree_with_retry(staging)
                    shutil.copytree(source, staging, symlinks=True, dirs_exist_ok=True)
                    os.replace(staging, target)
                    cls._delete_tree_with_retry(source)
                    return
                except Exception as fallback_err:
                    last_err = fallback_err
                    if staging.exists():
                        try:
                            shutil.rmtree(staging, ignore_errors=True)
                        except Exception:
                            pass
                time.sleep(0.3)
        if last_err is not None:
            raise last_err
