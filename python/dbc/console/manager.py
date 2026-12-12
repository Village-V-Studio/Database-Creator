import concurrent.futures
import getpass
import re
import sys
import threading
import time
from pathlib import Path
from typing import Callable, List

from dbc.config.manager import AppConfig, ConfigManager, DatabaseConfig
from dbc.core.backup_manager import BackupManager
from dbc.core.database_manager import DatabaseManager
from dbc.core.log_manager import LogManager
from dbc.core.trash_manager import DeleteOutcome, TrashManager

try:
    from prompt_toolkit import PromptSession  # pyright: ignore[reportMissingImports]
    from prompt_toolkit.completion import Completer, Completion  # pyright: ignore[reportMissingImports]
    from prompt_toolkit.output import create_output  # pyright: ignore[reportMissingImports]
    from prompt_toolkit.patch_stdout import patch_stdout  # pyright: ignore[reportMissingImports]
except ImportError:
    PromptSession = None
    Completer = object
    Completion = None
    create_output = None
    patch_stdout = None


class ConsoleManager:
    ACTIONS = ("create", "delete", "enable", "disable", "reload", "backup", "status", "stop", "help")

    def __init__(
        self,
        config_manager: ConfigManager,
        db_manager: DatabaseManager,
        backup_manager: BackupManager,
        trash_manager: TrashManager | None = None,
        prompt_fn: Callable[[str], str] | None = None,
        password_fn: Callable[[str], str] | None = None,
    ):
        self.config_manager = config_manager
        self.db_manager = db_manager
        self.backup_manager = backup_manager
        self.trash_manager = trash_manager or TrashManager()
        self._custom_prompt_fn = prompt_fn
        self._custom_password_fn = password_fn
        self._pt_output = None
        self.manual_backup_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self._backup_futures: set[concurrent.futures.Future] = set()
        self._futures_lock = threading.Lock()
        self.pending_command: str | None = None
        self.pending_command_time: float = 0.0

    def _submit_backup(self, fn, *args) -> None:
        fut = self.manual_backup_executor.submit(fn, *args)
        with self._futures_lock:
            self._backup_futures.add(fut)
        fut.add_done_callback(lambda f: self._discard_future(f))

    def _discard_future(self, fut: concurrent.futures.Future) -> None:
        with self._futures_lock:
            self._backup_futures.discard(fut)

    def _prompt_line(self, prompt_text: str) -> str:
        if self._custom_prompt_fn is not None:
            return self._custom_prompt_fn(prompt_text)
        if PromptSession is not None and self._pt_output is not None:
            wizard_session = PromptSession(output=self._pt_output)
            return wizard_session.prompt(prompt_text)
        try:
            LogManager.in_prompt = True
            return input(prompt_text)
        finally:
            LogManager.in_prompt = False

    def _prompt_password(self, prompt_text: str) -> str:
        if self._custom_password_fn is not None:
            return self._custom_password_fn(prompt_text)
        if PromptSession is not None and self._pt_output is not None:
            wizard_session = PromptSession(output=self._pt_output)
            return wizard_session.prompt(prompt_text, is_password=True)
        is_tty = bool(sys.__stdin__ and sys.__stdin__.isatty())
        if is_tty:
            return getpass.getpass(prompt_text)
        return input(prompt_text)

    def start(self) -> None:
        print("Type 'help' for a list of commands.")
        try:
            is_tty = bool(sys.__stdin__ and sys.__stdin__.isatty() and sys.__stdout__ and sys.__stdout__.isatty())
            if PromptSession is not None and create_output is not None and patch_stdout is not None and is_tty:
                self._pt_output = create_output(stdout=sys.__stdout__)
                session = PromptSession(completer=self._create_pt_completer(), output=self._pt_output)
                with patch_stdout(raw=True):
                    while True:
                        try:
                            line = session.prompt("> ").strip()
                        except KeyboardInterrupt:
                            continue
                        except EOFError:
                            print("\nShutting down Database Creator safely...")
                            break

                        if not line:
                            continue
                        LogManager.log_command(line)
                        if not self._process_command(line):
                            break
            else:
                while True:
                    try:
                        LogManager.in_prompt = True
                        line = input("> ").strip()
                    except KeyboardInterrupt:
                        continue
                    except EOFError:
                        LogManager.in_prompt = False
                        print("\nShutting down Database Creator safely...")
                        break
                    finally:
                        LogManager.in_prompt = False

                    if not line:
                        continue
                    LogManager.log_command(line)
                    if not self._process_command(line):
                        break
        finally:
            self._pt_output = None
            with self._futures_lock:
                pending = set(self._backup_futures)
            if pending:
                concurrent.futures.wait(pending, timeout=30.0)
            self.manual_backup_executor.shutdown(wait=False, cancel_futures=True)

    def _create_pt_completer(self):
        outer = self

        class _DBCCompleter(Completer):
            def get_completions(self, document, complete_event):
                if Completion is None:
                    return
                text = document.text_before_cursor
                words = text.split()
                if not words or (len(words) == 1 and not text.endswith(" ")):
                    prefix = words[0].lower() if words else ""
                    for a in outer.ACTIONS:
                        if a.startswith(prefix):
                            yield Completion(a, start_position=-len(prefix))
                elif (len(words) == 1 and text.endswith(" ")) or (len(words) == 2 and not text.endswith(" ")):
                    action = words[0].lower()
                    if action in ("enable", "disable", "reload", "backup", "delete"):
                        word = words[1] if len(words) == 2 else ""
                        prefix, current = ("", word)
                        if action != "delete" and "," in word:
                            idx = word.rfind(",")
                            prefix = word[: idx + 1]
                            current = word[idx + 1 :]
                        for db_name in outer.config_manager.get_config().databases:
                            if db_name.lower().startswith(current.lower()):
                                yield Completion(prefix + db_name, start_position=-len(word))
                elif (len(words) == 2 and text.endswith(" ")) or (len(words) == 3 and not text.endswith(" ")):
                    action = words[0].lower()
                    if action == "delete":
                        word = words[2] if len(words) == 3 else ""
                        if "--force".startswith(word.lower()):
                            yield Completion("--force", start_position=-len(word))

        return _DBCCompleter()

    def _process_command(self, line: str) -> bool:
        if line.lower() in ("exit", "quit"):
            print("Shutting down Database Creator safely...")
            return False

        now = time.monotonic()
        if self.pending_command and (now - self.pending_command_time) >= 5.0:
            self.pending_command = None

        if line.lower() == "stop":
            if self.pending_command == "stop":
                self.pending_command = None
                print("Shutting down Database Creator safely...")
                return False
            if self.pending_command is not None:
                print("Confirmation cancelled.")
            self.pending_command = "stop"
            self.pending_command_time = now
            print("Are you sure? Type 'stop' again within 5 seconds to confirm.")
            return True

        args = line.split()
        action = args[0].lower()
        targets = ",".join(args[1:]) if len(args) > 1 else None

        if self.pending_command and not (action == "backup" and targets is None and self.pending_command == "backup"):
            self.pending_command = None
            print("Confirmation cancelled.")

        if line.lower() in ("help", "?"):
            print("Commands:")
            print("  create [name]         - Create a new database interactively")
            print("  delete <name> [-f]    - Delete a database (7-day trash or permanent with -f)")
            print("  enable [name1,name2]  - Start databases")
            print("  disable [name1,name2] - Stop databases")
            print("  reload [name1,name2]  - Reload config (and restart DBs)")
            print("  backup [name1,name2]  - Run manual backup (double tap for all)")
            print("  status                - Show all databases state")
            print("  stop                  - Safely shutdown manager (double tap)")
            print("  help                  - Show this help menu")
            return True

        config = self.config_manager.get_config()

        if action == "backup" and targets is None:
            if self.pending_command == "backup":
                self.pending_command = None
                self._submit_backup(self.backup_manager.backup_all_active, config, True)
                print("Global backup process started in background...")
                return True
            self.pending_command = "backup"
            self.pending_command_time = now
            print(f"Are you sure? Type '{line}' again within 5 seconds to confirm.")
            return True

        if action == "create":
            self._handle_create_command(args)
        elif action == "delete":
            self._handle_delete_command(args)
        elif action == "enable":
            for name in self._resolve_db_names(targets, config):
                self.db_manager.start_database(name, config.databases[name])
        elif action == "disable":
            for name in self._resolve_db_names(targets, config):
                self.db_manager.stop_database(name)
        elif action == "backup":
            if targets is not None:
                names = self._resolve_db_names(targets, config)
                if names:
                    self._submit_backup(
                        lambda names=names, cfg=config: [
                            self.backup_manager.run_backup(n, cfg.databases[n], cfg, True) for n in names
                        ]
                    )
                    print("Backup process started in background...")
        elif action == "reload":
            print("Reloading configuration...")
            if not self.config_manager.load_config():
                return True
            new_config = self.config_manager.get_config()
            if new_config.time_zone:
                try:
                    LogManager.apply_time_zone(new_config.time_zone)
                except Exception:
                    print(
                        f"[WARNING] Invalid time-zone in config.toml: '{new_config.time_zone}' — keeping previous timezone."
                    )
            LogManager.update_config(new_config.logs, new_config.log_level)
            LogManager.debug(f"Log level updated to: {new_config.log_level.upper()}")
            if targets is not None:
                for name in self._resolve_db_names(targets, config, new_config):
                    if name not in config.databases:
                        print(f"Starting new database: {name}...")
                        self.db_manager.start_database(name, new_config.databases[name])
                    elif name not in new_config.databases:
                        print(f"Database {name} was removed from config. Stopping it.")
                        if self.db_manager.is_running(name):
                            self.db_manager.stop_database(name)
                    elif self._is_db_config_changed(config.databases[name], new_config.databases[name]):
                        print(f"Reloading database: {name} (config changed)...")
                        if self.db_manager.is_running(name):
                            self.db_manager.stop_database(name)
                        self.db_manager.start_database(name, new_config.databases[name])
                    else:
                        print(f"Database {name} config unchanged. Skipping.")
            else:
                for old_name in config.databases:
                    if old_name not in new_config.databases:
                        print(f"Database {old_name} was removed from config. Stopping it.")
                        if self.db_manager.is_running(old_name):
                            self.db_manager.stop_database(old_name)
                for name, new_db_cfg in new_config.databases.items():
                    is_running = self.db_manager.is_running(name)
                    if new_db_cfg.auto_start or is_running:
                        if name not in config.databases:
                            print(f"Starting new database: {name}...")
                            self.db_manager.start_database(name, new_db_cfg)
                        elif self._is_db_config_changed(config.databases[name], new_db_cfg):
                            print(f"Reloading database: {name} (config changed)...")
                            if is_running:
                                self.db_manager.stop_database(name)
                            self.db_manager.start_database(name, new_db_cfg)
                        elif not is_running and new_db_cfg.auto_start and not config.databases[name].auto_start:
                            print(f"Starting database: {name} (auto-start enabled)...")
                            self.db_manager.start_database(name, new_db_cfg)
        elif action == "status":
            print("\n-------------------------------------------------------------")
            print(f"{'Name':<20} {'Status':<10} {'Port':<10} {'Auto-Backup':<15}")
            print("-------------------------------------------------------------")
            for name, db_cfg in config.databases.items():
                state = "[RUNNING]" if self.db_manager.is_running(name) else "[STOPPED]"
                print(f"{name:<20} {state:<10} {db_cfg.port:<10} {str(db_cfg.auto_backup):<15}")
            print("-------------------------------------------------------------")
            trash_count = self.trash_manager.count_trash_items()
            if trash_count > 0:
                print(
                    f"Trash: {trash_count} deleted database(s) in 'trash/' "
                    f"(auto-deleted after {TrashManager.RETENTION_DAYS} days)."
                )
            print()
        else:
            print("Unknown command. Type 'help'.")
        return True

    def _handle_create_command(self, args: list[str]) -> None:
        if len(args) > 2:
            print("Usage: create [name]")
            return
        config = self.config_manager.get_config()
        try:
            disk_config = self.config_manager.peek_disk_config()
        except Exception as e:
            print(f"[ERROR] config.toml currently has syntax errors or cannot be read: {e}", file=sys.stderr)
            print("Please fix or finish saving config.toml before creating a database.", file=sys.stderr)
            return

        try:
            if len(args) == 2:
                name = args[1].strip()
                if not self._validate_new_db_name(name, config, disk_config):
                    return
            else:
                while True:
                    name = self._prompt_line("Database name: ").strip()
                    if self._validate_new_db_name(name, config, disk_config):
                        break

            if (Path("databases") / name).exists():
                print(f"Note: Data directory 'databases/{name}' already exists on disk and will be reused.")

            while True:
                raw_ip = self._prompt_line("IP address [127.0.0.1]: ").strip()
                ip = raw_ip or "127.0.0.1"
                normalized = DatabaseManager.normalize_bind_address(ip)
                if re.fullmatch(r"[a-zA-Z0-9.:_-]+", normalized) or normalized == "%":
                    break
                print("Invalid IP address or hostname. Please try again.")

            suggested_port = self._suggest_free_port(config, disk_config)
            connect_host = DatabaseManager.resolve_connect_host(ip)
            while True:
                raw_port = self._prompt_line(f"Port [{suggested_port}]: ").strip()
                if not raw_port:
                    port = suggested_port
                else:
                    try:
                        port = int(raw_port)
                    except ValueError:
                        print("Invalid port number. Enter a value between 1 and 65535.")
                        continue
                if not (1 <= port <= 65535):
                    print("Port must be between 1 and 65535.")
                    continue
                conflict_db = self._find_db_using_port(config, disk_config, port)
                if conflict_db is not None:
                    print(f"Port {port} is already assigned to database '{conflict_db}'. Please choose another port.")
                    continue
                if DatabaseManager.is_port_open(connect_host, port, timeout=0.25):
                    use_busy = self._prompt_line(
                        f"Port {port} is currently in use on {connect_host}. Use it anyway? [y/N]: "
                    ).strip().lower()
                    if use_busy not in ("y", "yes"):
                        continue
                break

            while True:
                raw_user = self._prompt_line("Username [root]: ").strip()
                username = raw_user or "root"
                if re.fullmatch(r"[a-zA-Z0-9_]+", username):
                    break
                print("Username must only contain alphanumeric characters and underscores.")

            while True:
                pw1 = self._prompt_password("Password: ")
                pw2 = self._prompt_password("Confirm password: ")
                if pw1 != pw2:
                    print("Passwords do not match. Please try again.")
                    continue
                if not pw1:
                    confirm_empty = self._prompt_line(
                        "Empty password entered. Continue without a password? [y/N]: "
                    ).strip().lower()
                    if confirm_empty not in ("y", "yes"):
                        continue
                password = pw1
                break

            raw_auto_start = self._prompt_line("Auto-start on launch? [y/N]: ").strip().lower()
            auto_start = raw_auto_start in ("y", "yes")

            raw_auto_backup = self._prompt_line("Enable auto-backup? [y/N]: ").strip().lower()
            auto_backup = raw_auto_backup in ("y", "yes")

            backup_interval = 24
            max_local_backups = 7
            if auto_backup:
                while True:
                    raw_int = self._prompt_line("Backup interval in hours [24]: ").strip()
                    if not raw_int:
                        backup_interval = 24
                        break
                    try:
                        val = int(raw_int)
                        if val >= 1:
                            backup_interval = val
                            break
                    except ValueError:
                        pass
                    print("Please enter an integer >= 1.")
                while True:
                    raw_max = self._prompt_line("Max local backups (0 = unlimited) [7]: ").strip()
                    if not raw_max:
                        max_local_backups = 7
                        break
                    try:
                        val = int(raw_max)
                        if val >= 0:
                            max_local_backups = val
                            break
                    except ValueError:
                        pass
                    print("Please enter an integer >= 0.")

            new_db = DatabaseConfig(
                ip=ip,
                port=port,
                username=username,
                password=password,
                auto_start=auto_start,
                auto_backup=auto_backup,
                backup_interval=backup_interval,
                max_local_backups=max_local_backups,
            )

            if not self.config_manager.add_database(name, new_db):
                return

            print(
                f"Database '{name}' successfully added to config.toml! "
                f"(IP: {ip}, Port: {port}, User: {username})"
            )
            start_now = self._prompt_line(f"Start database '{name}' now? [Y/n]: ").strip().lower()
            if start_now in ("", "y", "yes"):
                loaded = self.config_manager.get_config().databases.get(name, new_db)
                self.db_manager.start_database(name, loaded)
        except (KeyboardInterrupt, EOFError):
            print("\nDatabase creation cancelled.")

    def _handle_delete_command(self, args: list[str]) -> None:
        if len(args) < 2 or len(args) > 3:
            print("Usage: delete <name> [--force]")
            return
        name = args[1].strip()
        force_flag = False
        if len(args) == 3:
            flag = args[2].strip().lower()
            if flag in ("--force", "-f", "--permanent", "--now"):
                force_flag = True
            else:
                print(f"Unknown option '{args[2]}'. Usage: delete <name> [--force]")
                return

        if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
            print(f"Invalid database name: '{name}'.")
            return
        config = self.config_manager.get_config()
        try:
            disk_config = self.config_manager.peek_disk_config()
        except Exception as e:
            print(f"[ERROR] config.toml currently has syntax errors or cannot be read: {e}", file=sys.stderr)
            print("Please fix or finish saving config.toml before deleting a database.", file=sys.stderr)
            return

        in_memory = name in config.databases
        on_disk_config = disk_config is not None and name in disk_config.databases
        has_data_dir = (Path("databases") / name).exists()
        if not in_memory and not on_disk_config and not has_data_dir:
            print(f"Database '{name}' not found in config.toml or databases/.")
            return
        if not in_memory and not on_disk_config:
            print(f"Note: '{name}' is not in config.toml, but local data directory 'databases/{name}' exists on disk.")

        try:
            permanent = force_flag
            if not force_flag:
                print(f"Delete database '{name}':")
                print(
                    f"  [1] Move data to 'trash/' for {TrashManager.RETENTION_DAYS} days "
                    f"(auto-deleted after {TrashManager.RETENTION_DAYS} days) [default]"
                )
                print("  [2] Permanently delete immediately (CANNOT be undone!)")
                print("  [c] Cancel")
                choice = self._prompt_line("Choose an option [1/2/c]: ").strip().lower()
                if choice in ("", "1"):
                    permanent = False
                elif choice == "2":
                    permanent = True
                else:
                    print("Deletion cancelled.")
                    return

            if permanent:
                print(f"[WARNING] This will PERMANENTLY delete database '{name}' and all its data!")
                confirm = self._prompt_line(f"Type '{name}' to confirm permanent deletion: ").strip()
                if confirm != name:
                    print("Deletion cancelled.")
                    return
            else:
                confirm = self._prompt_line(
                    f"Remove '{name}' from config and move its data to trash/ for "
                    f"{TrashManager.RETENTION_DAYS} days? [y/N]: "
                ).strip().lower()
                if confirm not in ("y", "yes"):
                    print("Deletion cancelled.")
                    return

            old_config = (
                disk_config.databases[name]
                if (disk_config is not None and name in disk_config.databases)
                else config.databases.get(name)
            )
            if self.db_manager.is_running(name):
                self.db_manager.stop_database(name)

            if in_memory or on_disk_config:
                if not self.config_manager.remove_database(name):
                    return

            try:
                res = self.trash_manager.delete_database_data(name, old_config, permanent)
                if res.outcome == DeleteOutcome.MOVED_TO_TRASH and res.trash_path is not None:
                    print(
                        f"Database '{name}' removed from config.toml and moved to 'trash/{res.trash_path.name}'. "
                        f"It will be permanently deleted automatically after {TrashManager.RETENTION_DAYS} days."
                    )
                elif res.outcome == DeleteOutcome.PERMANENTLY_DELETED:
                    print(f"Database '{name}' removed from config.toml and permanently deleted.")
                else:
                    print(f"Database '{name}' removed from config.toml (no local data directory existed).")
            except Exception as e:
                print(
                    f"Removed '{name}' from config.toml, but failed to handle data directory 'databases/{name}': {e}",
                    file=sys.stderr,
                )
        except (KeyboardInterrupt, EOFError):
            print("\nDeletion cancelled.")

    @staticmethod
    def _validate_new_db_name(name: str, config: AppConfig, disk_config: AppConfig | None = None) -> bool:
        if not name or not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
            print("Invalid database name. Only letters, numbers, hyphens, and underscores are allowed.")
            return False
        if name in config.databases or (disk_config is not None and name in disk_config.databases):
            print(f"Database '{name}' already exists in config.toml.")
            return False
        return True

    @staticmethod
    def _suggest_free_port(config: AppConfig, disk_config: AppConfig | None = None) -> int:
        used = {db.port for db in config.databases.values() if db is not None}
        if disk_config is not None:
            used.update(db.port for db in disk_config.databases.values() if db is not None)
        port = 3306
        while port in used and port < 65535:
            port += 1
        return port

    @staticmethod
    def _find_db_using_port(config: AppConfig, disk_config: AppConfig | None, port: int) -> str | None:
        for db_name, db_cfg in config.databases.items():
            if db_cfg is not None and db_cfg.port == port:
                return db_name
        if disk_config is not None:
            for db_name, db_cfg in disk_config.databases.items():
                if db_cfg is not None and db_cfg.port == port:
                    return db_name
        return None

    @staticmethod
    def _resolve_db_names(input_str: str | None, config: AppConfig, new_config: AppConfig | None = None) -> List[str]:
        if input_str is None:
            if len(config.databases) == 1:
                return [next(iter(config.databases.keys()))]
            print("Please specify one or more database names separated by commas.")
            return []
        valid: List[str] = []
        for raw in input_str.split(","):
            name = raw.strip()
            if not name or name in valid:
                continue
            if name in config.databases or (new_config and name in new_config.databases):
                valid.append(name)
            else:
                print(f"Database '{name}' not found in config. Skipping.")
        return valid

    @staticmethod
    def _is_db_config_changed(old_db: DatabaseConfig, new_db: DatabaseConfig) -> bool:
        return (
            old_db.port != new_db.port
            or old_db.username != new_db.username
            or old_db.password != new_db.password
            or old_db.ip != new_db.ip
        )
