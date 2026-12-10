import concurrent.futures
import sys
import threading
import time
from typing import List

from dbc.config.manager import AppConfig, ConfigManager, DatabaseConfig
from dbc.core.backup_manager import BackupManager
from dbc.core.database_manager import DatabaseManager
from dbc.core.log_manager import LogManager

try:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.completion import Completer, Completion
    from prompt_toolkit.output import create_output
    from prompt_toolkit.patch_stdout import patch_stdout
except ImportError:
    PromptSession = None


class ConsoleManager:
    ACTIONS = ("enable", "disable", "reload", "backup", "status", "stop", "help")

    def __init__(self, config_manager: ConfigManager, db_manager: DatabaseManager, backup_manager: BackupManager):
        self.config_manager = config_manager
        self.db_manager = db_manager
        self.backup_manager = backup_manager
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

    def start(self) -> None:
        print("Type 'help' for a list of commands.")
        try:
            is_tty = bool(sys.__stdin__ and sys.__stdin__.isatty() and sys.__stdout__ and sys.__stdout__.isatty())
            if PromptSession is not None and is_tty:
                pt_output = create_output(stdout=sys.__stdout__)
                session = PromptSession(completer=self._create_pt_completer(), output=pt_output)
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
            with self._futures_lock:
                pending = set(self._backup_futures)
            if pending:
                concurrent.futures.wait(pending, timeout=30.0)
            self.manual_backup_executor.shutdown(wait=False, cancel_futures=True)

    def _create_pt_completer(self):
        outer = self

        class _DBCCompleter(Completer):
            def get_completions(self, document, complete_event):
                text = document.text_before_cursor
                words = text.split()
                if not words or (len(words) == 1 and not text.endswith(" ")):
                    prefix = words[0].lower() if words else ""
                    for a in outer.ACTIONS:
                        if a.startswith(prefix):
                            yield Completion(a, start_position=-len(prefix))
                elif len(words) == 1 or (len(words) == 2 and not text.endswith(" ")):
                    action = words[0].lower()
                    if action in ("enable", "disable", "reload", "backup"):
                        word = words[1] if len(words) == 2 else ""
                        prefix, current = ("", word)
                        if "," in word:
                            idx = word.rfind(",")
                            prefix = word[: idx + 1]
                            current = word[idx + 1 :]
                        for db_name in outer.config_manager.get_config().databases:
                            if db_name.lower().startswith(current.lower()):
                                yield Completion(prefix + db_name, start_position=-len(word))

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

        if action == "enable":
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
            print("-------------------------------------------------------------\n")
        else:
            print("Unknown command. Type 'help'.")
        return True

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
