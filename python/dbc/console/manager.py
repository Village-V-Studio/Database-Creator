import concurrent.futures
import getpass
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, List

from dbc.config.manager import AppConfig, ConfigManager, DatabaseConfig, normalize_engine
from dbc.core.backup_manager import BackupManager
from dbc.core.database_manager import DatabaseManager
from dbc.core.log_manager import LogManager
from dbc.core.tls_manager import CertInfo, TlsBundle, TlsManager
from dbc.core.trash_manager import DeleteOutcome, TrashManager

PromptSession: Any
Completer: Any
Completion: Any
create_output: Any
patch_stdout: Any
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
    ACTIONS = ("create", "delete", "tls", "enable", "disable", "reload", "backup", "status", "stop", "help")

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
                        keep_running = True
                        try:
                            keep_running = self._process_command(line)
                        except Exception as cmd_ex:
                            print(f"[ERROR] Command execution failed: {cmd_ex}", file=sys.stderr)
                        if not keep_running:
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
                    keep_running = True
                    try:
                        keep_running = self._process_command(line)
                    except Exception as cmd_ex:
                        print(f"[ERROR] Command execution failed: {cmd_ex}", file=sys.stderr)
                    if not keep_running:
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
                    if action in ("enable", "disable", "reload", "backup", "delete", "tls"):
                        word = words[1] if len(words) == 2 else ""
                        prefix, current = ("", word)
                        if action != "delete" and "," in word:
                            idx = word.rfind(",")
                            prefix = word[: idx + 1]
                            current = word[idx + 1 :]
                        if action == "tls" and not prefix and "all".startswith(current.lower()):
                            yield Completion("all", start_position=-len(word))
                        for db_name in outer.config_manager.get_config().databases:
                            if db_name.lower().startswith(current.lower()):
                                yield Completion(prefix + db_name, start_position=-len(word))
                elif (len(words) == 2 and text.endswith(" ")) or (len(words) == 3 and not text.endswith(" ")):
                    action = words[0].lower()
                    word = words[2] if len(words) == 3 else ""
                    if action == "delete":
                        if "--force".startswith(word.lower()):
                            yield Completion("--force", start_position=-len(word))
                    elif action == "create":
                        for flag in ("--engine", "-e"):
                            if flag.startswith(word.lower()):
                                yield Completion(flag, start_position=-len(word))
                    elif action == "tls":
                        for sub in ("status", "init", "rotate"):
                            if sub.startswith(word.lower()):
                                yield Completion(sub, start_position=-len(word))
                elif len(words) >= 3:
                    action = words[0].lower()
                    prev = words[-1] if text.endswith(" ") else (words[-2] if len(words) >= 2 else "")
                    word = "" if text.endswith(" ") else words[-1]
                    if action == "create":
                        if prev.lower() in ("--engine", "-e"):
                            for eng in ("mariadb", "postgresql", "redis", "valkey"):
                                if eng.startswith(word.lower()):
                                    yield Completion(eng, start_position=-len(word))
                        else:
                            for flag in ("--engine", "-e"):
                                if flag.startswith(word.lower()):
                                    yield Completion(flag, start_position=-len(word))
                    elif action == "tls":
                        for flag in ("--client", "--per-db-client"):
                            if flag.startswith(word.lower()):
                                yield Completion(flag, start_position=-len(word))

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
            print("  create [name] [-e <engine>] - Create a new database interactively (mariadb/postgresql/redis/valkey)")
            print("  delete <name> [-f]    - Delete a database (7-day trash or permanent with -f)")
            print("  tls <name|all> <cmd>  - Manage TLS/mTLS (cmd: status, init, rotate)")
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
        elif action == "tls":
            self._handle_tls_command(args)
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
                    items = [(n, config.databases[n]) for n in names if n in config.databases]
                    if items:
                        self._submit_backup(
                            lambda items=items, cfg=config: [
                                self.backup_manager.run_backup(n, db_c, cfg, True) for n, db_c in items
                            ]
                        )
                        print("Backup process started in background...")
        elif action == "reload":
            print("Reloading configuration...")
            old_dbs = dict(config.databases)
            if targets is not None:
                reload_res = self.config_manager.reload_for_targets(targets)
                if reload_res is None:
                    return True
                new_config, resolved_names = reload_res
                if new_config.time_zone:
                    try:
                        LogManager.apply_time_zone(new_config.time_zone)
                    except Exception:
                        print(
                            f"[WARNING] Invalid time-zone in config.toml: '{new_config.time_zone}' "
                            "— keeping previous timezone."
                        )
                LogManager.update_config(new_config.logs, new_config.log_level)
                LogManager.debug(f"Log level updated to: {new_config.log_level.upper()}")
                for name in resolved_names:
                    was_running = self.db_manager.is_running(name)
                    if name not in new_config.databases:
                        print(f"Database {name} was removed from config. Stopping it.")
                        if was_running:
                            self.db_manager.stop_database(name)
                    else:
                        new_db_cfg = new_config.databases[name]
                        if was_running:
                            baseline = self.db_manager.get_active_config(name) or old_dbs.get(name)
                            tls_files_changed = self.db_manager.has_active_tls_files_changed(name)
                            if (
                                baseline is None
                                or self._is_db_config_changed(baseline, new_db_cfg)
                                or tls_files_changed
                            ):
                                reason = "TLS certificates changed" if tls_files_changed else "config changed"
                                print(f"Reloading database: {name} ({reason})...")
                                self.db_manager.stop_database(name)
                                self.db_manager.start_database(name, new_db_cfg)
                            else:
                                print(f"Database {name} config unchanged. Skipping.")
                        else:
                            old_db_cfg = old_dbs.get(name)
                            should_auto_start = new_db_cfg.auto_start and (
                                old_db_cfg is None or not old_db_cfg.auto_start
                            )
                            if should_auto_start:
                                if old_db_cfg is None:
                                    print(f"Starting new database: {name}...")
                                else:
                                    print(f"Starting database: {name} (auto-start enabled)...")
                                self.db_manager.start_database(name, new_db_cfg)
                            else:
                                print(f"Configuration reloaded for stopped database '{name}'.")
            else:
                if not self.config_manager.load_config():
                    return True
                new_config = self.config_manager.get_config()
                if new_config.time_zone:
                    try:
                        LogManager.apply_time_zone(new_config.time_zone)
                    except Exception:
                        print(
                            f"[WARNING] Invalid time-zone in config.toml: '{new_config.time_zone}' "
                            "— keeping previous timezone."
                        )
                LogManager.update_config(new_config.logs, new_config.log_level)
                LogManager.debug(f"Log level updated to: {new_config.log_level.upper()}")
                candidates = list(dict.fromkeys([*old_dbs.keys(), *self.db_manager.get_running_names()]))
                for old_name in candidates:
                    if old_name not in new_config.databases:
                        print(f"Database {old_name} was removed from config. Stopping it.")
                        if self.db_manager.is_running(old_name):
                            self.db_manager.stop_database(old_name)
                for name, new_db_cfg in new_config.databases.items():
                    was_running = self.db_manager.is_running(name)
                    if was_running:
                        baseline = self.db_manager.get_active_config(name) or old_dbs.get(name)
                        tls_files_changed = self.db_manager.has_active_tls_files_changed(name)
                        if (
                            baseline is None
                            or self._is_db_config_changed(baseline, new_db_cfg)
                            or tls_files_changed
                        ):
                            reason = "TLS certificates changed" if tls_files_changed else "config changed"
                            print(f"Reloading database: {name} ({reason})...")
                            self.db_manager.stop_database(name)
                            self.db_manager.start_database(name, new_db_cfg)
                    else:
                        old_db_cfg = old_dbs.get(name)
                        if new_db_cfg.auto_start and (old_db_cfg is None or not old_db_cfg.auto_start):
                            if old_db_cfg is None:
                                print(f"Starting new database: {name}...")
                            else:
                                print(f"Starting database: {name} (auto-start enabled)...")
                            self.db_manager.start_database(name, new_db_cfg)
        elif action == "status":
            print("\n----------------------------------------------------------------------------------------")
            print(f"{'Name':<20} {'Engine':<10} {'Status':<10} {'Port':<8} {'Auto-Backup':<13} {'TLS':<22}")
            print("----------------------------------------------------------------------------------------")
            for name, db_cfg in config.databases.items():
                state = "[RUNNING]" if self.db_manager.is_running(name) else "[STOPPED]"
                tls_label = self._format_tls_label(db_cfg)
                print(
                    f"{name:<20} {db_cfg.display_engine():<10} {state:<10} "
                    f"{db_cfg.port:<8} {str(db_cfg.auto_backup):<13} {tls_label:<22}"
                )
            print("----------------------------------------------------------------------------------------")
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
        cli_engine: str | None = None
        positional: list[str] = []
        idx = 1
        while idx < len(args):
            tok = args[idx].strip()
            lower = tok.lower()
            if lower in ("--engine", "-e"):
                if idx + 1 >= len(args):
                    print("Missing value for --engine. Usage: create [name] [--engine <mariadb|postgresql|redis|valkey>]")
                    return
                try:
                    cli_engine = normalize_engine(args[idx + 1])
                except ValueError as e:
                    print(str(e))
                    return
                idx += 2
            elif lower.startswith("--engine="):
                try:
                    cli_engine = normalize_engine(tok.split("=", 1)[1])
                except ValueError as e:
                    print(str(e))
                    return
                idx += 1
            elif lower.startswith("-"):
                print(f"Unknown option '{tok}'. Usage: create [name] [--engine <mariadb|postgresql|redis|valkey>]")
                return
            else:
                positional.append(tok)
                idx += 1

        if len(positional) > 1:
            print("Usage: create [name] [--engine <mariadb|postgresql|redis|valkey>]")
            return
        config = self.config_manager.get_config()
        try:
            disk_config = self.config_manager.peek_disk_config()
        except Exception as e:
            print(f"[ERROR] config.toml currently has syntax errors or cannot be read: {e}", file=sys.stderr)
            print("Please fix or finish saving config.toml before creating a database.", file=sys.stderr)
            return

        try:
            if len(positional) == 1:
                name = positional[0]
                if not self._validate_new_db_name(name, config, disk_config):
                    return
            else:
                while True:
                    name = self._prompt_line("Database name: ").strip()
                    if self._validate_new_db_name(name, config, disk_config):
                        break

            if (Path("databases") / name).exists():
                print(f"Note: Data directory 'databases/{name}' already exists on disk and will be reused.")

            if cli_engine is not None:
                engine = cli_engine
            else:
                while True:
                    raw_engine = self._prompt_line(
                        "Database engine (mariadb/postgresql/redis/valkey) [mariadb]: "
                    ).strip().lower()
                    if raw_engine in ("", "1", "mariadb", "mysql"):
                        engine = "mariadb"
                        break
                    if raw_engine in ("2", "redis"):
                        engine = "redis"
                        break
                    if raw_engine in ("3", "valkey"):
                        engine = "valkey"
                        break
                    if raw_engine in ("4", "postgresql", "postgres", "pgsql"):
                        engine = "postgresql"
                        break
                    print("Unsupported engine. Choose mariadb, postgresql, redis, or valkey.")
            is_redis = engine in ("redis", "valkey")
            is_pg = engine == "postgresql"

            while True:
                raw_ip = self._prompt_line("IP address [127.0.0.1]: ").strip()
                ip = raw_ip or "127.0.0.1"
                normalized = DatabaseManager.normalize_bind_address(ip)
                if re.fullmatch(r"[a-zA-Z0-9.:_-]+", normalized) or normalized == "%":
                    break
                print("Invalid IP address or hostname. Please try again.")

            allowed_hosts = ""
            if not is_redis and not DatabaseManager._is_loopback_bind_address(normalized):
                while True:
                    raw_allowed = self._prompt_line(
                        "Allowed client hosts (e.g. 10.0.0.1,192.168.1.%, leave empty for '%'): "
                    ).strip()
                    if not raw_allowed:
                        allowed_hosts = ""
                        break
                    try:
                        DatabaseManager._parse_allowed_hosts(raw_allowed)
                        allowed_hosts = raw_allowed
                        break
                    except ValueError as e:
                        print(str(e))

            suggested_port = self._suggest_free_port(config, disk_config, engine=engine)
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

            default_user = "default" if is_redis else ("postgres" if is_pg else "root")
            user_re = r"[a-zA-Z0-9_.-]+" if is_redis else r"[a-zA-Z0-9_]+"
            max_user_len = 63 if is_pg else 80
            while True:
                raw_user = self._prompt_line(f"Username [{default_user}]: ").strip()
                username = raw_user or default_user
                if len(username) <= max_user_len and re.fullmatch(user_re, username):
                    if is_pg and username.lower().startswith("pg_"):
                        print("PostgreSQL role names starting with 'pg_' are reserved. Please choose another username.")
                        continue
                    break
                if is_redis:
                    print("Username must be 1-80 alphanumeric characters, '_', '.', or '-'.")
                elif is_pg:
                    print("Username must be 1-63 alphanumeric characters or underscores.")
                else:
                    print("Username must be 1-80 alphanumeric characters or underscores.")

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

            raw_ssl = self._prompt_line("Enable TLS 1.3 encryption? (y/N): ").strip().lower()
            ssl_enabled = raw_ssl in ("y", "yes")
            require_x509 = False
            ssl_san = ""
            if ssl_enabled:
                mtls_prompt = (
                    "Require client certificate / mTLS (tls-auth-clients yes)? (y/N): "
                    if is_redis
                    else (
                        "Require client certificate / mTLS (clientcert=verify-ca)? (y/N): "
                        if is_pg
                        else "Require client certificate / mTLS (REQUIRE X509)? (y/N): "
                    )
                )
                raw_mtls = self._prompt_line(mtls_prompt).strip().lower()
                require_x509 = raw_mtls in ("y", "yes")
                if not is_redis and not is_pg and require_x509 and username.lower() == "root":
                    print(
                        "[WARNING] require-x509 with username 'root' keeps local root usable without X509 "
                        "for internal operations. Consider using a dedicated non-root username for strict mTLS."
                    )
                while True:
                    raw_san = self._prompt_line(
                        "Extra SANs for remote access (e.g. IP:1.2.3.4,DNS:db.example.com, leave empty for local): "
                    ).strip()
                    if not raw_san:
                        ssl_san = ""
                        break
                    try:
                        TlsManager.build_server_sans(ip, raw_san)
                        ssl_san = raw_san
                        break
                    except ValueError as e:
                        print(f"Invalid SAN entry: {e}")

            new_db = DatabaseConfig(
                engine=engine,
                ip=ip,
                port=port,
                username=username,
                password=password,
                auto_start=auto_start,
                auto_backup=auto_backup,
                backup_interval=backup_interval,
                max_local_backups=max_local_backups,
                allowed_hosts=allowed_hosts,
                ssl=ssl_enabled,
                tls_version="TLSv1.3",
                require_secure_transport=True,
                require_x509=require_x509,
                ssl_san=ssl_san,
            )

            generated_tls: TlsBundle | None = None
            if ssl_enabled:
                try:
                    generated_tls = self.db_manager.tls_manager.ensure_database_tls(name, new_db)
                except Exception as e:
                    print(f"[ERROR] Failed to generate TLS certificates: {e}", file=sys.stderr)
                    fallback = self._prompt_line("Continue creating database with TLS disabled? [y/N]: ").strip().lower()
                    if fallback not in ("y", "yes"):
                        return
                    new_db.ssl = False
                    new_db.require_x509 = False
                    new_db.ssl_san = ""

            if not self.config_manager.add_database(name, new_db):
                return

            print(
                f"Database '{name}' successfully added to config.toml! "
                f"(Engine: {new_db.display_engine()}, IP: {ip}, Port: {port}, "
                f"User: {username}, TLS: {self._format_tls_label(new_db)})"
            )
            if generated_tls is not None and not generated_tls.custom_certs:
                self._print_client_cert_paths(generated_tls)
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

    def _handle_tls_command(self, args: list[str]) -> None:
        if len(args) < 2:
            print("Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]")
            return
        rotate_shared_client = False
        per_db_client = False
        positional: list[str] = []
        for tok in args[1:]:
            lower = tok.strip().lower()
            if lower in ("--client", "--rotate-client"):
                rotate_shared_client = True
            elif lower == "--per-db-client":
                per_db_client = True
            elif lower.startswith("-"):
                print(
                    f"Unknown option '{tok}'. "
                    "Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]"
                )
                return
            else:
                positional.append(tok.strip())
        if not positional:
            print("Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]")
            return

        subcommands = {"status", "init", "rotate"}
        if len(positional) == 1:
            if positional[0].lower() in subcommands:
                target_arg, subcmd = "all", positional[0].lower()
            else:
                target_arg, subcmd = positional[0], "status"
        elif positional[-1].lower() in subcommands:
            subcmd = positional[-1].lower()
            target_arg = ",".join(positional[:-1])
        elif positional[0].lower() in subcommands:
            subcmd = positional[0].lower()
            target_arg = ",".join(positional[1:])
        elif len(positional) == 2 and "," not in positional[0] and "," not in positional[1]:
            print(f"Unknown TLS subcommand '{positional[1]}'. Expected: status, init, or rotate.")
            return
        elif "," in "".join(positional):
            target_arg = ",".join(positional)
            subcmd = "status"
        else:
            print("Usage: tls <name|all> <status|init|rotate> [--client] [--per-db-client]")
            return

        config = self.config_manager.get_config()
        disk_config: AppConfig | None = None
        if subcmd == "init":
            try:
                disk_config = self.config_manager.peek_disk_config()
            except Exception as e:
                print(f"[ERROR] config.toml currently has syntax errors or cannot be read: {e}", file=sys.stderr)
                print("Please fix or finish saving config.toml before initializing TLS.", file=sys.stderr)
                return
        else:
            try:
                disk_config = self.config_manager.peek_disk_config()
            except Exception:
                disk_config = None

        if target_arg.lower() == "all":
            source_dbs = disk_config.databases if disk_config is not None else config.databases
            target_names = list(source_dbs.keys())
            if not target_names:
                print("No databases configured in config.toml.")
                return
        else:
            target_names = self._resolve_db_names(target_arg, config, disk_config)
            if not target_names:
                return

        tls_manager = self.db_manager.tls_manager
        if subcmd == "status":
            for name in target_names:
                db_cfg = (
                    disk_config.databases[name]
                    if (disk_config is not None and name in disk_config.databases)
                    else config.databases[name]
                )
                st = tls_manager.describe_database_tls_status(name, db_cfg)
                print(f"\n[TLS] Database: {st.db_name}")
                print(f"  Enabled:       {'YES' if st.enabled else 'NO'}")
                print(f"  Mode:          {'Custom PEM' if st.custom_certs else 'Managed (Shared Root CA)'}")
                print(f"  TLS Version:   {st.tls_version}")
                print(f"  Require SSL:   {st.require_secure_transport}")
                print(f"  Require X509:  {st.require_x509} (mTLS)")
                if st.error:
                    print(f"  [ERROR]        {st.error}")
                self._print_cert_status_line("CA Cert", st.ca_path, st.ca_info)
                self._print_cert_status_line("Server Cert", st.server_cert_path, st.server_info)
                print(f"  Server Key:    {self._format_file_status(st.server_key_path)}")
                if st.server_info and st.server_info.sans:
                    print(f"  Server SANs:   {', '.join(st.server_info.sans)}")
                elif st.expected_sans:
                    print(f"  Expected SANs: {', '.join(st.expected_sans)}")
                if not st.custom_certs:
                    self._print_cert_status_line("Client Cert", st.client_cert_path, st.client_info)
                    print(f"  Client Key:    {self._format_file_status(st.client_key_path)}")
            print()
        elif subcmd == "init":
            for name in target_names:
                base_cfg = (
                    disk_config.databases[name]
                    if (disk_config is not None and name in disk_config.databases)
                    else config.databases[name]
                )
                updated = base_cfg.copy()
                updated.ssl = True
                try:
                    bundle = tls_manager.ensure_database_tls(name, updated)
                    if not self.config_manager.update_database(name, updated):
                        continue
                    print(f"[TLS] Enabled TLS for '{name}' ({bundle.tls_version}).")
                    if not bundle.custom_certs:
                        self._print_client_cert_paths(bundle)
                    if self.db_manager.is_running(name):
                        print(f"  -> Run 'reload {name}' to restart the running database with TLS enabled.")
                except Exception as e:
                    print(f"[ERROR] Failed to initialize TLS for '{name}': {e}", file=sys.stderr)
        elif subcmd == "rotate":
            managed_rotated = 0
            for name in target_names:
                base_cfg = (
                    disk_config.databases[name]
                    if (disk_config is not None and name in disk_config.databases)
                    else config.databases[name]
                )
                try:
                    bundle = tls_manager.rotate_database_tls(
                        name,
                        base_cfg,
                        rotate_shared_client=False,
                        per_db_client=per_db_client,
                    )
                    managed_rotated += 1
                    if not bundle.custom_certs:
                        self._print_client_cert_paths(bundle)
                    if self.db_manager.is_running(name):
                        print(f"  -> Run 'reload {name}' to apply rotated certificates to the running database.")
                except Exception as e:
                    print(f"[ERROR] Failed to rotate TLS certificates for '{name}': {e}", file=sys.stderr)
            if rotate_shared_client and managed_rotated > 0:
                try:
                    tls_manager.rotate_shared_client_cert()
                    print(f"  Shared client cert: {tls_manager.shared_client_cert_path}")
                    print(f"  Shared client key:  {tls_manager.shared_client_key_path}")
                except Exception as e:
                    print(f"[ERROR] Failed to rotate shared client certificate: {e}", file=sys.stderr)

    @staticmethod
    def _print_client_cert_paths(bundle: TlsBundle) -> None:
        print(f"  CA cert:     {bundle.ca_path}")
        if bundle.client_cert_path is not None:
            print(f"  Client cert: {bundle.client_cert_path}")
        if bundle.client_key_path is not None:
            print(f"  Client key:  {bundle.client_key_path}")

    @staticmethod
    def _print_cert_status_line(label: str, path: Path | None, info: CertInfo | None) -> None:
        padded = f"{label + ':':<14} "
        if path is None:
            print(f"  {padded}(not set)")
        elif info is not None:
            print(f"  {padded}{path} (expires: {info.formatted_expiry()})")
        elif path.exists():
            print(f"  {padded}{path} (present, could not inspect)")
        else:
            print(f"  {padded}{path} (missing)")

    @staticmethod
    def _format_file_status(path: Path | None) -> str:
        if path is None:
            return "(not set)"
        return str(path) if path.exists() else f"{path} (missing)"

    @staticmethod
    def _format_tls_label(db: DatabaseConfig | None) -> str:
        if db is None or not db.ssl:
            return "OFF"
        ver = db.tls_version or "TLSv1.3"
        return f"{ver}+mTLS" if db.require_x509 else ver

    @staticmethod
    def _validate_new_db_name(name: str, config: AppConfig, disk_config: AppConfig | None = None) -> bool:
        if not name or len(name) > 64 or not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
            print("Invalid database name. Use 1-64 letters, numbers, hyphens, or underscores.")
            return False
        if name in config.databases or (disk_config is not None and name in disk_config.databases):
            print(f"Database '{name}' already exists in config.toml.")
            return False
        return True

    @staticmethod
    def _suggest_free_port(
        config: AppConfig,
        disk_config: AppConfig | None = None,
        engine: str = "mariadb",
    ) -> int:
        used = {db.port for db in config.databases.values() if db is not None}
        if disk_config is not None:
            used.update(db.port for db in disk_config.databases.values() if db is not None)
        norm = normalize_engine(engine)
        port = 6379 if norm in ("redis", "valkey") else (5432 if norm == "postgresql" else 3306)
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
            normalize_engine(old_db.engine) != normalize_engine(new_db.engine)
            or old_db.port != new_db.port
            or old_db.username != new_db.username
            or old_db.password != new_db.password
            or old_db.ip != new_db.ip
            or old_db.allowed_hosts != new_db.allowed_hosts
            or old_db.ssl != new_db.ssl
            or old_db.tls_version != new_db.tls_version
            or old_db.require_secure_transport != new_db.require_secure_transport
            or old_db.require_x509 != new_db.require_x509
            or old_db.ssl_san != new_db.ssl_san
            or old_db.ssl_ca != new_db.ssl_ca
            or old_db.ssl_cert != new_db.ssl_cert
            or old_db.ssl_key != new_db.ssl_key
        )
