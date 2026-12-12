import hashlib
import hmac
import os
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

from dbc.config.manager import (
    ConfigManager,
    DatabaseConfig,
    _parse_bool,
    remove_database_section_from_toml,
)
from dbc.console.manager import ConsoleManager
from dbc.core.backup_manager import (
    _aes256_encrypt_block,
    _aes256_expand_key,
    _winzip_aes256_ctr_crypt,
    create_aes256_zip,
)
from dbc.core.binary_manager import BinaryManager
from dbc.core.database_manager import DatabaseManager
from dbc.core.log_manager import LogManager
from dbc.core.security import (
    escape_sql_literal,
    format_my_cnf_bytes,
    mariadb_client_auth,
)
from dbc.core.trash_manager import DeleteOutcome, TrashManager


def _decrypt_winzip_aes256_zip(zip_path: Path, password: str) -> bytes:
    with zipfile.ZipFile(zip_path, "r") as zf:
        info = zf.infolist()[0]
        raw = zip_path.read_bytes()
        # Local file header ends after filename + extra
        pos = info.header_offset + 30
        fname_len, extra_len = struct.unpack("<HH", raw[info.header_offset + 26 : info.header_offset + 30])
        data_start = pos + fname_len + extra_len
        payload = raw[data_start : data_start + info.compress_size]

    salt = payload[:16]
    pwd_verify = payload[16:18]
    ciphertext = payload[18:-10]
    auth_code = payload[-10:]

    dk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, 1000, 66)
    aes_key, hmac_key, expected_verify = dk[:32], dk[32:64], dk[64:66]
    assert pwd_verify == expected_verify, "Password verification bytes mismatch"
    expected_auth = hmac.new(hmac_key, ciphertext, "sha1").digest()[:10]
    assert hmac.compare_digest(auth_code, expected_auth), "HMAC auth code mismatch"

    compressed = _winzip_aes256_ctr_crypt(ciphertext, aes_key)
    return zlib.decompress(compressed, -15)


class TestDBC(unittest.TestCase):
    def test_os_and_arch_detection(self):
        self.assertIn(
            True,
            (BinaryManager.is_windows(), BinaryManager.is_linux(), BinaryManager.is_mac()),
        )

    def test_validate_binaries_empty_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(BinaryManager.validate_binaries(Path(tmp)))
            self.assertFalse(BinaryManager.validate_binaries(None))
            self.assertFalse(BinaryManager.validate_binaries(Path(tmp) / "non_existent"))

    def test_databases_safety_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            databases_dir = Path(tmp) / "databases"
            databases_dir.mkdir()
            vital_file = databases_dir / "data.db"
            vital_file.write_text("vital user data", encoding="utf-8")

            BinaryManager.clean_binaries_dir(databases_dir)
            self.assertTrue(vital_file.exists())
            self.assertEqual("vital user data", vital_file.read_text(encoding="utf-8"))

    def test_ensure_executable_permissions_creates_aliases(self):
        with tempfile.TemporaryDirectory() as tmp:
            binaries_dir = Path(tmp) / "mariaDB_binaries"
            bin_dir = binaries_dir / "bin"
            bin_dir.mkdir(parents=True)
            ext = ".exe" if BinaryManager.is_windows() else ""
            (bin_dir / f"mariadb-dump{ext}").write_text("binary", encoding="utf-8")
            (bin_dir / f"mariadb{ext}").write_text("binary", encoding="utf-8")

            BinaryManager.ensure_executable_permissions(binaries_dir)

            self.assertTrue((bin_dir / f"mysqldump{ext}").exists())
            self.assertTrue((bin_dir / f"mysql{ext}").exists())

    def test_resolve_connect_host_ipv4_and_ipv6(self):
        self.assertEqual("127.0.0.1", DatabaseManager.resolve_connect_host("0.0.0.0"))
        self.assertEqual("127.0.0.1", DatabaseManager.resolve_connect_host("%"))
        self.assertEqual("127.0.0.1", DatabaseManager.resolve_connect_host("localhost"))
        self.assertEqual("127.0.0.1", DatabaseManager.resolve_connect_host("127.0.0.1"))
        self.assertEqual("::1", DatabaseManager.resolve_connect_host("::"))
        self.assertEqual("::1", DatabaseManager.resolve_connect_host("::1"))
        self.assertEqual("::1", DatabaseManager.resolve_connect_host("[::1]"))
        self.assertEqual("::1", DatabaseManager.normalize_bind_address("[::1]"))
        self.assertEqual("192.168.1.50", DatabaseManager.resolve_connect_host("192.168.1.50"))

    def test_config_manager_generation_and_loading(self):
        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                cm = ConfigManager()
                self.assertTrue(cm.load_config())
                cfg = cm.get_config()
                self.assertEqual("local", cfg.time_zone)
                self.assertIn("example", cfg.databases)
                self.assertEqual(3306, cfg.databases["example"].port)
            finally:
                os.chdir(orig_cwd)

    def test_apply_time_zone_local_and_iana(self):
        try:
            self.assertEqual("UTC", LogManager.apply_time_zone("UTC"))
            self.assertEqual("Europe/Kyiv", LogManager.apply_time_zone("Europe/Kyiv"))
            label = LogManager.apply_time_zone("local")
            self.assertTrue(label.endswith("(local)"))
            with self.assertRaises(Exception):
                LogManager.apply_time_zone("Invalid/Timezone_XYZ")
        finally:
            LogManager.apply_time_zone("local")

    def test_parse_bool_strict(self):
        self.assertTrue(_parse_bool(True))
        self.assertFalse(_parse_bool(False))
        self.assertTrue(_parse_bool("true"))
        self.assertFalse(_parse_bool("false"))
        self.assertFalse(_parse_bool("0"))
        with self.assertRaises(ValueError):
            _parse_bool("invalid_bool")

    def test_client_auth_pipe_hash_and_escape_sql_literal(self):
        payload = format_my_cnf_bytes('p"a\\s\ns\rw').decode("utf-8")
        self.assertEqual('[client]\npassword="p\\"a\\\\s\\ns\\rw"\n', payload)
        self.assertEqual("a''b\\\\c\\n\\r\\0", escape_sql_literal("a'b\\c\n\r\0"))

        env: dict[str, str] = {}
        with mariadb_client_auth("SecretPass!1", env) as (args, pass_fds):
            if os.name != "nt" and Path("/dev/fd").is_dir():
                self.assertTrue(args[0].startswith("--defaults-file=/dev/fd/"))
                self.assertEqual(1, len(pass_fds))
                self.assertNotIn("MYSQL_PWD", env)
            else:
                self.assertEqual(["--no-defaults"], args)
                self.assertEqual("SecretPass!1", env.get("MYSQL_PWD"))

        sql_text = DatabaseManager._build_bootstrap_sql("mydb", "app_u", "SecretClear'Pass99!", "127.0.0.1")
        self.assertTrue(sql_text.startswith("FLUSH PRIVILEGES;\n"))
        self.assertIn("IDENTIFIED BY 'SecretClear''Pass99!';", sql_text)
        self.assertNotIn("IDENTIFIED VIA mysql_native_password", sql_text)

    def test_zip_slip_and_sha256_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            jar_path = tmp_path / "bad.jar"
            prefix = "ch/vorburger/mariadb4j/mariadb-11.4.5/linux/"
            with zipfile.ZipFile(jar_path, "w") as zf:
                zf.writestr(prefix + "../../escaped.txt", b"pwned")
            with self.assertRaises(RuntimeError):
                BinaryManager._extract_mariadb_archive(jar_path, prefix, tmp_path / "out")

            sample = tmp_path / "sample.bin"
            sample.write_bytes(b"hello")
            self.assertTrue(BinaryManager._verify_sha256(sample, hashlib.sha256(b"hello").hexdigest()))
            self.assertFalse(BinaryManager._verify_sha256(sample, "0" * 64))

    def test_aes256_nist_vector_and_ctr_roundtrip(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected_ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rks = _aes256_expand_key(key)
        self.assertEqual(expected_ct, _aes256_encrypt_block(pt, rks))

        msg = b"Database Creator secret SQL dump payload! " * 50
        ct = _winzip_aes256_ctr_crypt(msg, key)
        self.assertNotEqual(msg, ct)
        decrypted = _winzip_aes256_ctr_crypt(ct, key)
        self.assertEqual(msg, decrypted)

    def test_create_aes256_zip_streaming_multichunk(self):
        with tempfile.TemporaryDirectory() as tmp:
            sql_path = Path(tmp) / "dump.sql"
            payload = (b"INSERT INTO `items` VALUES (1, 'alpha_beta_gamma_0123456789');\n" * 45000)
            self.assertGreater(len(payload), 2_500_000)
            sql_path.write_bytes(payload)

            zip_path = Path(tmp) / "dump.zip"
            with patch("dbc.core.backup_manager.pyzipper", None):
                create_aes256_zip(zip_path, sql_path, "StrongPass!2026")

            self.assertTrue(zip_path.is_file())
            decrypted = _decrypt_winzip_aes256_zip(zip_path, "StrongPass!2026")
            self.assertEqual(payload, decrypted)

    def test_toml_add_remove_preserves_comments(self):
        sample = (
            '# Top comment\n'
            'time-zone = "local"\n\n'
            '[database."db123"] # comment\n'
            'ip = "127.0.0.1"\n'
            'port = 3307\n'
            'password = """\n'
            '[database.keepme]\n'
            '"""\n\n'
            '[database.keepme]\n'
            'ip = "127.0.0.1"\n'
            'port = 3308\n'
        )
        updated = remove_database_section_from_toml(sample, "db123")
        self.assertIn("# Top comment", updated)
        self.assertNotIn('[database."db123"]', updated)
        self.assertIn("[database.keepme]", updated)
        self.assertIn("port = 3308", updated)

    def test_trash_manager_retention_and_permanent_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dbs_dir = tmp_path / "databases"
            trash_dir = tmp_path / "trash"
            tm = TrashManager(dbs_dir, trash_dir)

            db1 = dbs_dir / "db1"
            db1.mkdir(parents=True)
            (db1 / "ibdata1").write_text("table-data", encoding="utf-8")

            res1 = tm.delete_database_data("db1", DatabaseConfig(port=3307, password='p"\\1'), permanent=False)
            self.assertEqual(DeleteOutcome.MOVED_TO_TRASH, res1.outcome)
            self.assertIsNotNone(res1.trash_path)
            self.assertFalse(db1.exists())
            assert res1.trash_path is not None
            self.assertTrue((res1.trash_path / "ibdata1").is_file())
            self.assertTrue((res1.trash_path / TrashManager.META_FILE_NAME).is_file())
            cfg_backup_file = res1.trash_path / TrashManager.CONFIG_BACKUP_NAME
            self.assertTrue(cfg_backup_file.is_file())
            cfg_backup_text = cfg_backup_file.read_text(encoding="utf-8")
            self.assertIn("# Password omitted for security", cfg_backup_text)
            self.assertIn('password = ""', cfg_backup_text)
            self.assertNotIn('p\\"\\\\1', cfg_backup_text)
            self.assertEqual(1, tm.count_trash_items())

            import time
            now = int(time.time())
            self.assertEqual(0, tm.cleanup_expired_trash(now + 6 * 86400))
            self.assertEqual(1, tm.count_trash_items())
            self.assertEqual(1, tm.cleanup_expired_trash(now + 7 * 86400 + 10))
            self.assertEqual(0, tm.count_trash_items())

            db2 = dbs_dir / "db2"
            db2.mkdir(parents=True)
            (db2 / "ibdata1").write_text("bye", encoding="utf-8")
            res2 = tm.delete_database_data("db2", None, permanent=True)
            self.assertEqual(DeleteOutcome.PERMANENTLY_DELETED, res2.outcome)
            self.assertFalse(db2.exists())
            self.assertEqual(0, tm.count_trash_items())

            for i in range(3):
                dup = dbs_dir / "dupdb"
                dup.mkdir(parents=True)
                (dup / "marker.txt").write_text(f"copy-{i}", encoding="utf-8")
                dup_res = tm.delete_database_data("dupdb", None, permanent=False)
                self.assertEqual(DeleteOutcome.MOVED_TO_TRASH, dup_res.outcome)
            self.assertEqual(3, tm.count_trash_items())

            with self.assertRaises(ValueError):
                tm.delete_database_data("../evil", None, permanent=True)

    def test_console_create_and_delete_commands(self):
        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                cm = ConfigManager()
                self.assertTrue(cm.load_config())

                class _DummyDbManager:
                    def __init__(self):
                        self.stopped: list[str] = []
                        self.running: set[str] = set()

                    def is_running(self, name: str) -> bool:
                        return name in self.running

                    def stop_database(self, name: str) -> None:
                        self.stopped.append(name)
                        self.running.discard(name)

                    def start_database(self, name: str, cfg: DatabaseConfig) -> bool:
                        self.running.add(name)
                        return True

                dummy_db = _DummyDbManager()
                tm = TrashManager(Path(tmp) / "databases", Path(tmp) / "trash")

                # 1. Interactive create db123 (port conflict retry + password mismatch retry)
                line_answers = iter(["127.0.0.1", "3306", "3315", "app_u", "n", "y", "12", "5", "n"])
                pw_answers = iter(["PassA", "PassB", 'My"Sec\\1', 'My"Sec\\1'])
                console = ConsoleManager(
                    cm,
                    dummy_db,  # type: ignore[arg-type]
                    None,      # type: ignore[arg-type]
                    tm,
                    prompt_fn=lambda _: next(line_answers),
                    password_fn=lambda _: next(pw_answers),
                )
                try:
                    console._process_command("create db123")
                    cfg = cm.get_config()
                    self.assertIn("db123", cfg.databases)
                    db_cfg = cfg.databases["db123"]
                    self.assertEqual(3315, db_cfg.port)
                    self.assertEqual("app_u", db_cfg.username)
                    self.assertEqual('My"Sec\\1', db_cfg.password)
                    self.assertTrue(db_cfg.auto_backup)
                    self.assertEqual(12, db_cfg.backup_interval)
                    self.assertEqual(5, db_cfg.max_local_backups)

                    # 2. Delete db123 to trash (7 days)
                    db123_dir = Path(tmp) / "databases" / "db123"
                    db123_dir.mkdir(parents=True)
                    (db123_dir / "ibdata1").write_text("data", encoding="utf-8")
                    dummy_db.running.add("db123")

                    trash_answers = iter(["1", "y"])
                    console._custom_prompt_fn = lambda _: next(trash_answers)
                    console._process_command("delete db123")
                    self.assertNotIn("db123", cm.get_config().databases)
                    self.assertIn("db123", dummy_db.stopped)
                    self.assertFalse(db123_dir.exists())
                    self.assertEqual(1, tm.count_trash_items())

                    # 3. Delete example permanently with --force
                    example_dir = Path(tmp) / "databases" / "example"
                    example_dir.mkdir(parents=True)
                    (example_dir / "ibdata1").write_text("data", encoding="utf-8")

                    force_answers = iter(["example"])
                    console._custom_prompt_fn = lambda _: next(force_answers)
                    console._process_command("delete example --force")
                    self.assertNotIn("example", cm.get_config().databases)
                    self.assertFalse(example_dir.exists())
                    self.assertEqual(1, tm.count_trash_items())

                    # 4. External broken config.toml must not be overwritten by create/delete
                    cfg_file = Path(tmp) / "config.toml"
                    valid_text = cfg_file.read_text(encoding="utf-8")
                    cfg_file.write_text('broken = "unterminated\n', encoding="utf-8")
                    console._process_command("create broken_test")
                    console._process_command("delete broken_test")
                    self.assertEqual('broken = "unterminated\n', cfg_file.read_text(encoding="utf-8"))

                    # 5. External valid edit on disk does not leak unreloaded DBs into current_config before reload
                    cfg_file.write_text(valid_text + "\n[database.ext]\nport = 3390\n", encoding="utf-8")
                    ext_lines = iter(["127.0.0.1", "3391", "root", "n", "n", "n"])
                    ext_pws = iter(["pw", "pw"])
                    console._custom_prompt_fn = lambda _: next(ext_lines)
                    console._custom_password_fn = lambda _: next(ext_pws)
                    console._process_command("create db_after")
                    self.assertIn("db_after", cm.get_config().databases)
                    self.assertNotIn("ext", cm.get_config().databases)
                finally:
                    console.manual_backup_executor.shutdown(wait=False, cancel_futures=True)
            finally:
                os.chdir(orig_cwd)

    def test_partial_init_crash_recovery_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "crashtest"
            mysql_dir = data_dir / "mysql"
            mysql_dir.mkdir(parents=True)
            (mysql_dir / "broken_partial.txt").write_text("corrupt", encoding="utf-8")
            marker = data_dir / DatabaseManager.INIT_MARKER_NAME
            marker.write_text("initializing\n", encoding="utf-8")

            dm = DatabaseManager.__new__(DatabaseManager)
            dm.binaries_dir = Path(tmp) / "bins"

            def fake_installer(dd: Path):
                (dd / "mysql").mkdir(parents=True, exist_ok=True)
                (dd / "mysql" / "fresh.frm").write_text("ok", encoding="utf-8")

            with patch.object(dm, "_run_db_installer", side_effect=fake_installer):
                dm._initialize_datadir_if_needed(data_dir)

            self.assertFalse(marker.exists())
            self.assertFalse((mysql_dir / "broken_partial.txt").exists())
            self.assertTrue((mysql_dir / "fresh.frm").exists())


if __name__ == "__main__":
    unittest.main()
