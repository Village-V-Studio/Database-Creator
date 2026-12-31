import hashlib
import hmac
import os
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from typing import Any
from unittest.mock import patch

from dbc.config.manager import (
    AppConfig,
    ConfigManager,
    DatabaseConfig,
    _parse_bool,
    format_database_archive_toml,
    format_database_toml,
    remove_database_section_from_toml,
    replace_database_section_in_toml,
)
from dbc.console.manager import ConsoleManager
from dbc.core.backup_manager import (
    BackupManager,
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
from dbc.core.tls_manager import TlsManager
from dbc.core.trash_manager import DeleteOutcome, TrashManager


def _prompt_feeder(values: list[str]):
    it = iter(values)

    def _next(_prompt: str) -> str:
        return next(it)

    return _next


def _cleanup_dir_contents_with_retry(root: Path) -> None:
    import shutil
    import time

    if not root.exists():
        return
    for _ in range(25):
        failed = False
        for child in list(root.iterdir()):
            try:
                if child.is_symlink() or child.is_file():
                    child.unlink(missing_ok=True)
                elif child.is_dir():
                    shutil.rmtree(child)
            except OSError:
                failed = True
        if not failed:
            return
        time.sleep(0.2)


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
            with self.assertRaises((KeyError, ValueError)):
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
        self.assertIn("IDENTIFIED BY 'SecretClear''Pass99!' REQUIRE NONE;", sql_text)
        self.assertNotIn("IDENTIFIED VIA mysql_native_password", sql_text)

        sql_rotated = DatabaseManager._build_bootstrap_sql(
            "mydb", "app_u", "pw", "127.0.0.1", previous_user="old_app_u"
        )
        self.assertIn("DELETE FROM mysql.global_priv WHERE User='old_app_u';", sql_rotated)
        self.assertIn("DELETE FROM mysql.db WHERE User='old_app_u';", sql_rotated)

        sql_same = DatabaseManager._build_bootstrap_sql(
            "mydb", "app_u", "pw", "127.0.0.1", previous_user="app_u"
        )
        self.assertNotIn("DELETE FROM mysql.global_priv WHERE User='app_u';", sql_same)

        sql_from_root = DatabaseManager._build_bootstrap_sql(
            "mydb", "app_u", "pw", "127.0.0.1", previous_user="root"
        )
        self.assertNotIn("DELETE FROM mysql.global_priv WHERE User='root';", sql_from_root)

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
                        self.tls_manager: Any = None

                    def is_running(self, name: str) -> bool:
                        return name in self.running

                    def stop_database(self, name: str) -> None:
                        self.stopped.append(name)
                        self.running.discard(name)

                    def start_database(self, name: str, cfg: DatabaseConfig) -> bool:
                        self.running.add(name)
                        return True

                dummy_db: Any = _DummyDbManager()
                no_backup: Any = None
                tm = TrashManager(Path(tmp) / "databases", Path(tmp) / "trash")

                # 1. Interactive create db123 (port conflict retry + password mismatch retry)
                console = ConsoleManager(
                    cm,
                    dummy_db,
                    no_backup,
                    tm,
                    prompt_fn=_prompt_feeder(["", "127.0.0.1", "3306", "3315", "app_u", "n", "y", "12", "5", "n", "n"]),
                    password_fn=_prompt_feeder(["PassA", "PassB", 'My"Sec\\1', 'My"Sec\\1']),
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

                    console._custom_prompt_fn = _prompt_feeder(["1", "y"])
                    console._process_command("delete db123")
                    self.assertNotIn("db123", cm.get_config().databases)
                    self.assertIn("db123", dummy_db.stopped)
                    self.assertFalse(db123_dir.exists())
                    self.assertEqual(1, tm.count_trash_items())

                    # 3. Delete example permanently with --force
                    example_dir = Path(tmp) / "databases" / "example"
                    example_dir.mkdir(parents=True)
                    (example_dir / "ibdata1").write_text("data", encoding="utf-8")

                    console._custom_prompt_fn = _prompt_feeder(["example"])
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
                    console._custom_prompt_fn = _prompt_feeder(["", "127.0.0.1", "3391", "root", "n", "n", "n", "n"])
                    console._custom_password_fn = _prompt_feeder(["pw", "pw"])
                    console._process_command("create db_after")
                    self.assertIn("db_after", cm.get_config().databases)
                    self.assertNotIn("ext", cm.get_config().databases)

                    # 6. Interactive create with non-loopback IP + allowed-hosts + TLS 1.3 + mTLS + extra SAN, then tls status/init/rotate
                    dummy_db.tls_manager = TlsManager(Path(tmp) / "certs", Path(tmp) / "databases")
                    console._custom_prompt_fn = _prompt_feeder([
                        "",
                        "10.0.0.2",
                        "10.0.0.1",
                        "3392",
                        "app_tls",
                        "n",
                        "n",
                        "y",
                        "y",
                        "IP:203.0.113.10,DNS:db.example.com",
                        "n",
                    ])
                    console._custom_password_fn = _prompt_feeder(["TlsPass!1", "TlsPass!1"])
                    console._process_command("create tlsdb")
                    tls_cfg = cm.get_config().databases["tlsdb"]
                    self.assertEqual("10.0.0.2", tls_cfg.ip)
                    self.assertEqual("10.0.0.1", tls_cfg.allowed_hosts)
                    self.assertTrue(tls_cfg.ssl)
                    self.assertTrue(tls_cfg.require_x509)
                    self.assertEqual("IP:203.0.113.10,DNS:db.example.com", tls_cfg.ssl_san)
                    self.assertTrue((Path(tmp) / "certs" / "ca.pem").is_file())
                    self.assertTrue((Path(tmp) / "certs" / "client" / "client-cert.pem").is_file())
                    self.assertTrue((Path(tmp) / "certs" / "client" / "client-key.pem").is_file())

                    console._process_command("tls tlsdb status")
                    console._process_command("tls db_after init")
                    self.assertTrue(cm.get_config().databases["db_after"].ssl)
                    ca_before = (Path(tmp) / "certs" / "ca.pem").read_text(encoding="utf-8")
                    console._process_command("tls tlsdb rotate --per-db-client")
                    self.assertEqual(ca_before, (Path(tmp) / "certs" / "ca.pem").read_text(encoding="utf-8"))
                    self.assertTrue((Path(tmp) / "databases" / "tlsdb" / "certs" / "client-cert.pem").is_file())

                    # 6b. Interactive create for valkey (skips allowed-hosts, defaults port 6379 & user default)
                    console._custom_prompt_fn = _prompt_feeder(["valkey", "10.0.0.3", "", "", "n", "n", "n", "n"])
                    console._custom_password_fn = _prompt_feeder(["VkPass!2026", "VkPass!2026"])
                    console._process_command("create cache_vk")
                    vk_cfg = cm.get_config().databases["cache_vk"]
                    self.assertEqual("valkey", vk_cfg.engine)
                    self.assertEqual(6379, vk_cfg.port)
                    self.assertEqual("default", vk_cfg.username)
                    console._process_command("status")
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
            self.assertFalse((Path(tmp) / f"{DatabaseManager.INIT_MARKER_NAME}_crashtest").exists())
            self.assertFalse((mysql_dir / "broken_partial.txt").exists())
            self.assertTrue((mysql_dir / "fresh.frm").exists())

            data_dir2 = Path(tmp) / "crashtest2"
            mysql_dir2 = data_dir2 / "mysql"
            mysql_dir2.mkdir(parents=True)
            (mysql_dir2 / "broken_partial2.txt").write_text("corrupt", encoding="utf-8")
            sibling_marker2 = Path(tmp) / f"{DatabaseManager.INIT_MARKER_NAME}_crashtest2"
            sibling_marker2.write_text("initializing\n", encoding="utf-8")

            with patch.object(dm, "_run_db_installer", side_effect=fake_installer):
                dm._initialize_datadir_if_needed(data_dir2)

            self.assertFalse(sibling_marker2.exists())
            self.assertFalse((mysql_dir2 / "broken_partial2.txt").exists())
            self.assertTrue((mysql_dir2 / "fresh.frm").exists())

    def test_tls_config_roundtrip_and_bootstrap_sql(self):
        cfg = DatabaseConfig(
            ip="127.0.0.1",
            port=3310,
            username="app_user",
            password="db_secret_value",
            ssl=True,
            tls_version="TLSv1.2,TLSv1.3",
            require_secure_transport=True,
            require_x509=True,
            ssl_san="IP:203.0.113.10,DNS:db.example.com",
            ssl_ca="/tmp/ca.pem",
            ssl_cert="/tmp/cert.pem",
            ssl_key="/tmp/key.pem",
        )
        base_toml = '[database.appdb]\nip = "127.0.0.1"\nport = 3310\nssl = false\n'
        updated = replace_database_section_in_toml(base_toml, "appdb", format_database_toml("appdb", cfg))
        parsed = ConfigManager._parse_raw_toml(updated)
        db = parsed.databases["appdb"]
        self.assertTrue(db.ssl)
        self.assertEqual("TLSv1.2,TLSv1.3", db.tls_version)
        self.assertTrue(db.require_x509)
        self.assertEqual("IP:203.0.113.10,DNS:db.example.com", db.ssl_san)
        self.assertEqual("/tmp/ca.pem", db.ssl_ca)
        self.assertEqual("/tmp/cert.pem", db.ssl_cert)
        self.assertEqual("/tmp/key.pem", db.ssl_key)

        archived = format_database_archive_toml("appdb", cfg)
        self.assertIn("ssl = true", archived)
        self.assertIn("require-x509 = true", archived)
        self.assertIn('ssl-key = ""', archived)
        self.assertNotIn("/tmp/key.pem", archived)
        self.assertNotIn("db_secret_value", archived)

        sql_plain = DatabaseManager._build_bootstrap_sql("mydb", "app_u", "pw", "127.0.0.1", ssl=False)
        self.assertIn("'app_u'@'127.0.0.1' IDENTIFIED BY 'pw' REQUIRE NONE;", sql_plain)

        sql_ssl = DatabaseManager._build_bootstrap_sql(
            "mydb", "app_u", "pw", "127.0.0.1", ssl=True, require_secure_transport=True, require_x509=False
        )
        self.assertIn("'app_u'@'127.0.0.1' IDENTIFIED BY 'pw' REQUIRE SSL;", sql_ssl)
        self.assertIn("'root'@'localhost' IDENTIFIED BY 'pw' REQUIRE NONE;", sql_ssl)

        sql_mtls = DatabaseManager._build_bootstrap_sql(
            "mydb", "app_u", "pw", "127.0.0.1", ssl=True, require_secure_transport=True, require_x509=True
        )
        self.assertIn("'app_u'@'127.0.0.1' IDENTIFIED BY 'pw' REQUIRE X509;", sql_mtls)
        self.assertIn("'root'@'localhost' IDENTIFIED BY 'pw' REQUIRE NONE;", sql_mtls)
        self.assertNotIn("'app_u'@'%'", sql_mtls)

        # Non-loopback bind IP (e.g. WireGuard / LAN) automatically grants '%' when allowed-hosts is empty
        sql_lan = DatabaseManager._build_bootstrap_sql(
            "mydb", "app_u", "pw", "10.0.0.2", ssl=True, require_secure_transport=True, require_x509=True
        )
        self.assertIn("'app_u'@'%' IDENTIFIED BY 'pw' REQUIRE X509;", sql_lan)

        # Explicit allowed-hosts grants only listed hosts (+ local) and revokes stale hosts
        sql_restricted = DatabaseManager._build_bootstrap_sql(
            "mydb",
            "app_u",
            "pw",
            "10.0.0.2",
            ssl=True,
            require_secure_transport=True,
            require_x509=True,
            allowed_hosts="10.0.0.1,192.168.1.%",
        )
        self.assertIn("'app_u'@'10.0.0.1' IDENTIFIED BY 'pw' REQUIRE X509;", sql_restricted)
        self.assertIn("'app_u'@'192.168.1.%' IDENTIFIED BY 'pw' REQUIRE X509;", sql_restricted)
        self.assertNotIn("'app_u'@'%'", sql_restricted)
        self.assertIn("DELETE FROM mysql.global_priv WHERE User='app_u' AND Host NOT IN (", sql_restricted)
        self.assertIn("DELETE FROM mysql.db WHERE User='app_u' AND Host NOT IN (", sql_restricted)

        payload_ssl = format_my_cnf_bytes("pw", ssl_ca="/tmp/ca.pem", ssl_verify_server_cert=False).decode("utf-8")
        self.assertIn('ssl-ca="', payload_ssl)
        self.assertIn("ssl-verify-server-cert=0\n", payload_ssl)

    def test_tls_manager_certs_san_regen_permissions_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            tm = TlsManager(tp / "certs", tp / "databases")
            cfg = DatabaseConfig(
                ip="127.0.0.1",
                ssl=True,
                tls_version="TLSv1.3",
                require_x509=True,
                ssl_san="IP:203.0.113.10,DNS:db.example.com",
            )
            with self.assertRaises(ValueError):
                TlsManager.validate_tls_version("TLSv1.0")
            self.assertEqual("TLSv1.2,TLSv1.3", TlsManager.validate_tls_version("tlsv1.2, TLSv1.3"))

            b1 = tm.ensure_database_tls("alpha", cfg)
            self.assertTrue(b1.ca_path.is_file())
            self.assertIsNotNone(b1.client_cert_path)
            self.assertIsNotNone(b1.client_key_path)
            assert b1.client_cert_path is not None and b1.client_key_path is not None
            self.assertTrue(b1.client_cert_path.is_file())
            self.assertTrue(b1.client_key_path.read_text(encoding="utf-8").startswith("-----BEGIN PRIVATE KEY-----"))

            if os.name != "nt":
                self.assertEqual(0o600, tm.ca_key_path.stat().st_mode & 0o777)
                self.assertEqual(0o600, b1.client_key_path.stat().st_mode & 0o777)
                self.assertEqual(0o600, b1.server_key_path.stat().st_mode & 0o777)

            info = TlsManager.inspect_certificate(b1.server_cert_path)
            self.assertIn(TlsManager.canonicalize_san("DNS", "localhost"), info.canonical_sans)
            self.assertIn(TlsManager.canonicalize_san("IP", "127.0.0.1"), info.canonical_sans)
            self.assertIn(TlsManager.canonicalize_san("IP", "::1"), info.canonical_sans)
            self.assertIn(TlsManager.canonicalize_san("IP", "203.0.113.10"), info.canonical_sans)
            self.assertIn(TlsManager.canonicalize_san("DNS", "db.example.com"), info.canonical_sans)

            with patch.object(TlsManager, "find_openssl_executable", return_value=None):
                fallback_info = TlsManager.inspect_certificate(b1.server_cert_path)
            self.assertEqual(info.canonical_sans, fallback_info.canonical_sans)
            self.assertIsNotNone(fallback_info.not_after)

            # No regeneration when SANs unchanged (verifies ::1 canonicalization)
            srv_before = b1.server_cert_path.read_text(encoding="utf-8")
            ca_before = b1.ca_path.read_text(encoding="utf-8")
            tm.ensure_database_tls("alpha", cfg)
            self.assertEqual(srv_before, b1.server_cert_path.read_text(encoding="utf-8"))
            self.assertEqual(ca_before, b1.ca_path.read_text(encoding="utf-8"))

            # Automatic regeneration when ssl-san changes
            cfg.ssl_san = "IP:203.0.113.20,DNS:db2.example.com"
            tm.ensure_database_tls("alpha", cfg)
            self.assertNotEqual(srv_before, b1.server_cert_path.read_text(encoding="utf-8"))
            self.assertEqual(ca_before, b1.ca_path.read_text(encoding="utf-8"))
            info2 = TlsManager.inspect_certificate(b1.server_cert_path)
            self.assertIn(TlsManager.canonicalize_san("IP", "203.0.113.20"), info2.canonical_sans)
            self.assertIn(TlsManager.canonicalize_san("DNS", "db2.example.com"), info2.canonical_sans)

            # Rotation keeps CA intact and generates optional per-DB client cert
            rotated = tm.rotate_database_tls("alpha", cfg, rotate_shared_client=False, per_db_client=True)
            self.assertEqual(ca_before, rotated.ca_path.read_text(encoding="utf-8"))
            self.assertTrue(tm.get_db_client_cert_path("alpha").is_file())

            # Key-certificate mismatch detection & automatic recovery
            self.assertTrue(TlsManager._key_matches_certificate(b1.server_key_path, b1.server_cert_path))
            b1.server_key_path.write_text(b1.client_key_path.read_text(encoding="utf-8"), encoding="utf-8")
            self.assertFalse(TlsManager._key_matches_certificate(b1.server_key_path, b1.server_cert_path))
            tm.ensure_database_tls("alpha", cfg)
            self.assertTrue(TlsManager._key_matches_certificate(b1.server_key_path, b1.server_cert_path))

            # Shared client cert standalone rotation preserves CA
            shared_before = tm.shared_client_cert_path.read_text(encoding="utf-8")
            tm.rotate_shared_client_cert()
            self.assertNotEqual(shared_before, tm.shared_client_cert_path.read_text(encoding="utf-8"))
            self.assertEqual(ca_before, tm.ca_cert_path.read_text(encoding="utf-8"))
            self.assertTrue(TlsManager._key_matches_certificate(tm.shared_client_key_path, tm.shared_client_cert_path))

            # Corrupted/empty Root CA triggers automatic CA + server + shared & per-DB client recovery
            db_client_before = tm.get_db_client_cert_path("alpha").read_text(encoding="utf-8")
            tm.ca_cert_path.write_text("", encoding="utf-8")
            recovered = tm.ensure_database_tls("alpha", cfg)
            self.assertNotEqual(ca_before, tm.ca_cert_path.read_text(encoding="utf-8"))
            self.assertNotEqual(db_client_before, tm.get_db_client_cert_path("alpha").read_text(encoding="utf-8"))
            self.assertEqual(tm.get_db_client_cert_path("alpha"), recovered.client_cert_path)
            self.assertTrue(TlsManager._key_matches_certificate(tm.ca_key_path, tm.ca_cert_path))
            self.assertTrue(TlsManager._key_matches_certificate(b1.server_key_path, b1.server_cert_path))
            self.assertTrue(
                TlsManager._key_matches_certificate(tm.get_db_client_key_path("alpha"), tm.get_db_client_cert_path("alpha"))
            )

            if os.name != "nt":
                link = tp / "ca-link.pem"
                link.symlink_to(b1.ca_path)
                sym_cfg = DatabaseConfig(
                    ssl=True,
                    ssl_ca=str(link),
                    ssl_cert=str(b1.server_cert_path),
                    ssl_key=str(b1.server_key_path),
                )
                with self.assertRaises(PermissionError):
                    tm.ensure_database_tls("alpha", sym_cfg)

    def test_end_to_end_tls13_mtls_mariadb(self):
        import socket
        import subprocess

        dbc_jar = Path(__file__).resolve().parents[2] / "java" / "target" / "DBC.jar"
        if not dbc_jar.is_file() or not BinaryManager.is_linux() or not BinaryManager.is_x86_64():
            self.skipTest("Embedded Linux x86_64 MariaDB jar not available for offline TLS e2e test")

        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            bins = tp / "mariaDB_binaries"
            prefix = "ch/vorburger/mariadb4j/mariadb-11.4.5/linux/"
            with zipfile.ZipFile(dbc_jar) as zf:
                for m in zf.infolist():
                    if m.filename.startswith(prefix) and not m.is_dir():
                        rel = m.filename[len(prefix):]
                        out = bins / rel
                        out.parent.mkdir(parents=True, exist_ok=True)
                        out.write_bytes(zf.read(m))
                        os.chmod(out, 0o700)

            with socket.socket() as ss:
                ss.bind(("127.0.0.1", 0))
                free_port = ss.getsockname()[1]

            dm = None
            try:
                os.chdir(tp)
                app_cfg = AppConfig(password="AesBackupPass!2026")
                db_cfg = DatabaseConfig(
                    ip="127.0.0.1",
                    port=free_port,
                    username="app_mtls",
                    password="MtlsPass!2026",
                    ssl=True,
                    tls_version="TLSv1.3",
                    require_secure_transport=True,
                    require_x509=True,
                )
                dm = DatabaseManager(app_cfg)
                bm = BackupManager(dm)
                self.assertTrue(dm.start_database("mtlsdb", db_cfg))

                cli = dm.get_binaries_dir() / "bin" / "mariadb"
                dump = dm.get_binaries_dir() / "bin" / "mariadb-dump"
                ca_pem = dm.tls_manager.ca_cert_path
                client_cert = dm.tls_manager.shared_client_cert_path
                client_key = dm.tls_manager.shared_client_key_path

                env = os.environ.copy()
                BinaryManager.configure_library_environment(env, dm.get_binaries_dir())
                env["MYSQL_PWD"] = "MtlsPass!2026"

                # Plain TCP rejected
                r_plain = subprocess.run(
                    [str(cli), "--no-defaults", "--protocol=tcp", "--skip-ssl", "-h", "127.0.0.1", "-P", str(free_port), "-u", "app_mtls", "-e", "SELECT 1;"],
                    env=env, capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(0, r_plain.returncode)

                # TLS without client cert rejected (REQUIRE X509)
                r_no_cert = subprocess.run(
                    [str(cli), "--no-defaults", "--protocol=tcp", f"--ssl-ca={ca_pem}", "-h", "127.0.0.1", "-P", str(free_port), "-u", "app_mtls", "-e", "SELECT 1;"],
                    env=env, capture_output=True, text=True, timeout=15,
                )
                self.assertNotEqual(0, r_no_cert.returncode)

                # mTLS succeeds over TLSv1.3
                r_mtls = subprocess.run(
                    [
                        str(cli), "--no-defaults", "--protocol=tcp",
                        f"--ssl-ca={ca_pem}", f"--ssl-cert={client_cert}", f"--ssl-key={client_key}",
                        "-h", "127.0.0.1", "-P", str(free_port), "-u", "app_mtls",
                        "-e", "SHOW STATUS LIKE 'Ssl_version';",
                    ],
                    env=env, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(0, r_mtls.returncode, r_mtls.stderr)
                self.assertIn("TLSv1.3", r_mtls.stdout)

                # Logical backup succeeds
                self.assertTrue(bm.run_backup("mtlsdb", db_cfg, app_cfg, True))

                # TCP + ssl-ca dump path (Windows simulation) succeeds
                env_root = os.environ.copy()
                BinaryManager.configure_library_environment(env_root, dm.get_binaries_dir())
                env_root["MYSQL_PWD"] = "MtlsPass!2026"
                r_dump = subprocess.run(
                    [
                        str(dump), "--no-defaults", "--protocol=tcp",
                        f"--ssl-ca={ca_pem}", "--ssl-verify-server-cert=0",
                        "-h", "127.0.0.1", "-P", str(free_port), "-u", "root", "mtlsdb",
                    ],
                    env=env_root, capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(0, r_dump.returncode, r_dump.stderr)

                dm.stop_database("mtlsdb")
                self.assertFalse(dm.is_running("mtlsdb"))
            finally:
                if dm is not None:
                    dm.stop_all()
                os.chdir(orig_cwd)

    def test_version_file_matches_java_pom(self):
        import re

        root_dir = Path(__file__).resolve().parents[2]
        version = (root_dir / "VERSION").read_text(encoding="utf-8").strip()
        self.assertRegex(version, r"^\d+\.\d+(\.\d+)?(-[a-zA-Z0-9.]+)?$")
        pom_text = (root_dir / "java" / "pom.xml").read_text(encoding="utf-8")
        match = re.search(r"<revision>([^<]+)</revision>", pom_text)
        self.assertIsNotNone(match, "Missing <revision> element in java/pom.xml")
        assert match is not None
        self.assertEqual(version, match.group(1).strip())

    def test_scheduled_backup_upload_failure_preserves_local_backups_and_retries_upload(self):
        import datetime
        import subprocess
        import time
        from dbc.core.scheduler import Scheduler

        def _fake_dump_run(cmd: Any, *, stdout: Any = None, **kwargs: Any) -> Any:
            if stdout is not None and hasattr(stdout, "write"):
                stdout.write(b"SELECT 1;\n")
                stdout.flush()
            empty: Any = "" if kwargs.get("text") else b""
            return subprocess.CompletedProcess(cmd, 0, empty, empty)

        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            try:
                os.chdir(tp)
                app_cfg = AppConfig(backup_type="server")
                db_cfg = DatabaseConfig(auto_backup=True, backup_interval=1, max_local_backups=3)
                app_cfg.databases["appdb"] = db_cfg

                cm = ConfigManager()
                cm.current_config = app_cfg

                fake_bin = tp / "bins" / "bin"
                fake_bin.mkdir(parents=True)
                dump_exe = fake_bin / ("mariadb-dump.exe" if os.name == "nt" else "mariadb-dump")
                dump_exe.write_text("stub", encoding="utf-8")

                class _FakeDb:
                    def is_running(self, _name: str) -> bool:
                        return True

                    def get_binaries_dir(self) -> Path:
                        return tp / "bins"

                    def get_active_config(self, _name: str):
                        return db_cfg

                    def resolve_internal_client_target(self, _name: str, _cfg: DatabaseConfig):
                        from dbc.core.database_manager import ClientTarget

                        return ClientTarget(["--protocol=tcp"], None, False)

                fake_db: Any = _FakeDb()
                bm = BackupManager(fake_db)

                old1 = bm.backups_dir / "appdb_2025-01-01_00-00-00.zip"
                old2 = bm.backups_dir / "appdb_2025-01-02_00-00-00.zip"
                old1.write_bytes(b"old1")
                old2.write_bytes(b"old2")
                os.utime(old1, (1700000000, 1700000000))
                os.utime(old2, (1700086400, 1700086400))

                # Test same-second _1.zip disambiguation and keeping old1/old2
                fixed_dt = datetime.datetime(2026, 12, 29, 20, 30, 0, tzinfo=datetime.timezone.utc)
                with (
                    patch.object(LogManager, "now", return_value=fixed_dt),
                    patch("dbc.core.backup_manager.subprocess.run", side_effect=_fake_dump_run),
                    patch.object(bm, "_upload_to_server", return_value=False) as mock_upload,
                ):
                    self.assertFalse(bm.run_backup("appdb", db_cfg, app_cfg, False))
                    self.assertTrue(bm.has_pending_upload("appdb"))
                    self.assertTrue(old1.is_file())
                    self.assertTrue(old2.is_file())
                    self.assertEqual(3, len(list(bm.backups_dir.glob("appdb_*.zip"))))
                    self.assertEqual(1, mock_upload.call_count)

                    # Second backup in the exact same second must create _1.zip without overwriting first zip
                    self.assertFalse(bm.run_backup("appdb", db_cfg, app_cfg, True))
                    zips_now = sorted(p.name for p in bm.backups_dir.glob("appdb_*.zip"))
                    self.assertEqual(3, len(zips_now))
                    self.assertIn("appdb_2026-12-29_20-30-00.zip", zips_now)
                    self.assertIn("appdb_2026-12-29_20-30-00_1.zip", zips_now)
                    self.assertIsNotNone(bm.get_latest_backup_time("appdb"))

                # Rebuild 3 known backups (old1, old2, pending) and test Scheduler upload retry
                for p in list(bm.backups_dir.glob("appdb_*.zip")):
                    p.unlink()
                old1.write_bytes(b"old1")
                old2.write_bytes(b"old2")
                os.utime(old1, (1700000000, 1700000000))
                os.utime(old2, (1700086400, 1700086400))
                with (
                    patch("dbc.core.backup_manager.subprocess.run", side_effect=_fake_dump_run),
                    patch.object(bm, "_upload_to_server", return_value=False),
                ):
                    self.assertFalse(bm.run_backup("appdb", db_cfg, app_cfg, False))
                self.assertTrue(bm.has_pending_upload("appdb"))

                sched = Scheduler(cm, bm)
                sched._last_backup_times["appdb"] = time.time() - 60.0
                sched._last_attempt_times["appdb"] = time.time() - 1000.0
                with patch.object(bm, "_upload_to_server", return_value=True) as mock_retry:
                    sched._check_backups()
                    sched.stop()
                self.assertEqual(1, mock_retry.call_count)
                self.assertFalse(bm.has_pending_upload("appdb"))
                self.assertTrue(old1.is_file())
                self.assertTrue(old2.is_file())
                self.assertEqual(3, len(list(bm.backups_dir.glob("appdb_*.zip"))))
            finally:
                os.chdir(orig_cwd)

    def test_reload_lifecycle_and_tls_init_preserves_disk_edits(self):
        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            try:
                os.chdir(tp)
                cfg_file = tp / "config.toml"
                cfg_file.write_text(
                    'time-zone = "local"\n'
                    'log-level = "warn"\n'
                    'logs = false\n'
                    'backup-type = "local"\n'
                    'password = ""\n\n'
                    '[database.db1]\n'
                    'ip = "127.0.0.1"\n'
                    'port = 3311\n'
                    'username = "u1"\n'
                    'password = "p1"\n'
                    'auto-start = false\n\n'
                    '[database.db2]\n'
                    'ip = "127.0.0.1"\n'
                    'port = 3312\n'
                    'username = "u2"\n'
                    'password = "p2"\n'
                    'auto-start = true\n',
                    encoding="utf-8",
                )
                cm = ConfigManager()
                self.assertTrue(cm.load_config())

                class _FakeDb:
                    def __init__(self):
                        self.running: dict[str, DatabaseConfig] = {"db2": cm.get_config().databases["db2"].copy()}
                        self.started: list[str] = []
                        self.stopped: list[str] = []
                        self.tls_manager = TlsManager(tp / "certs", tp / "databases")

                    def is_running(self, name: str) -> bool:
                        return name in self.running

                    def get_running_names(self) -> list[str]:
                        return list(self.running.keys())

                    def get_active_config(self, name: str):
                        c = self.running.get(name)
                        return c.copy() if c is not None else None

                    def has_active_tls_files_changed(self, _name: str) -> bool:
                        return False

                    def start_database(self, name: str, cfg: DatabaseConfig) -> bool:
                        self.running[name] = cfg.copy()
                        self.started.append(name)
                        return True

                    def stop_database(self, name: str) -> None:
                        self.running.pop(name, None)
                        self.stopped.append(name)

                fake_db: Any = _FakeDb()
                no_backup: Any = None
                console = ConsoleManager(cm, fake_db, no_backup)
                try:
                    # 1. Edit db1 on disk (not reloaded yet), remove db2, add db3 with auto-start = true
                    cfg_file.write_text(
                        'time-zone = "local"\n'
                        'log-level = "warn"\n'
                        'logs = false\n'
                        'backup-type = "local"\n'
                        'password = ""\n\n'
                        '[database.db1]\n'
                        'ip = "127.0.0.1"\n'
                        'port = 3311\n'
                        'username = "u1"\n'
                        'password = "disk_pw"\n'
                        'auto-start = false\n'
                        'require-x509 = true\n'
                        'ssl-san = "DNS:db1.example.com"\n\n'
                        '[database.db3]\n'
                        'ip = "127.0.0.1"\n'
                        'port = 3313\n'
                        'username = "u3"\n'
                        'password = "p3"\n'
                        'auto-start = true\n',
                        encoding="utf-8",
                    )

                    # tls db1 init must preserve unreloaded disk edits (password, require-x509, ssl-san)
                    console._process_command("tls db1 init")
                    saved_disk = cm.peek_disk_config()
                    assert saved_disk is not None
                    self.assertTrue(saved_disk.databases["db1"].ssl)
                    self.assertEqual("disk_pw", saved_disk.databases["db1"].password)
                    self.assertTrue(saved_disk.databases["db1"].require_x509)
                    self.assertEqual("DNS:db1.example.com", saved_disk.databases["db1"].ssl_san)

                    # tls with comma+space targets works
                    console._process_command("tls db1, db3 status")

                    # targeted reload db1 updates stopped db1 without starting it, and does NOT orphan db2 or lose db3
                    console._process_command("reload db1")
                    self.assertNotIn("db1", fake_db.started)
                    self.assertIn("db2", fake_db.running)
                    self.assertIn("db2", cm.get_config().databases)
                    self.assertNotIn("db3", cm.get_config().databases)

                    # subsequent global reload stops removed db2 and starts newly added auto-start db3
                    console._process_command("reload")
                    self.assertNotIn("db2", fake_db.running)
                    self.assertIn("db2", fake_db.stopped)
                    self.assertIn("db3", fake_db.running)
                    self.assertIn("db3", fake_db.started)

                    # manually stopped db3 (which already has auto-start = true) must NOT restart on config edit + reload
                    fake_db.stop_database("db3")
                    fake_db.started.clear()
                    text = cfg_file.read_text(encoding="utf-8").replace('password = "p3"', 'password = "p3_new"')
                    cfg_file.write_text(text, encoding="utf-8")
                    console._process_command("reload")
                    self.assertNotIn("db3", fake_db.running)
                    self.assertNotIn("db3", fake_db.started)
                finally:
                    console.manual_backup_executor.shutdown(wait=False, cancel_futures=True)
            finally:
                os.chdir(orig_cwd)

    def test_long_db_name_64_chars_tls_cn_and_socket_path(self):
        from dbc.core.security import resolve_unix_socket_path

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            tm = TlsManager(tp / "certs", tp / "databases")
            cfg = DatabaseConfig(ip="127.0.0.1", ssl=True, tls_version="TLSv1.3", require_x509=True)
            long_name = "a" * 58
            bundle = tm.rotate_database_tls(long_name, cfg, rotate_shared_client=False, per_db_client=True)
            self.assertTrue(bundle.server_cert_path.is_file())
            self.assertTrue(tm.get_db_client_cert_path(long_name).is_file())

            with self.assertRaises(ValueError):
                TlsManager.validate_db_name("b" * 65)

            if os.name != "nt":
                sock_path = resolve_unix_socket_path(3306, "c" * 64)
                self.assertLessEqual(len(str(sock_path)), 96)

    def test_binary_manager_never_selects_generic_usr_share_and_dualstream_compat(self):
        import io
        from dbc.core.log_manager import _DualStream

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            generic = tp / "share"
            generic.mkdir()
            (generic / "random.txt").write_text("not mariadb", encoding="utf-8")
            self.assertFalse(BinaryManager._is_mariadb_share_dir(generic))

            mariadb_share = tp / "mysql_share"
            mariadb_share.mkdir()
            (mariadb_share / "mysql_system_tables.sql").write_text("-- sql", encoding="utf-8")
            self.assertTrue(BinaryManager._is_mariadb_share_dir(mariadb_share))

            sink = io.StringIO()
            ds = _DualStream(sink, is_err=False)
            self.assertTrue(ds.writable())
            ds.writelines(["line1\n", "line2\n"])
            self.assertEqual("line1\nline2\n", sink.getvalue())
            self.assertEqual(sink.errors, ds.errors)

    def test_multi_engine_config_parsing_and_redis_conf(self):
        from dbc.config.manager import normalize_engine
        from dbc.core.redis_engine import RedisEngine
        from dbc.core.tls_manager import TlsBundle

        self.assertEqual("mariadb", normalize_engine(None))
        self.assertEqual("mariadb", normalize_engine(""))
        self.assertEqual("mariadb", normalize_engine("mysql"))
        self.assertEqual("redis", normalize_engine("REDIS"))
        self.assertEqual("valkey", normalize_engine("Valkey"))
        with self.assertRaises(ValueError):
            normalize_engine("sqlite")

        toml_text = (
            '[database.legacy]\n'
            'ip = "127.0.0.1"\n\n'
            '[database.mysql_alias]\n'
            'engine = "mysql"\n\n'
            '[database.cache_alias]\n'
            'type = "redis"\n\n'
            '[database.vk]\n'
            'engine = "valkey"\n'
            'port = 6385\n'
            'username = "vk_user"\n'
        )
        parsed = ConfigManager._parse_raw_toml(toml_text)
        self.assertEqual("mariadb", parsed.databases["legacy"].engine)
        self.assertEqual(3306, parsed.databases["legacy"].port)
        self.assertEqual("root", parsed.databases["legacy"].username)
        self.assertEqual("mariadb", parsed.databases["mysql_alias"].engine)
        self.assertEqual("redis", parsed.databases["cache_alias"].engine)
        self.assertEqual(6379, parsed.databases["cache_alias"].port)
        self.assertEqual("default", parsed.databases["cache_alias"].username)
        self.assertEqual("valkey", parsed.databases["vk"].engine)
        self.assertEqual(6385, parsed.databases["vk"].port)
        self.assertEqual("vk_user", parsed.databases["vk"].username)

        with self.assertRaises(ValueError):
            ConfigManager._parse_raw_toml('[database.bad]\nengine = "unknown_db"\n')

        r_default = DatabaseConfig(engine="redis")
        self.assertEqual(6379, r_default.port)
        self.assertEqual("default", r_default.username)

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            secret_pw = 'My"Weird\\Pass!2026'
            conf_path = tp / "redis.conf"
            cfg = DatabaseConfig(
                engine="redis",
                ip="127.0.0.1",
                port=6399,
                username="app_cache",
                password=secret_pw,
                ssl=True,
                tls_version="TLSv1.2,TLSv1.3",
                require_x509=True,
            )
            bundle = TlsBundle(
                ca_path=tp / "ca.pem",
                server_cert_path=tp / "srv.pem",
                server_key_path=tp / "srv.key",
                client_cert_path=tp / "cli.pem",
                client_key_path=tp / "cli.key",
                tls_version="TLSv1.2,TLSv1.3",
                custom_certs=False,
            )
            RedisEngine.write_redis_conf(conf_path, tp / "data", cfg, None, bundle, major_version=6)
            text = conf_path.read_text(encoding="utf-8")
            self.assertNotIn(secret_pw, text)
            self.assertNotIn("app_cache", text)
            self.assertNotIn("requirepass", text)
            if os.name == "nt":
                self.assertNotIn("user default off resetpass", text)
            else:
                self.assertIn("user default off resetpass", text)
            self.assertIn("port 0", text)
            self.assertIn("tls-port 6399", text)
            self.assertIn('tls-protocols "TLSv1.2 TLSv1.3"', text)
            self.assertIn("tls-auth-clients yes", text)
            if os.name != "nt":
                self.assertEqual(0o600, conf_path.stat().st_mode & 0o777)

            runtime_text = RedisEngine.build_runtime_conf_bytes(
                tp / "data", cfg, None, bundle, major_version=6
            ).decode("utf-8")
            self.assertIn('user default off resetpass', runtime_text)
            self.assertIn('user app_cache on resetpass ">My\\"Weird\\\\Pass!2026" ~* +@all', runtime_text)

            v5_conf = tp / "redis_v5.conf"
            RedisEngine.write_redis_conf(v5_conf, tp / "data", cfg, None, None, major_version=5)
            v5_disk = v5_conf.read_text(encoding="utf-8")
            self.assertNotIn(secret_pw, v5_disk)
            self.assertNotIn("requirepass", v5_disk)
            v5_runtime = RedisEngine.build_runtime_conf_bytes(
                tp / "data", cfg, None, None, major_version=5
            ).decode("utf-8")
            self.assertIn('requirepass "My\\"Weird\\\\Pass!2026"', v5_runtime)

            root_cfg = DatabaseConfig(engine="redis", port=6400, username="root", password=secret_pw)
            root_conf = tp / "redis_root.conf"
            RedisEngine.write_redis_conf(root_conf, tp / "data", root_cfg, None, None, major_version=6)
            root_disk = root_conf.read_text(encoding="utf-8")
            self.assertNotIn(secret_pw, root_disk)
            if os.name == "nt":
                self.assertNotIn("user default off resetpass", root_disk)
            else:
                self.assertIn("user default off resetpass", root_disk)
            root_runtime = RedisEngine.build_runtime_conf_bytes(
                tp / "data", root_cfg, None, None, major_version=6
            ).decode("utf-8")
            self.assertIn("user default off resetpass", root_runtime)
            self.assertIn('user root on resetpass ">My\\"Weird\\\\Pass!2026" ~* +@all', root_runtime)

    def test_engine_mix_directory_guard(self):
        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            dm = None
            try:
                os.chdir(tp)
                app_cfg = AppConfig()
                app_cfg.databases["r_only"] = DatabaseConfig(engine="redis", port=16379)
                dm = DatabaseManager(app_cfg)

                maria_dir = tp / "databases" / "maria_data" / "mysql"
                maria_dir.mkdir(parents=True)
                self.assertFalse(dm.start_database("maria_data", DatabaseConfig(engine="redis", port=16380)))

                redis_dir = tp / "databases" / "redis_data"
                redis_dir.mkdir(parents=True)
                (redis_dir / "dump.rdb").write_bytes(b"REDIS0009")
                self.assertFalse(dm.start_database("redis_data", DatabaseConfig(engine="mariadb", port=13380)))
            finally:
                if dm is not None:
                    dm.stop_all()
                os.chdir(orig_cwd)

    def test_end_to_end_redis_auth_backup_and_rotation(self):
        import socket
        from dbc.core.redis_engine import RedisEngine

        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            bin_dir = tp / "redis_binaries"
            if not RedisEngine.ensure_binaries(bin_dir, require_tls=False):
                self.skipTest("Redis/Valkey binary unavailable (offline or unsupported platform)")

            with socket.socket() as ss:
                ss.bind(("127.0.0.1", 0))
                free_port = ss.getsockname()[1]

            dm = None
            try:
                os.chdir(tp)
                pw1 = 'Red"is\\Pass!2026'
                pw2 = "RotatedRedis#2027"
                app_cfg = AppConfig(password="AesRedisBackup!2026")
                app_cfg.databases["cache"] = DatabaseConfig(
                    engine="redis",
                    ip="127.0.0.1",
                    port=free_port,
                    username="app_cache",
                    password=pw1,
                )
                dm = DatabaseManager(app_cfg)
                dm.redis_binaries_dir = bin_dir
                bm = BackupManager(dm)
                db_cfg = app_cfg.databases["cache"]
                self.assertTrue(dm.start_database("cache", db_cfg))

                # Unauthenticated PING rejected with -NOAUTH
                kind_noauth, val_noauth = RedisEngine.send_command(
                    "", db_cfg, "PING", authenticate=False
                )
                self.assertEqual("-", kind_noauth)
                self.assertIn("NOAUTH", str(val_noauth).upper())

                # Wrong password rejected with -WRONGPASS
                wrong_cfg = db_cfg.copy()
                wrong_cfg.password = "WrongPassword!"
                with self.assertRaises(RuntimeError) as ctx:
                    RedisEngine.send_command("", wrong_cfg, "PING", authenticate=True)
                err_upper = str(ctx.exception).upper()
                self.assertTrue(
                    any(tok in err_upper for tok in ("WRONGPASS", "INVALID PASSWORD")),
                    str(ctx.exception),
                )

                # Right auth SET/GET
                self.assertEqual(("+", "OK"), RedisEngine.send_command("", db_cfg, "SET", "dbc_key", "hello_val"))
                self.assertEqual(("$", "hello_val"), RedisEngine.send_command("", db_cfg, "GET", "dbc_key"))

                # AES-256 encrypted RDB backup
                with patch("dbc.core.backup_manager.pyzipper", None):
                    self.assertTrue(bm.run_backup("cache", db_cfg, app_cfg, True))
                zips = list(bm.backups_dir.glob("cache_*.zip"))
                self.assertEqual(1, len(zips))
                rdb_bytes = _decrypt_winzip_aes256_zip(zips[0], "AesRedisBackup!2026")
                self.assertTrue(rdb_bytes.startswith(b"REDIS"))

                # Stop, rotate password, restart, verify old rejected, new works, data persisted
                dm.stop_database("cache")
                self.assertFalse(dm.is_running("cache"))
                rotated_cfg = db_cfg.copy()
                rotated_cfg.password = pw2
                self.assertTrue(dm.start_database("cache", rotated_cfg))

                with self.assertRaises(RuntimeError):
                    RedisEngine.send_command("", db_cfg, "PING", authenticate=True)
                self.assertEqual(("$", "hello_val"), RedisEngine.send_command("", rotated_cfg, "GET", "dbc_key"))
                dm.stop_database("cache")

                # Live TLS 1.3 + mTLS test when the resolved binary supports TLS
                if not BinaryManager.is_windows():
                    server_exe = RedisEngine.find_server_exe(bin_dir, "redis")
                    caps = RedisEngine.detect_server_capabilities(server_exe, bin_dir)
                    if caps.supports_tls:
                        tls_cfg = DatabaseConfig(
                            engine="redis",
                            ip="127.0.0.1",
                            port=free_port,
                            username="tls_cache",
                            password="RedisMtlsPass!2026",
                            ssl=True,
                            tls_version="TLSv1.3",
                            require_x509=True,
                        )
                        self.assertTrue(dm.start_database("cache_tls", tls_cfg))
                        tls_bundle = dm.get_active_tls_bundle("cache_tls")
                        assert tls_bundle is not None

                        # TLS without client cert must be rejected over TCP
                        no_cert_bundle = type(tls_bundle)(
                            tls_bundle.ca_path,
                            tls_bundle.server_cert_path,
                            tls_bundle.server_key_path,
                            None,
                            None,
                            "TLSv1.3",
                            False,
                        )
                        self.assertFalse(RedisEngine.ping("", tls_cfg, tls_bundle=no_cert_bundle))

                        # mTLS with client cert succeeds over TCP
                        self.assertEqual(
                            ("+", "OK"),
                            RedisEngine.send_command("", tls_cfg, "SET", "tls_k", "tls_v", tls_bundle=tls_bundle),
                        )
                        self.assertEqual(
                            ("$", "tls_v"),
                            RedisEngine.send_command("", tls_cfg, "GET", "tls_k", tls_bundle=tls_bundle),
                        )
                        self.assertTrue(bm.run_backup("cache_tls", tls_cfg, app_cfg, True))
                        dm.stop_database("cache_tls")
                        self.assertFalse(dm.is_running("cache_tls"))
            finally:
                if dm is not None:
                    dm.stop_all()
                os.chdir(orig_cwd)
                _cleanup_dir_contents_with_retry(tp)

    def test_postgres_config_hba_and_engine_mix_guards(self):
        from dbc.config.manager import normalize_engine
        from dbc.core.postgres_engine import PostgresEngine, _translate_pg_hba_host_entries
        from dbc.core.tls_manager import TlsBundle

        self.assertEqual("postgresql", normalize_engine("postgresql"))
        self.assertEqual("postgresql", normalize_engine("postgres"))
        self.assertEqual("postgresql", normalize_engine("PGSQL"))
        self.assertEqual("PostgreSQL", DatabaseConfig(engine="postgres").display_engine())
        pg_def = DatabaseConfig(engine="postgresql")
        self.assertEqual(5432, pg_def.port)
        self.assertEqual("postgres", pg_def.username)
        self.assertTrue(pg_def.is_postgres())
        self.assertFalse(pg_def.is_mariadb())
        self.assertFalse(pg_def.is_redis_family())

        toml_text = '[database.pg_alias]\nengine = "postgres"\n\n[database.pgsql_alias]\ntype = "pgsql"\n'
        parsed = ConfigManager._parse_raw_toml(toml_text)
        self.assertEqual("postgresql", parsed.databases["pg_alias"].engine)
        self.assertEqual(5432, parsed.databases["pg_alias"].port)
        self.assertEqual("postgres", parsed.databases["pg_alias"].username)
        self.assertEqual("postgresql", parsed.databases["pgsql_alias"].engine)

        self.assertEqual(["0.0.0.0/0", "::/0"], _translate_pg_hba_host_entries("%"))
        self.assertEqual(["192.168.1.0/24"], _translate_pg_hba_host_entries("192.168.1.%"))
        self.assertEqual(["10.0.0.5/32"], _translate_pg_hba_host_entries("10.0.0.5"))
        self.assertEqual(["2001:db8::1/128"], _translate_pg_hba_host_entries("2001:db8::1"))
        self.assertEqual(["10.20.0.0/16"], _translate_pg_hba_host_entries("10.20.0.0/16"))

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            cfg = DatabaseConfig(
                engine="postgresql",
                ip="0.0.0.0",
                port=5439,
                username="app_pg",
                password="SuperSecretPgPassword!99",
                allowed_hosts="10.0.0.5,192.168.1.%",
                ssl=True,
                tls_version="TLSv1.3",
                require_secure_transport=True,
                require_x509=True,
            )
            bundle = TlsBundle(
                ca_path=tp / "ca.pem",
                server_cert_path=tp / "srv.pem",
                server_key_path=tp / "srv.key",
                client_cert_path=tp / "cli.pem",
                client_key_path=tp / "cli.key",
                tls_version="TLSv1.3",
                custom_certs=False,
            )
            pg_conf = tp / "postgresql.conf"
            hba_conf = tp / "pg_hba.conf"
            PostgresEngine.write_postgresql_conf(pg_conf, cfg, tp / "run", bundle)
            PostgresEngine.write_pg_hba_conf(hba_conf, cfg, has_password=True)
            conf_txt = pg_conf.read_text(encoding="utf-8")
            hba_txt = hba_conf.read_text(encoding="utf-8")
            self.assertNotIn("SuperSecretPgPassword!99", conf_txt)
            self.assertNotIn("SuperSecretPgPassword!99", hba_txt)
            self.assertIn("listen_addresses = '*'", conf_txt)
            self.assertIn("ssl = on", conf_txt)
            self.assertIn("ssl_min_protocol_version = 'TLSv1.3'", conf_txt)
            self.assertIn("hostnossl all all 0.0.0.0/0 reject", hba_txt)
            self.assertIn("hostssl all all 10.0.0.5/32 scram-sha-256 clientcert=verify-ca", hba_txt)
            self.assertIn("hostssl all all 192.168.1.0/24 scram-sha-256 clientcert=verify-ca", hba_txt)
            if os.name != "nt":
                self.assertEqual(0o600, pg_conf.stat().st_mode & 0o777)
                self.assertEqual(0o600, hba_conf.stat().st_mode & 0o777)

            lan_cfg = cfg.copy()
            lan_cfg.ip = "192.168.1.50"
            lan_hba = tp / "pg_hba_lan.conf"
            PostgresEngine.write_pg_hba_conf(lan_hba, lan_cfg, has_password=True)
            lan_hba_txt = lan_hba.read_text(encoding="utf-8")
            self.assertIn(
                "hostssl replication postgres 192.168.1.50/32 scram-sha-256 clientcert=verify-ca",
                lan_hba_txt,
            )

            orig_cwd = Path.cwd()
            dm = None
            try:
                os.chdir(tp)
                app_cfg = AppConfig()
                app_cfg.databases["pg_only"] = DatabaseConfig(engine="postgresql", port=15432)
                dm = DatabaseManager(app_cfg)
                (tp / "databases" / "pg_dir").mkdir(parents=True)
                (tp / "databases" / "pg_dir" / "PG_VERSION").write_text("17\n", encoding="utf-8")
                self.assertFalse(dm.start_database("pg_dir", DatabaseConfig(engine="mariadb", port=13391)))
                self.assertFalse(dm.start_database("pg_dir", DatabaseConfig(engine="redis", port=16391)))
                (tp / "databases" / "maria_dir" / "mysql").mkdir(parents=True)
                self.assertFalse(dm.start_database("maria_dir", DatabaseConfig(engine="postgresql", port=15433)))
                (tp / "databases" / "redis_dir").mkdir(parents=True)
                (tp / "databases" / "redis_dir" / "dump.rdb").write_bytes(b"REDIS0009")
                self.assertFalse(dm.start_database("redis_dir", DatabaseConfig(engine="postgresql", port=15434)))
            finally:
                if dm is not None:
                    dm.stop_all()
                os.chdir(orig_cwd)

    def test_end_to_end_postgres_auth_tls_rotation_and_backup(self):
        import socket
        import struct
        from dbc.core.postgres_engine import PostgresEngine, _recv_pg_msg

        geteuid_fn = getattr(os, "geteuid", None)
        if os.name != "nt" and callable(geteuid_fn) and geteuid_fn() == 0:
            self.skipTest("PostgreSQL refuses to run as root (UID 0)")

        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            bin_dir = tp / "postgres_binaries"
            if not PostgresEngine.ensure_binaries(bin_dir):
                self.skipTest("PostgreSQL binary unavailable (offline or unsupported platform)")

            with socket.socket() as ss:
                ss.bind(("127.0.0.1", 0))
                free_port = ss.getsockname()[1]

            def pg_query(cfg: DatabaseConfig, user: str, db: str, pw: str, sql: str, tls_b=None) -> list[bytes]:
                sock = PostgresEngine._open_connection(
                    config=cfg, user=user, database=db, password=pw, timeout=5.0, tls_bundle=tls_b
                )
                try:
                    q = sql.encode("utf-8") + b"\x00"
                    sock.sendall(b"Q" + struct.pack("!I", len(q) + 4) + q)
                    rows: list[bytes] = []
                    while True:
                        t, pl = _recv_pg_msg(sock)
                        if t == b"D":
                            rows.append(pl)
                        elif t == b"E":
                            raise RuntimeError(pl.decode("utf-8", "replace"))
                        elif t == b"Z":
                            return rows
                finally:
                    try:
                        sock.sendall(b"X" + struct.pack("!I", 4))
                    except OSError:
                        pass
                    sock.close()

            dm = None
            try:
                os.chdir(tp)
                pw1 = "Pg\"Sec\\Pass!2026'Привіт"
                pw2 = "PgRotated#2027!"
                app_cfg = AppConfig(password="AesPgBackup!2026")
                pg_cfg = DatabaseConfig(
                    engine="postgresql",
                    ip="127.0.0.1",
                    port=free_port,
                    username="app_u1",
                    password=pw1,
                    ssl=True,
                    tls_version="TLSv1.3",
                    require_x509=True,
                )
                app_cfg.databases["shop_pg"] = pg_cfg
                dm = DatabaseManager(app_cfg)
                bm = BackupManager(dm)
                bad_pg = pg_cfg.copy()
                bad_pg.username = "pg_reserved"
                self.assertFalse(dm.start_database("shop_pg_bad", bad_pg))
                self.assertTrue(dm.start_database("shop_pg", pg_cfg))
                bundle = dm.get_active_tls_bundle("shop_pg")
                assert bundle is not None

                # Create table and insert UTF-8 row via app_u1
                pg_query(
                    pg_cfg,
                    "app_u1",
                    "shop_pg",
                    pw1,
                    "CREATE TABLE items (id INT, v TEXT); INSERT INTO items VALUES (1, 'Привіт PG!');",
                    tls_b=bundle,
                )

                self.assertTrue(PostgresEngine.ping("shop_pg", pg_cfg, tls_bundle=bundle))
                self.assertTrue(bm.run_backup("shop_pg", pg_cfg, app_cfg, True))
                zips = list((tp / "backups").glob("shop_pg_*.zip"))
                self.assertEqual(1, len(zips))

                # Rotate username + password -> old username must be revoked
                dm.stop_database("shop_pg")
                pg_cfg2 = pg_cfg.copy()
                pg_cfg2.username = "app_u2"
                pg_cfg2.password = pw2
                self.assertTrue(dm.start_database("shop_pg", pg_cfg2))
                with self.assertRaises((RuntimeError, OSError)):
                    pg_query(pg_cfg2, "app_u1", "shop_pg", pw1, "SELECT 1;", tls_b=bundle)
                rows = pg_query(pg_cfg2, "app_u2", "shop_pg", pw2, "SELECT v FROM items WHERE id = 1;", tls_b=bundle)
                self.assertTrue(any("Привіт PG!".encode("utf-8") in r for r in rows), rows)
                dm.stop_database("shop_pg")
            finally:
                if dm is not None:
                    dm.stop_all()
                os.chdir(orig_cwd)
                _cleanup_dir_contents_with_retry(tp)


if __name__ == "__main__":
    unittest.main()
