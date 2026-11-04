import os
import tempfile
import unittest
from pathlib import Path

from dbc.config.manager import AppConfig, ConfigManager, DatabaseConfig
from dbc.core.backup_manager import (
    _aes256_encrypt_block,
    _aes256_expand_key,
    _winzip_aes256_ctr_crypt,
    create_aes256_zip,
)
from dbc.core.binary_manager import BinaryManager
from dbc.core.database_manager import DatabaseManager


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

    def test_resolve_connect_host(self):
        self.assertEqual("127.0.0.1", DatabaseManager.resolve_connect_host("0.0.0.0"))
        self.assertEqual("127.0.0.1", DatabaseManager.resolve_connect_host("%"))
        self.assertEqual("127.0.0.1", DatabaseManager.resolve_connect_host("127.0.0.1"))
        self.assertEqual("192.168.1.50", DatabaseManager.resolve_connect_host("192.168.1.50"))

    def test_config_manager_generation_and_loading(self):
        orig_cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            try:
                os.chdir(tmp)
                cm = ConfigManager()
                self.assertTrue(cm.load_config())
                cfg = cm.get_config()
                self.assertEqual("UTC", cfg.time_zone)
                self.assertIn("example", cfg.databases)
                self.assertEqual(3000, cfg.databases["example"].port)
            finally:
                os.chdir(orig_cwd)

    def test_aes256_nist_vector_and_ctr_roundtrip(self):
        # NIST FIPS-197 AES-256 test vector
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected_ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rks = _aes256_expand_key(key)
        self.assertEqual(expected_ct, _aes256_encrypt_block(pt, rks))

        # CTR round-trip
        msg = b"Database Creator secret SQL dump payload! " * 50
        ct = _winzip_aes256_ctr_crypt(msg, key)
        self.assertNotEqual(msg, ct)
        decrypted = _winzip_aes256_ctr_crypt(ct, key)
        self.assertEqual(msg, decrypted)

    def test_create_aes256_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            sql_path = Path(tmp) / "dump.sql"
            sql_path.write_text("CREATE DATABASE test_dbc;\n", encoding="utf-8")
            zip_path = Path(tmp) / "dump.zip"
            create_aes256_zip(zip_path, sql_path, "StrongPass!2026")
            self.assertTrue(zip_path.is_file())
            self.assertGreater(zip_path.stat().st_size, 40)
            raw_zip = zip_path.read_bytes()
            self.assertNotIn(b"CREATE DATABASE", raw_zip)


if __name__ == "__main__":
    unittest.main()

