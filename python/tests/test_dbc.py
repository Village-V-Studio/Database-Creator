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

from dbc.config.manager import ConfigManager, _parse_bool
from dbc.core.backup_manager import (
    _aes256_encrypt_block,
    _aes256_expand_key,
    _winzip_aes256_ctr_crypt,
    create_aes256_zip,
)
from dbc.core.binary_manager import BinaryManager
from dbc.core.database_manager import DatabaseManager
from dbc.core.log_manager import LogManager
from dbc.core.security import escape_sql_literal, write_my_cnf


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

    def test_write_my_cnf_and_escape_sql_literal(self):
        with tempfile.TemporaryDirectory() as tmp:
            cnf = Path(tmp) / "test.cnf"
            write_my_cnf(cnf, 'p"a\\s\ns\rw')
            text = cnf.read_text(encoding="utf-8")
            self.assertEqual('[client]\npassword="p\\"a\\\\s\\ns\\rw"\n', text)
            self.assertEqual("a''b\\\\c\\n\\r\\0", escape_sql_literal("a'b\\c\n\r\0"))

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


if __name__ == "__main__":
    unittest.main()
