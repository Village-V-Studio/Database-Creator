import ctypes
import ctypes.util
import datetime
import hashlib
import hmac
import os
import re
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
import zlib
from pathlib import Path
from typing import Dict

try:
    import pyzipper
    pyzipper.AESZipFile
except (ImportError, OSError, Exception):
    pyzipper = None

from dbc.config.manager import AppConfig, DatabaseConfig
from dbc.core.binary_manager import BinaryManager
from dbc.core.database_manager import DatabaseManager


# Pure-Python AES-256 S-Box and helpers as universal fallback when neither pyzipper nor libcrypto is found
_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    w = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _RCON[i // 8], _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_AES_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [[w[r * 4 + c][r_idx] for c in range(4) for r_idx in range(4)] for r in range(15)]


def _aes256_encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    xtime = lambda a: ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for r in range(1, 14):
        s = [_AES_SBOX[b] for b in s]
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            s[c] ^= t ^ xtime(a0 ^ a1)
            s[c + 1] ^= t ^ xtime(a1 ^ a2)
            s[c + 2] ^= t ^ xtime(a2 ^ a3)
            s[c + 3] ^= t ^ xtime(a3 ^ a0)
        rk = round_keys[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    s = [_AES_SBOX[b] for b in s]
    s = [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]
    rk = round_keys[14]
    return bytes(s[i] ^ rk[i] for i in range(16))


def _load_libcrypto():
    candidates = []
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    candidates.extend([
        "libcrypto.so.3",
        "libcrypto.so.1.1",
        "libcrypto.dylib",
        "libcrypto-3-x64.dll",
        "libcrypto-3.dll",
        "libcrypto-1_1-x64.dll",
    ])
    if sys.platform.startswith("win"):
        dll_dir = Path(sys.base_prefix) / "DLLs"
        if dll_dir.is_dir():
            for dll in dll_dir.glob("libcrypto*.dll"):
                candidates.insert(0, str(dll))
    for name in candidates:
        try:
            lib = ctypes.CDLL(name)
            if hasattr(lib, "EVP_CIPHER_CTX_new") and hasattr(lib, "EVP_aes_256_ecb"):
                lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
                lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
                lib.EVP_aes_256_ecb.restype = ctypes.c_void_p
                lib.EVP_EncryptInit_ex.argtypes = [
                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
                ]
                lib.EVP_EncryptInit_ex.restype = ctypes.c_int
                lib.EVP_CIPHER_CTX_set_padding.argtypes = [ctypes.c_void_p, ctypes.c_int]
                lib.EVP_CIPHER_CTX_set_padding.restype = ctypes.c_int
                lib.EVP_EncryptUpdate.argtypes = [
                    ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
                ]
                lib.EVP_EncryptUpdate.restype = ctypes.c_int
                return lib
        except Exception:
            continue
    return None


_LIBCRYPTO = _load_libcrypto()


def _winzip_aes256_ctr_crypt(data: bytes, aes_key: bytes) -> bytes:
    if not data:
        return b""
    num_blocks = (len(data) + 15) // 16
    if _LIBCRYPTO is not None:
        ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
        if ctx:
            try:
                if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_ecb(), None, aes_key, None) == 1:
                    _LIBCRYPTO.EVP_CIPHER_CTX_set_padding(ctx, 0)
                    out_parts = []
                    chunk_blocks = 65536
                    offset = 0
                    for start_block in range(1, num_blocks + 1, chunk_blocks):
                        count = min(chunk_blocks, num_blocks - start_block + 1)
                        counters = b"".join(i.to_bytes(16, "little") for i in range(start_block, start_block + count))
                        ks_buf = ctypes.create_string_buffer(len(counters))
                        out_len = ctypes.c_int(0)
                        if _LIBCRYPTO.EVP_EncryptUpdate(ctx, ks_buf, ctypes.byref(out_len), counters, len(counters)) != 1:
                            raise RuntimeError("EVP_EncryptUpdate failed")
                        chunk = data[offset : offset + len(counters)]
                        ks_slice = ks_buf.raw[: len(chunk)]
                        xored = (int.from_bytes(chunk, "little") ^ int.from_bytes(ks_slice, "little")).to_bytes(len(chunk), "little")
                        out_parts.append(xored)
                        offset += len(chunk)
                    return b"".join(out_parts)
            finally:
                _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)

    round_keys = _aes256_expand_key(aes_key)
    ks = b"".join(_aes256_encrypt_block(i.to_bytes(16, "little"), round_keys) for i in range(1, num_blocks + 1))[: len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(ks, "little")).to_bytes(len(data), "little")


def create_aes256_zip(zip_path: Path | str, source_file: Path | str, password: str) -> None:
    zip_path = Path(zip_path)
    source_file = Path(source_file)
    if pyzipper is not None:
        with pyzipper.AESZipFile(
            zip_path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES
        ) as zf:
            zf.setpassword(password.encode("utf-8"))
            zf.setencryption(pyzipper.WZ_AES, nbits=256)
            zf.write(source_file, arcname=source_file.name)
        return

    raw_data = source_file.read_bytes()
    uncomp_size = len(raw_data)

    comp_obj = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
    compressed_data = comp_obj.compress(raw_data) + comp_obj.flush()

    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, 1000, 66)
    aes_key = dk[:32]
    hmac_key = dk[32:64]
    pwd_verify = dk[64:66]

    ciphertext = _winzip_aes256_ctr_crypt(compressed_data, aes_key)
    auth_code = hmac.new(hmac_key, ciphertext, "sha1").digest()[:10]

    encrypted_payload = salt + pwd_verify + ciphertext + auth_code
    comp_size = len(encrypted_payload)

    now = time.localtime(source_file.stat().st_mtime)
    dos_time = (now.tm_hour << 11) | (now.tm_min << 5) | (now.tm_sec // 2)
    dos_date = ((now.tm_year - 1980) << 9) | (now.tm_mon << 5) | now.tm_mday

    arcname_bytes = source_file.name.encode("utf-8")
    # WinZip AES Extra Field (0x9901): size=7, version=2 (AE-2), vendor="AE" (0x4541), strength=3 (AES-256), method=8 (DEFLATE)
    aes_extra = struct.pack("<HHHHBH", 0x9901, 7, 2, 0x4541, 3, 8)
    flags = 0x0001 | 0x0800  # bit 0 = encrypted, bit 11 = UTF-8 filename

    local_header = struct.pack(
        "<IHHHHHIIIHH",
        0x04034B50,
        51,
        flags,
        99,
        dos_time,
        dos_date,
        0,
        comp_size,
        uncomp_size,
        len(arcname_bytes),
        len(aes_extra),
    )

    central_dir_offset = len(local_header) + len(arcname_bytes) + len(aes_extra) + comp_size
    central_header = struct.pack(
        "<IHHHHHHIIIHHHHHII",
        0x02014B50,
        51,
        51,
        flags,
        99,
        dos_time,
        dos_date,
        0,
        comp_size,
        uncomp_size,
        len(arcname_bytes),
        len(aes_extra),
        0,
        0,
        0,
        0,
        0,
    )
    central_dir_size = len(central_header) + len(arcname_bytes) + len(aes_extra)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,
        0,
        0,
        1,
        1,
        central_dir_size,
        central_dir_offset,
        0,
    )

    with open(zip_path, "wb") as f:
        f.write(local_header)
        f.write(arcname_bytes)
        f.write(aes_extra)
        f.write(encrypted_payload)
        f.write(central_header)
        f.write(arcname_bytes)
        f.write(aes_extra)
        f.write(eocd)


class BackupManager:
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
        self.backups_dir = Path("backups")
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self._locks_guard = threading.Lock()
        self._backup_locks: Dict[str, threading.Lock] = {}

    def _get_lock(self, name: str) -> threading.Lock:
        with self._locks_guard:
            if name not in self._backup_locks:
                self._backup_locks[name] = threading.Lock()
            return self._backup_locks[name]

    def is_database_running(self, name: str) -> bool:
        return self.db_manager.is_running(name)

    def get_latest_backup_time(self, db_name: str) -> float | None:
        if not self.backups_dir.is_dir():
            return None
        pattern = re.compile(rf"^{re.escape(db_name)}_\d{{4}}-\d{{2}}-\d{{2}}_\d{{2}}-\d{{2}}-\d{{2}}\.zip$")
        matching = [f for f in self.backups_dir.iterdir() if f.is_file() and pattern.match(f.name)]
        if not matching:
            return None
        return max(f.stat().st_mtime for f in matching)

    def _find_mysqldump_exe(self) -> Path | None:
        ext = ".exe" if os.name == "nt" else ""
        binaries_dir = self.db_manager.get_binaries_dir()
        bin_dir = binaries_dir / "bin"
        for name in (f"mariadb-dump{ext}", f"mysqldump{ext}"):
            candidate = bin_dir / name
            if candidate.exists():
                return candidate
            candidate = binaries_dir / name
            if candidate.exists():
                return candidate
        return None

    def run_backup(self, name: str, db_config: DatabaseConfig, app_config: AppConfig, force: bool) -> bool:
        if not force and not db_config.auto_backup:
            print(f"Skipping backup for {name} (auto-backup is disabled).")
            return False

        lock = self._get_lock(name)
        with lock:
            if not self.db_manager.is_running(name):
                if force:
                    print(f"Database {name} is not running. Logical backup requires a running database.")
                return False

            print(f"Starting backup for database: {name}")
            mysqldump_exe = self._find_mysqldump_exe()
            if mysqldump_exe is None:
                print(
                    f"Could not find mariadb-dump/mysqldump in {self.db_manager.get_binaries_dir()}. Cannot perform logical backup.",
                    file=sys.stderr,
                )
                return False

            date_str = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            sql_dump = self.backups_dir / f"{name}_{date_str}.sql"
            zip_archive = self.backups_dir / f"{name}_{date_str}.zip"
            connect_host = DatabaseManager.resolve_connect_host(db_config.ip)

            fd, cnf_str = tempfile.mkstemp(prefix="my_", suffix=".cnf")
            cnf_path = Path(cnf_str)
            try:
                if os.name != "nt":
                    os.chmod(cnf_path, stat.S_IRUSR | stat.S_IWUSR)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write("[client]\n")
                    if db_config.password:
                        escaped_pw = db_config.password.replace("\\", "\\\\").replace('"', '\\"')
                        f.write(f'password="{escaped_pw}"\n')

                env = os.environ.copy()
                BinaryManager.configure_library_environment(env, self.db_manager.get_binaries_dir())
                with open(sql_dump, "wb") as dump_out:
                    res = subprocess.run(
                        [
                            str(mysqldump_exe.resolve()),
                            f"--defaults-file={cnf_path.resolve()}",
                            "--protocol=tcp",
                            "--single-transaction",
                            "--quick",
                            "--routines",
                            "--events",
                            "--triggers",
                            "-h", connect_host,
                            "-P", str(db_config.port),
                            "-u", db_config.username or "root",
                            name,
                        ],
                        env=env,
                        stdout=dump_out,
                        timeout=300,
                        check=False,
                    )
                if res.returncode != 0:
                    raise RuntimeError(f"mysqldump failed with exit code {res.returncode}")
            except Exception as e:
                sql_dump.unlink(missing_ok=True)
                print(f"Failed to create backup for {name}: {e}", file=sys.stderr)
                return False
            finally:
                cnf_path.unlink(missing_ok=True)

            has_password = bool(app_config.password)
            try:
                if has_password:
                    create_aes256_zip(zip_archive, sql_dump, app_config.password)
                else:
                    with zipfile.ZipFile(zip_archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        zf.write(sql_dump, arcname=sql_dump.name)
            except Exception as e:
                zip_archive.unlink(missing_ok=True)
                print(f"Failed to archive backup for {name}: {e}", file=sys.stderr)
                return False
            finally:
                sql_dump.unlink(missing_ok=True)

            enc_label = "encrypted " if has_password else ""
            print(f"Successfully created {enc_label}logical backup: {zip_archive.name}")

            if zip_archive.exists():
                self._rotate_local_backups(name, db_config.max_local_backups)
                self._upload_to_google_drive(zip_archive, app_config)
                self._upload_to_server(zip_archive, app_config)
                return True
            return False

    def _rotate_local_backups(self, db_name: str, max_backups: int) -> None:
        if max_backups <= 0:
            return
        pattern = re.compile(rf"^{re.escape(db_name)}_\d{{4}}-\d{{2}}-\d{{2}}_\d{{2}}-\d{{2}}-\d{{2}}\.zip$")
        matching = sorted(
            (f for f in self.backups_dir.iterdir() if f.is_file() and pattern.match(f.name)),
            key=lambda p: p.stat().st_mtime,
        )
        for old_file in matching[: max(0, len(matching) - max_backups)]:
            try:
                old_file.unlink()
                print(f"Rotated (deleted) old backup: {old_file.name}")
            except Exception:
                pass

    def backup_all_active(self, app_config: AppConfig, force: bool) -> None:
        print("Running global backup process...")
        for name, db_cfg in app_config.databases.items():
            if self.db_manager.is_running(name):
                self.run_backup(name, db_cfg, app_config, force)

    @staticmethod
    def _validate_rclone_path(rclone_path: str) -> bool:
        p = Path(rclone_path)
        is_name_valid = p.name in ("rclone", "rclone.exe")
        is_path_valid = rclone_path in ("rclone", "rclone.exe") or (p.is_absolute() and p.exists())
        return is_name_valid and is_path_valid

    def _upload_to_google_drive(self, zip_archive: Path, app_config: AppConfig) -> None:
        if app_config.backup_type.lower() not in ("google-drive", "gdrive"):
            return
        gd = app_config.google_drive
        if not gd.drive_token or not gd.client_id:
            print("Google Drive (Rclone) settings are incomplete. Skipping upload.")
            return
        if not self._validate_rclone_path(gd.rclone_path):
            print("Security Error: rclone path must be 'rclone', 'rclone.exe', or a valid absolute path.", file=sys.stderr)
            return

        print(f"Uploading {zip_archive.name} to Google Drive...")
        env = os.environ.copy()
        env["RCLONE_CONFIG_GOOGLE_DRIVE_TYPE"] = "drive"
        env["RCLONE_CONFIG_GOOGLE_DRIVE_CLIENT_ID"] = gd.client_id
        env["RCLONE_CONFIG_GOOGLE_DRIVE_CLIENT_SECRET"] = gd.client_secret
        env["RCLONE_CONFIG_GOOGLE_DRIVE_TOKEN"] = gd.drive_token
        try:
            res = subprocess.run(
                [gd.rclone_path, "copy", str(zip_archive.resolve()), f"google-drive:{gd.drive_folder}"],
                env=env,
                timeout=600,
                check=False,
            )
            if res.returncode == 0:
                print("Successfully uploaded to Google Drive!")
            else:
                print(f"Rclone failed with exit code: {res.returncode}", file=sys.stderr)
        except Exception as e:
            print(f"Failed to upload to Google Drive: {e}", file=sys.stderr)

    def _upload_to_server(self, zip_archive: Path, app_config: AppConfig) -> None:
        if app_config.backup_type.lower() != "server":
            return
        srv = app_config.server
        if not srv.ip or not srv.username:
            print("Server settings (IP or Username) are incomplete. Skipping SFTP upload.")
            return

        rclone_path = app_config.google_drive.rclone_path or "rclone"
        if not self._validate_rclone_path(rclone_path):
            print("Security Error: valid rclone executable required for SFTP upload.", file=sys.stderr)
            return

        print(f"Uploading {zip_archive.name} to remote server via SFTP...")
        known_hosts = Path.home() / ".ssh" / "known_hosts"
        known_hosts.parent.mkdir(parents=True, exist_ok=True)
        known_hosts.touch(exist_ok=True)

        remote_folder = srv.remote_folder.replace("\\", "/")
        if not remote_folder.endswith("/"):
            remote_folder += "/"

        try:
            obscured = subprocess.run(
                [rclone_path, "obscure", srv.password],
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
            ).stdout.strip()

            env = os.environ.copy()
            env["RCLONE_CONFIG_SFTPREMOTE_TYPE"] = "sftp"
            env["RCLONE_CONFIG_SFTPREMOTE_HOST"] = srv.ip
            env["RCLONE_CONFIG_SFTPREMOTE_PORT"] = str(srv.port)
            env["RCLONE_CONFIG_SFTPREMOTE_USER"] = srv.username
            env["RCLONE_CONFIG_SFTPREMOTE_PASS"] = obscured
            env["RCLONE_CONFIG_SFTPREMOTE_KNOWN_HOSTS_FILE"] = str(known_hosts.resolve())

            res = subprocess.run(
                [rclone_path, "copy", str(zip_archive.resolve()), f"sftpremote:{remote_folder}"],
                env=env,
                timeout=600,
                check=False,
            )
            if res.returncode == 0:
                print(f"Successfully uploaded to remote server: {remote_folder}{zip_archive.name}")
            else:
                print(f"SFTP upload failed (exit code {res.returncode}). Ensure host key is in ~/.ssh/known_hosts.", file=sys.stderr)
        except Exception as e:
            print(f"Failed to upload to remote server: {e}", file=sys.stderr)
