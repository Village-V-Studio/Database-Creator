import ctypes
import ctypes.util
import hashlib
import hmac
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict

from dbc.config.manager import AppConfig, DatabaseConfig
from dbc.core.binary_manager import BinaryManager
from dbc.core.database_manager import DatabaseManager
from dbc.core.log_manager import LogManager
from dbc.core.postgres_engine import PostgresEngine
from dbc.core.redis_engine import RedisEngine
from dbc.core.security import create_secure_temp_file, mariadb_client_auth, secure_path

pyzipper: Any
try:
    import pyzipper as _pyzipper  # pyright: ignore[reportMissingImports]

    pyzipper = _pyzipper if hasattr(_pyzipper, "AESZipFile") else None
except Exception:
    pyzipper = None

paramiko: Any
try:
    import paramiko  # pyright: ignore[reportMissingModuleSource,reportMissingImports]
except ImportError:
    paramiko = None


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
_STREAM_CHUNK_SIZE = 1024 * 1024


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
    def _xtime(a: int) -> int:
        return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)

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
            s[c] ^= t ^ _xtime(a0 ^ a1)
            s[c + 1] ^= t ^ _xtime(a1 ^ a2)
            s[c + 2] ^= t ^ _xtime(a2 ^ a3)
            s[c + 3] ^= t ^ _xtime(a3 ^ a0)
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


class _WinZipAES256CTR:
    """Stateful O(1)-memory WinZip AES-256 CTR stream cipher."""

    def __init__(self, aes_key: bytes):
        self._counter = 1
        self._rem = b""
        self._ctx = None
        self._round_keys = None
        if _LIBCRYPTO is not None:
            ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
            if ctx:
                if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_ecb(), None, aes_key, None) == 1:
                    _LIBCRYPTO.EVP_CIPHER_CTX_set_padding(ctx, 0)
                    self._ctx = ctx
                else:
                    _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)
        if self._ctx is None:
            self._round_keys = _aes256_expand_key(aes_key)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def close(self) -> None:
        if self._ctx is not None and _LIBCRYPTO is not None:
            _LIBCRYPTO.EVP_CIPHER_CTX_free(self._ctx)
            self._ctx = None

    def _generate_keystream_blocks(self, block_count: int) -> bytes:
        start = self._counter
        end = start + block_count
        self._counter = end
        if self._ctx is not None and _LIBCRYPTO is not None:
            counters = b"".join(i.to_bytes(16, "little") for i in range(start, end))
            ks_buf = ctypes.create_string_buffer(len(counters))
            out_len = ctypes.c_int(0)
            if _LIBCRYPTO.EVP_EncryptUpdate(self._ctx, ks_buf, ctypes.byref(out_len), counters, len(counters)) != 1:
                raise RuntimeError("EVP_EncryptUpdate failed")
            return ks_buf.raw[: len(counters)]
        assert self._round_keys is not None
        return b"".join(_aes256_encrypt_block(i.to_bytes(16, "little"), self._round_keys) for i in range(start, end))

    def update(self, data: bytes) -> bytes:
        if not data:
            return b""
        out_parts: list[bytes] = []
        view = memoryview(data)
        pos = 0
        total = len(data)
        while pos < total:
            chunk = view[pos : pos + _STREAM_CHUNK_SIZE]
            chunk_len = len(chunk)
            if len(self._rem) >= chunk_len:
                ks = self._rem[:chunk_len]
                self._rem = self._rem[chunk_len:]
            else:
                needed = chunk_len - len(self._rem)
                blocks_needed = (needed + 15) // 16
                new_ks = self._generate_keystream_blocks(blocks_needed)
                combined = self._rem + new_ks
                ks = combined[:chunk_len]
                self._rem = combined[chunk_len:]
            xored = (int.from_bytes(chunk, "little") ^ int.from_bytes(ks, "little")).to_bytes(chunk_len, "little")
            out_parts.append(xored)
            pos += chunk_len
        return b"".join(out_parts)


def _winzip_aes256_ctr_crypt(data: bytes, aes_key: bytes) -> bytes:
    if not data:
        return b""
    with _WinZipAES256CTR(aes_key) as ctr:
        return ctr.update(data)


def create_aes256_zip(zip_path: Path | str, source_file: Path | str, password: str) -> None:
    zip_path = Path(zip_path)
    source_file = Path(source_file)
    if pyzipper is not None:
        with pyzipper.AESZipFile(
            zip_path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES, allowZip64=True
        ) as zf:
            zf.setpassword(password.encode("utf-8"))
            zf.setencryption(pyzipper.WZ_AES, nbits=256)
            zf.write(source_file, arcname=source_file.name)
        secure_path(zip_path, is_dir=False)
        return

    uncomp_size = source_file.stat().st_size
    use_zip64 = uncomp_size >= 0xFF000000

    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, 1000, 66)
    aes_key = dk[:32]
    hmac_key = dk[32:64]
    pwd_verify = dk[64:66]

    now = time.localtime(source_file.stat().st_mtime)
    dos_time = (now.tm_hour << 11) | (now.tm_min << 5) | (now.tm_sec // 2)
    dos_date = ((max(1980, now.tm_year) - 1980) << 9) | (now.tm_mon << 5) | now.tm_mday

    arcname_bytes = source_file.name.encode("utf-8")
    # WinZip AES Extra Field (0x9901): size=7, version=2 (AE-2), vendor="AE" (0x4541), strength=3 (AES-256), method=8 (DEFLATE)
    aes_extra = struct.pack("<HHHHBH", 0x9901, 7, 2, 0x4541, 3, 8)
    flags = 0x0001 | 0x0800  # bit 0 = encrypted, bit 11 = UTF-8 filename

    def _build_local_header(c_size: int, u_size: int) -> bytes:
        if use_zip64:
            z64_extra = struct.pack("<HHQQ", 0x0001, 16, u_size, c_size)
            extra = z64_extra + aes_extra
            c32, u32 = 0xFFFFFFFF, 0xFFFFFFFF
        else:
            extra = aes_extra
            c32, u32 = c_size, u_size
        return struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,
            51,
            flags,
            99,
            dos_time,
            dos_date,
            0,
            c32,
            u32,
            len(arcname_bytes),
            len(extra),
        )

    placeholder_header = _build_local_header(0, uncomp_size)
    initial_extra = (struct.pack("<HHQQ", 0x0001, 16, uncomp_size, 0) + aes_extra) if use_zip64 else aes_extra

    comp_obj = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
    hmac_obj = hmac.new(hmac_key, digestmod="sha1")
    ciphertext_len = 0

    with open(zip_path, "wb") as f:
        f.write(placeholder_header)
        f.write(arcname_bytes)
        f.write(initial_extra)
        f.write(salt)
        f.write(pwd_verify)

        with _WinZipAES256CTR(aes_key) as ctr, open(source_file, "rb") as src_f:
            while True:
                chunk = src_f.read(_STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                compressed_chunk = comp_obj.compress(chunk)
                if compressed_chunk:
                    enc = ctr.update(compressed_chunk)
                    hmac_obj.update(enc)
                    f.write(enc)
                    ciphertext_len += len(enc)

            flushed = comp_obj.flush()
            if flushed:
                enc = ctr.update(flushed)
                hmac_obj.update(enc)
                f.write(enc)
                ciphertext_len += len(enc)

        auth_code = hmac_obj.digest()[:10]
        f.write(auth_code)

        comp_size = len(salt) + len(pwd_verify) + ciphertext_len + len(auth_code)
        central_dir_offset = f.tell()

        # Patch local file header + extra with final sizes
        f.seek(0)
        f.write(_build_local_header(comp_size, uncomp_size))
        f.write(arcname_bytes)
        if use_zip64:
            f.write(struct.pack("<HHQQ", 0x0001, 16, uncomp_size, comp_size) + aes_extra)
        else:
            f.write(aes_extra)

        f.seek(central_dir_offset)
        if use_zip64 or comp_size >= 0xFFFFFFFF:
            cd_extra = struct.pack("<HHQQ", 0x0001, 16, uncomp_size, comp_size) + aes_extra
            cd_c32, cd_u32 = 0xFFFFFFFF, 0xFFFFFFFF
        else:
            cd_extra = aes_extra
            cd_c32, cd_u32 = comp_size, uncomp_size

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
            cd_c32,
            cd_u32,
            len(arcname_bytes),
            len(cd_extra),
            0,
            0,
            0,
            0,
            0,
        )
        f.write(central_header)
        f.write(arcname_bytes)
        f.write(cd_extra)

        central_dir_size = len(central_header) + len(arcname_bytes) + len(cd_extra)
        if use_zip64 or central_dir_offset >= 0xFFFFFFFF or comp_size >= 0xFFFFFFFF:
            z64_eocd_offset = f.tell()
            z64_eocd = struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50,
                44,
                51,
                51,
                0,
                0,
                1,
                1,
                central_dir_size,
                central_dir_offset,
            )
            z64_locator = struct.pack("<IIQI", 0x07064B50, 0, z64_eocd_offset, 1)
            f.write(z64_eocd)
            f.write(z64_locator)
            eocd_cd_offset = 0xFFFFFFFF
        else:
            eocd_cd_offset = central_dir_offset

        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50,
            0,
            0,
            1,
            1,
            min(central_dir_size, 0xFFFFFFFF),
            eocd_cd_offset,
            0,
        )
        f.write(eocd)

    secure_path(zip_path, is_dir=False)


class BackupManager:
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
        self.backups_dir = Path("backups")
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        secure_path(self.backups_dir, is_dir=True)
        self._locks_guard = threading.Lock()
        self._backup_locks: Dict[str, threading.Lock] = {}
        self._pending_uploads: Dict[str, Path] = {}

    def _get_lock(self, name: str) -> threading.Lock:
        with self._locks_guard:
            if name not in self._backup_locks:
                self._backup_locks[name] = threading.Lock()
            return self._backup_locks[name]

    def is_database_running(self, name: str) -> bool:
        return self.db_manager.is_running(name)

    def has_pending_upload(self, name: str) -> bool:
        with self._locks_guard:
            p = self._pending_uploads.get(name)
            if p is None:
                return False
            if not p.is_file():
                self._pending_uploads.pop(name, None)
                return False
            return True

    def retry_pending_upload(self, name: str, app_config: AppConfig) -> bool:
        lock = self._get_lock(name)
        with lock:
            with self._locks_guard:
                zip_archive = self._pending_uploads.get(name)
            if zip_archive is None or not zip_archive.is_file():
                with self._locks_guard:
                    self._pending_uploads.pop(name, None)
                return False
            gdrive_ok = self._upload_to_google_drive(zip_archive, app_config)
            server_ok = self._upload_to_server(zip_archive, app_config)
            if gdrive_ok and server_ok:
                with self._locks_guard:
                    if self._pending_uploads.get(name) == zip_archive:
                        self._pending_uploads.pop(name, None)
                return True
            return False

    def get_latest_backup_time(self, db_name: str) -> float | None:
        if not self.backups_dir.is_dir():
            return None
        pattern = re.compile(rf"^{re.escape(db_name)}_\d{{4}}-\d{{2}}-\d{{2}}_\d{{2}}-\d{{2}}-\d{{2}}(?:_\d+)?\.zip$")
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

            effective_cfg = self.db_manager.get_active_config(name) or db_config
            is_redis = effective_cfg.is_redis_family()
            is_pg = effective_cfg.is_postgres()
            pg_bin_dir = self.db_manager.get_postgres_binaries_dir() if is_pg else None
            pg_has_dump = PostgresEngine.has_pg_dump(pg_bin_dir) if is_pg else False
            dump_ext = ".rdb" if is_redis else ((".sql" if pg_has_dump else ".tar") if is_pg else ".sql")

            print(f"Starting backup for database: {name}")
            mysqldump_exe: Path | None = None
            if not is_redis and not is_pg:
                mysqldump_exe = self._find_mysqldump_exe()
                if mysqldump_exe is None:
                    print(
                        f"Could not find mariadb-dump/mysqldump in {self.db_manager.get_binaries_dir()}. Cannot perform logical backup.",
                        file=sys.stderr,
                    )
                    return False

            date_str = LogManager.now().strftime("%Y-%m-%d_%H-%M-%S")
            base_name = f"{name}_{date_str}"
            dump_file = self.backups_dir / f"{base_name}{dump_ext}"
            zip_archive = self.backups_dir / f"{base_name}.zip"
            counter = 1
            while (
                zip_archive.exists()
                or (self.backups_dir / f"{base_name}.sql").exists()
                or (self.backups_dir / f"{base_name}.rdb").exists()
                or (self.backups_dir / f"{base_name}.tar").exists()
            ):
                numbered = f"{base_name}_{counter}"
                dump_file = self.backups_dir / f"{numbered}{dump_ext}"
                zip_archive = self.backups_dir / f"{numbered}.zip"
                counter += 1
                if not (
                    zip_archive.exists()
                    or (self.backups_dir / f"{numbered}.sql").exists()
                    or (self.backups_dir / f"{numbered}.rdb").exists()
                    or (self.backups_dir / f"{numbered}.tar").exists()
                ):
                    break

            kind_label = "RDB snapshot" if is_redis else "logical"
            if is_redis:
                try:
                    data_dir = self.db_manager.get_databases_dir() / name
                    RedisEngine.create_backup_snapshot(
                        db_name=name,
                        config=effective_cfg,
                        data_dir=data_dir,
                        dest_rdb_path=dump_file,
                        tls_bundle=self.db_manager.get_active_tls_bundle(name),
                        override_ca_path=self.db_manager.get_active_ca_path(name),
                    )
                except Exception as e:
                    dump_file.unlink(missing_ok=True)
                    print(f"Failed to create backup for {name}: {e}", file=sys.stderr)
                    return False
            elif is_pg:
                assert pg_bin_dir is not None
                try:
                    kind_label = PostgresEngine.create_backup_snapshot(
                        db_name=name,
                        config=effective_cfg,
                        binaries_dir=pg_bin_dir,
                        dest_file=dump_file,
                        tls_bundle=self.db_manager.get_active_tls_bundle(name),
                        override_ca_path=self.db_manager.get_active_ca_path(name),
                    )
                except Exception as e:
                    dump_file.unlink(missing_ok=True)
                    print(f"Failed to create backup for {name}: {e}", file=sys.stderr)
                    return False
            else:
                assert mysqldump_exe is not None
                target = self.db_manager.resolve_internal_client_target(name, effective_cfg)
                try:
                    dump_file.touch()
                    secure_path(dump_file, is_dir=False)

                    env = os.environ.copy()
                    BinaryManager.configure_library_environment(env, self.db_manager.get_binaries_dir())
                    with mariadb_client_auth(
                        effective_cfg.password,
                        env,
                        ssl_ca=target.ssl_ca,
                        ssl_verify_server_cert=target.verify_server_cert,
                    ) as (auth_args, pass_fds), open(dump_file, "wb") as dump_out:
                        run_kwargs: dict[str, Any] = {"pass_fds": pass_fds} if pass_fds else {}
                        res = subprocess.run(
                            [
                                str(mysqldump_exe.resolve()),
                                *auth_args,
                                *target.transport_args,
                                "--single-transaction",
                                "--quick",
                                "--routines",
                                "--events",
                                "--triggers",
                                "-u", "root",
                                name,
                            ],
                            env=env,
                            stdout=dump_out,
                            stderr=subprocess.PIPE,
                            timeout=300,
                            check=False,
                            **run_kwargs,
                        )
                    if res.returncode != 0:
                        err_text = (res.stderr or b"").decode("utf-8", errors="replace").strip()
                        msg = f"mysqldump failed with exit code {res.returncode}"
                        if err_text:
                            msg += f": {err_text}"
                        raise RuntimeError(msg)
                except Exception as e:
                    dump_file.unlink(missing_ok=True)
                    print(f"Failed to create backup for {name}: {e}", file=sys.stderr)
                    return False

            has_password = bool(app_config.password)
            try:
                if has_password:
                    create_aes256_zip(zip_archive, dump_file, app_config.password)
                else:
                    with zipfile.ZipFile(zip_archive, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                        zf.write(dump_file, arcname=dump_file.name)
                    secure_path(zip_archive, is_dir=False)
            except Exception as e:
                zip_archive.unlink(missing_ok=True)
                print(f"Failed to archive backup for {name}: {e}", file=sys.stderr)
                return False
            finally:
                dump_file.unlink(missing_ok=True)

            enc_label = "encrypted " if has_password else ""
            print(f"Successfully created {enc_label}{kind_label} backup: {zip_archive.name}")

            if zip_archive.exists():
                self._rotate_local_backups(name, db_config.max_local_backups)
                gdrive_ok = self._upload_to_google_drive(zip_archive, app_config)
                server_ok = self._upload_to_server(zip_archive, app_config)
                if gdrive_ok and server_ok:
                    with self._locks_guard:
                        self._pending_uploads.pop(name, None)
                    return True
                with self._locks_guard:
                    self._pending_uploads[name] = zip_archive
                return False
            return False

    def _rotate_local_backups(self, db_name: str, max_backups: int) -> None:
        if max_backups <= 0:
            return
        pattern = re.compile(rf"^{re.escape(db_name)}_\d{{4}}-\d{{2}}-\d{{2}}_\d{{2}}-\d{{2}}-\d{{2}}(?:_\d+)?\.zip$")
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

    def _upload_to_google_drive(self, zip_archive: Path, app_config: AppConfig) -> bool:
        if app_config.backup_type.lower() not in ("google-drive", "gdrive"):
            return True
        gd = app_config.google_drive
        if not gd.drive_token or not gd.client_id:
            print("Google Drive (Rclone) settings are incomplete. Skipping upload.")
            return False
        if not self._validate_rclone_path(gd.rclone_path):
            print("Security Error: rclone path must be 'rclone', 'rclone.exe', or a valid absolute path.", file=sys.stderr)
            return False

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
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if res.returncode == 0:
                print("Successfully uploaded to Google Drive!")
                return True
            err_detail = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
            msg = f"Rclone failed with exit code: {res.returncode}"
            if err_detail:
                msg += f": {err_detail}"
            print(msg, file=sys.stderr)
            return False
        except Exception as e:
            print(f"Failed to upload to Google Drive: {e}", file=sys.stderr)
            return False

    @staticmethod
    def _print_host_key_warning(ip: str, port: int) -> None:
        port_flag = f"-p {port} " if port != 22 else ""
        print("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!", file=sys.stderr)
        print("[SECURITY] SFTP Connection Rejected: Unknown Host Key!", file=sys.stderr)
        print("To prevent MITM attacks, you must manually trust the server.", file=sys.stderr)
        print("Please run this command on your machine:", file=sys.stderr)
        print(f"ssh-keyscan {port_flag}{ip} >> ~/.ssh/known_hosts", file=sys.stderr)
        print("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!", file=sys.stderr)

    def _upload_to_server(self, zip_archive: Path, app_config: AppConfig) -> bool:
        if app_config.backup_type.lower() != "server":
            return True
        srv = app_config.server
        if not srv.ip or not srv.username:
            print("Server settings (IP or Username) are incomplete. Skipping SFTP upload.")
            return False

        print(f"Uploading {zip_archive.name} to remote server via SFTP...")
        known_hosts = Path.home() / ".ssh" / "known_hosts"
        ssh_dir_existed = known_hosts.parent.exists()
        kh_existed = known_hosts.exists()
        known_hosts.parent.mkdir(parents=True, exist_ok=True)
        if not ssh_dir_existed:
            secure_path(known_hosts.parent, is_dir=True)
        if not kh_existed:
            known_hosts.touch(exist_ok=True)
            secure_path(known_hosts, is_dir=False)

        remote_folder = srv.remote_folder.replace("\\", "/")
        if not remote_folder.endswith("/"):
            remote_folder += "/"
        remote_file_path = f"{remote_folder}{zip_archive.name}"

        # Tier 1: paramiko (if installed)
        if paramiko is not None:
            client = paramiko.SSHClient()
            try:
                client.load_host_keys(str(known_hosts))
                client.set_missing_host_key_policy(paramiko.RejectPolicy())
                client.connect(
                    hostname=srv.ip,
                    port=srv.port,
                    username=srv.username,
                    password=srv.password or None,
                    timeout=10,
                    look_for_keys=True,
                    allow_agent=True,
                )
                sftp = client.open_sftp()
                try:
                    try:
                        sftp.stat(remote_folder)
                    except IOError:
                        cur = "/" if remote_folder.startswith("/") else ""
                        for part in remote_folder.split("/"):
                            if not part:
                                continue
                            cur += f"{part}/"
                            mkdir_target = cur.rstrip("/") or "/"
                            try:
                                sftp.stat(mkdir_target)
                            except IOError:
                                try:
                                    sftp.mkdir(mkdir_target)
                                except IOError:
                                    pass
                    sftp.put(str(zip_archive.resolve()), remote_file_path)
                    print(f"Successfully uploaded to remote server: {remote_file_path}")
                    return True
                finally:
                    sftp.close()
            except paramiko.SSHException as e:
                msg = str(e)
                if "not found in known_hosts" in msg or "Host key" in msg:
                    self._print_host_key_warning(srv.ip, srv.port)
                else:
                    print(f"Failed to upload to remote server: {e}", file=sys.stderr)
                return False
            except Exception as e:
                print(f"Failed to upload to remote server: {e}", file=sys.stderr)
                return False
            finally:
                client.close()

        # Tier 2: System OpenSSH sftp binary with SSH_ASKPASS (never exposes password in argv)
        sftp_bin = shutil.which("sftp")
        if sftp_bin is not None:
            has_srv_pw = bool(srv.password)
            askpass_path: Path | None = None
            batch_path = create_secure_temp_file("dbc_sftp_", ".batch")
            try:
                def _sftp_quote(p: str) -> str:
                    clean = p.replace("\r", "").replace("\n", "")
                    return '"' + clean.replace("\\", "\\\\").replace('"', '\\"') + '"'

                batch_lines: list[str] = []
                cur = "/" if remote_folder.startswith("/") else ""
                for part in remote_folder.split("/"):
                    if not part:
                        continue
                    cur += f"{part}/"
                    batch_lines.append(f"-mkdir {_sftp_quote(cur.rstrip('/'))}")
                batch_lines.append(f"put {_sftp_quote(str(zip_archive.resolve()))} {_sftp_quote(remote_file_path)}")
                batch_path.write_text("\n".join(batch_lines) + "\n", encoding="utf-8")

                env = os.environ.copy()
                if has_srv_pw:
                    askpass_suffix = ".cmd" if os.name == "nt" else ".sh"
                    askpass_path = create_secure_temp_file("dbc_askpass_", askpass_suffix)
                    if os.name == "nt":
                        askpass_path.write_text(
                            "@echo off\r\nsetlocal EnableDelayedExpansion\r\necho(!DBC_SSH_PASS!\r\n",
                            encoding="utf-8",
                        )
                    else:
                        askpass_path.write_text("#!/bin/sh\nprintf '%s\\n' \"$DBC_SSH_PASS\"\n", encoding="utf-8")
                        os.chmod(askpass_path, 0o700)
                    env["DBC_SSH_PASS"] = srv.password
                    env["SSH_ASKPASS"] = str(askpass_path.resolve())
                    env["SSH_ASKPASS_REQUIRE"] = "force"
                    env.setdefault("DISPLAY", ":0")
                    batch_mode = "no"
                else:
                    env.pop("SSH_ASKPASS", None)
                    env.pop("SSH_ASKPASS_REQUIRE", None)
                    batch_mode = "yes"

                cmd = [
                    sftp_bin,
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", f"UserKnownHostsFile={known_hosts.resolve()}",
                    "-o", "ConnectTimeout=10",
                    "-o", f"BatchMode={batch_mode}",
                    "-P", str(srv.port),
                    "-b", str(batch_path.resolve()),
                    f"{srv.username}@{srv.ip}",
                ]
                res = subprocess.run(
                    cmd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=600,
                    check=False,
                    start_new_session=(os.name != "nt"),
                )
                if res.returncode == 0:
                    print(f"Successfully uploaded to remote server: {remote_file_path}")
                    return True
                err_out = (res.stderr or "") + (res.stdout or "")
                if "Host key verification failed" in err_out:
                    self._print_host_key_warning(srv.ip, srv.port)
                else:
                    print(f"SFTP upload failed (exit code {res.returncode}): {err_out.strip()}", file=sys.stderr)
                return False
            except Exception as e:
                print(f"Failed to upload to remote server via sftp: {e}", file=sys.stderr)
                return False
            finally:
                if askpass_path is not None:
                    askpass_path.unlink(missing_ok=True)
                batch_path.unlink(missing_ok=True)

        # Tier 3: rclone fallback (obscure password via stdin, never argv)
        rclone_path = app_config.google_drive.rclone_path or "rclone"
        if not self._validate_rclone_path(rclone_path):
            print("Security Error: valid sftp client or rclone executable required for SFTP upload.", file=sys.stderr)
            return False

        try:
            obscured = subprocess.run(
                [rclone_path, "obscure", "-"],
                input=srv.password,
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
                capture_output=True,
                text=True,
                timeout=600,
                check=False,
            )
            if res.returncode == 0:
                print(f"Successfully uploaded to remote server: {remote_file_path}")
                return True
            err_detail = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
            msg = f"SFTP upload failed (exit code {res.returncode}). Ensure host key is in ~/.ssh/known_hosts."
            if err_detail:
                msg += f" Details: {err_detail}"
            print(msg, file=sys.stderr)
            return False
        except Exception as e:
            print(f"Failed to upload to remote server: {e}", file=sys.stderr)
            return False
