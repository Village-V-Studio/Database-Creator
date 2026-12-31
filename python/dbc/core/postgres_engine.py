import base64
import hashlib
import hmac
import ipaddress
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

from dbc.config.manager import DatabaseConfig
from dbc.core.binary_manager import BinaryManager
from dbc.core.log_manager import LogManager
from dbc.core.security import secure_path
from dbc.core.tls_manager import TlsBundle

EMBEDDED_POSTGRES_VERSION = "17.12.0"
EMBEDDED_POSTGRES_GROUP_PATH = "io/zonky/test/postgres"
EMBEDDED_POSTGRES_BASE_URL = f"https://repo1.maven.org/maven2/{EMBEDDED_POSTGRES_GROUP_PATH}"

EMBEDDED_POSTGRES_ARTIFACTS: dict[str, str] = {
    "embedded-postgres-binaries-linux-amd64": "7a8951dc117490f2d4161600836c8b1055306aff86e0a472aad55457651e5cbd",
    "embedded-postgres-binaries-linux-arm64v8": "b1b880df7027b711852b6fb64d8ceb4d149e1d02bc5fc7665b6af881c64d0fdc",
    "embedded-postgres-binaries-linux-amd64-alpine": "294cbf546acdf860005c1cd12e651a683e4364e30b354e19a59a3df52b3255e5",
    "embedded-postgres-binaries-linux-arm64v8-alpine": "2c74a017bdbc04a120d90b194f0dc5d3d74d0270f5eeae9aa7a893c160b2224f",
    "embedded-postgres-binaries-darwin-amd64": "aa639f96ffc1358a6191364835d93a8739289cee01d95ff1eab54ffe365625a8",
    "embedded-postgres-binaries-darwin-arm64v8": "31fcf0b329fa909e050c1bc615bdb0fd6180add1043c2612f5acd5a086449c0b",
    "embedded-postgres-binaries-windows-amd64": "bebadbe868ed53adb1c12033a381e41005915205ea9fedaa2349f5467fa7016b",
}

_VERSION_RE = re.compile(r"\b(\d+)\.")
_SAFE_IDENT_RE = re.compile(r"^[a-zA-Z0-9_]{1,63}$")
_SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9.:_-]+$")
_PG_SSL_REQUEST_CODE = 80877103
_PG_PROTOCOL_V3 = 196608
_INIT_MARKER_PREFIX = ".dbc_pg_initializing_"
_MANAGED_USER_MARKER_NAME = ".dbc_managed_user"


@dataclass(frozen=True)
class PgCapabilities:
    ok: bool
    major_version: int
    has_pg_dump: bool


def escape_pg_conf_string(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("'", "''")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def escape_pg_sql_estring(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("'", "''")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _quote_ident(ident: str) -> str:
    if not _SAFE_IDENT_RE.fullmatch(ident):
        raise ValueError(f"Invalid PostgreSQL identifier: {ident!r}")
    return f'"{ident}"'


def _is_musl_linux() -> bool:
    if not BinaryManager.is_linux():
        return False
    if Path("/etc/alpine-release").exists():
        return True
    try:
        for base in (Path("/lib"), Path("/usr/lib")):
            if base.is_dir() and any(base.glob("ld-musl-*.so*")):
                return True
    except OSError:
        pass
    try:
        libc_ver = platform.libc_ver()[0].lower()
        if "musl" in libc_ver:
            return True
    except Exception:
        pass
    return False


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(min(65536, count - len(buf)))
        if not chunk:
            raise EOFError("Unexpected EOF from PostgreSQL server")
        buf.extend(chunk)
    return bytes(buf)


def _recv_pg_msg(sock: socket.socket) -> tuple[bytes, bytes]:
    msg_type = _recv_exact(sock, 1)
    length = struct.unpack("!I", _recv_exact(sock, 4))[0]
    if length < 4:
        raise IOError(f"Malformed PostgreSQL message length: {length}")
    payload = _recv_exact(sock, length - 4) if length > 4 else b""
    return msg_type, payload


def _parse_pg_error(payload: bytes) -> str:
    fields: list[str] = []
    pos = 0
    end = len(payload)
    while pos < end:
        ftype = payload[pos : pos + 1]
        if ftype == b"\x00":
            break
        nul = payload.find(b"\x00", pos + 1)
        if nul == -1:
            break
        val = payload[pos + 1 : nul].decode("utf-8", errors="replace")
        if ftype in (b"M", b"D", b"C"):
            fields.append(val)
        pos = nul + 1
    return " | ".join(fields) if fields else "PostgreSQL error"


def _send_pg_startup(sock: socket.socket, params: dict[str, str]) -> None:
    parts = [struct.pack("!I", _PG_PROTOCOL_V3)]
    for k, v in params.items():
        parts.append(k.encode("utf-8") + b"\x00" + v.encode("utf-8") + b"\x00")
    parts.append(b"\x00")
    body = b"".join(parts)
    sock.sendall(struct.pack("!I", len(body) + 4) + body)


def _pg_scram_sha256_auth(sock: socket.socket, password: str, mechs_raw: bytes) -> None:
    if b"SCRAM-SHA-256" not in mechs_raw:
        raise RuntimeError("PostgreSQL server did not offer SCRAM-SHA-256 authentication")

    c_nonce = base64.b64encode(secrets.token_bytes(18)).decode("ascii")
    c_first_bare = f"n=,r={c_nonce}"
    gs2_msg = f"n,,{c_first_bare}".encode("utf-8")
    mech_bytes = b"SCRAM-SHA-256\x00"
    sasl_init = mech_bytes + struct.pack("!I", len(gs2_msg)) + gs2_msg
    sock.sendall(b"p" + struct.pack("!I", len(sasl_init) + 4) + sasl_init)

    t, pl = _recv_pg_msg(sock)
    if t == b"E":
        raise RuntimeError(f"PostgreSQL SASL failed: {_parse_pg_error(pl)}")
    if t != b"R" or len(pl) < 4 or struct.unpack("!I", pl[:4])[0] != 11:
        raise RuntimeError("Unexpected PostgreSQL SCRAM-SHA-256 server-first response")

    s_first = pl[4:].decode("utf-8")
    attrs: dict[str, str] = {}
    for item in s_first.split(","):
        if "=" in item:
            k, v = item.split("=", 1)
            attrs[k] = v
    r_nonce = attrs.get("r", "")
    if not r_nonce.startswith(c_nonce):
        raise RuntimeError("PostgreSQL SCRAM-SHA-256 nonce mismatch")
    salt = base64.b64decode(attrs["s"])
    iters = int(attrs["i"])
    if iters <= 0 or iters > 1_000_000:
        raise RuntimeError(f"Invalid PostgreSQL SCRAM-SHA-256 iteration count: {iters}")

    salted_pw = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    client_key = hmac.new(salted_pw, b"Client Key", "sha256").digest()
    stored_key = hashlib.sha256(client_key).digest()
    c_final_no_proof = f"c=biws,r={r_nonce}"
    auth_msg = f"{c_first_bare},{s_first},{c_final_no_proof}".encode("utf-8")
    client_sig = hmac.new(stored_key, auth_msg, "sha256").digest()
    proof = bytes(a ^ b for a, b in zip(client_key, client_sig, strict=True))
    proof_b64 = base64.b64encode(proof).decode("ascii")
    c_final = f"{c_final_no_proof},p={proof_b64}".encode("utf-8")
    sock.sendall(b"p" + struct.pack("!I", len(c_final) + 4) + c_final)

    server_key = hmac.new(salted_pw, b"Server Key", "sha256").digest()
    expected_server_sig = base64.b64encode(hmac.new(server_key, auth_msg, "sha256").digest()).decode("ascii")

    t, pl = _recv_pg_msg(sock)
    if t == b"E":
        raise RuntimeError(f"PostgreSQL SCRAM-SHA-256 auth rejected: {_parse_pg_error(pl)}")
    if t != b"R" or len(pl) < 4 or struct.unpack("!I", pl[:4])[0] != 12:
        raise RuntimeError("Unexpected PostgreSQL SCRAM-SHA-256 server-final response")
    s_final = pl[4:].decode("utf-8")
    s_final_attrs = dict(item.split("=", 1) for item in s_final.split(",") if "=" in item)
    if not hmac.compare_digest(s_final_attrs.get("v", ""), expected_server_sig):
        raise RuntimeError("PostgreSQL SCRAM-SHA-256 server signature verification failed")


def _extract_txz_safely(txz_bytes: bytes, dest_dir: Path) -> None:
    import io

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(txz_bytes), mode="r:xz") as tf:
        for member in tf.getmembers():
            raw_name = member.name.replace("\\", "/")
            if not raw_name or raw_name.startswith("/"):
                raise PermissionError(f"Refusing absolute tar entry: {member.name!r}")
            parts = [p for p in raw_name.split("/") if p and p != "."]
            if not parts:
                continue
            if ".." in parts:
                raise PermissionError(f"Refusing path traversal tar entry: {member.name!r}")
            target = (dest_root / "/".join(parts)).resolve()
            if target != dest_root and dest_root not in target.parents:
                raise PermissionError(f"Tar entry escapes destination directory: {member.name!r}")

            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.issym():
                if BinaryManager.is_windows():
                    continue
                link_name = member.linkname.replace("\\", "/")
                if link_name.startswith("/"):
                    raise PermissionError(f"Refusing absolute symlink in tar: {member.name!r} -> {member.linkname!r}")
                resolved_link = (target.parent / link_name).resolve()
                if resolved_link != dest_root and dest_root not in resolved_link.parents:
                    raise PermissionError(
                        f"Refusing symlink escaping destination directory: {member.name!r} -> {member.linkname!r}"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists() or target.is_symlink():
                    target.unlink()
                target.symlink_to(link_name)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                if not BinaryManager.is_windows():
                    mode = 0o700 if (member.mode & 0o111) or parts[0] == "bin" else 0o600
                    os.chmod(target, mode)


def _translate_pg_hba_host_entries(raw_host: str) -> list[str]:
    host = raw_host.strip()
    if not host:
        return []
    if host.startswith("[") and host.endswith("]") and len(host) > 2:
        host = host[1:-1].strip()
    if host == "%":
        return ["0.0.0.0/0", "::/0"]
    if "%" in host:
        parts = host.split(".")
        if len(parts) == 4:
            first_wild = next((i for i, p in enumerate(parts) if p == "%"), -1)
            if first_wild >= 0 and all(p == "%" for p in parts[first_wild:]) and all(
                p.isdigit() and 0 <= int(p) <= 255 for p in parts[:first_wild]
            ):
                octets = parts[:first_wild] + ["0"] * (4 - first_wild)
                prefix = first_wild * 8
                return [f"{'.'.join(octets)}/{prefix}"]
        return []
    try:
        net = ipaddress.ip_network(host, strict=False)
        return [str(net)]
    except ValueError:
        pass
    try:
        addr = ipaddress.ip_address(host)
        return [f"{addr}/128" if addr.version == 6 else f"{addr}/32"]
    except ValueError:
        pass
    if _SAFE_HOST_RE.fullmatch(host):
        return [host]
    return []


class PostgresEngine:
    @staticmethod
    def resolve_binaries_dir(preferred_dir: Path | None = None) -> Path:
        if preferred_dir is None:
            preferred_dir = Path("postgres_binaries")
        if BinaryManager.can_execute_in_directory(preferred_dir):
            return preferred_dir

        fallback_dir = Path.home() / ".dbc" / "postgres_binaries"
        print(
            f"\n[PostgresEngine] NOTICE: Directory '{preferred_dir.resolve()}' "
            "does not permit binary execution (mounted with noexec or NTFS permissions)."
        )
        print(f"[PostgresEngine] Relocating PostgreSQL binaries to: {fallback_dir.resolve()}")
        fallback_dir.mkdir(parents=True, exist_ok=True)
        secure_path(fallback_dir, is_dir=True)
        return fallback_dir

    @staticmethod
    def resolve_socket_dir() -> Path:
        run_dir = Path.home() / ".dbc" / "run"
        if run_dir.is_symlink():
            raise PermissionError(f"Refusing symlinked socket directory: {run_dir}")
        run_dir.mkdir(parents=True, exist_ok=True)
        secure_path(run_dir, is_dir=True)
        resolved = run_dir.resolve()
        # PostgreSQL appends /.s.PGSQL.<port> (up to 14 chars)
        if len(str(resolved)) <= 76:
            return resolved

        geteuid_fn = getattr(os, "geteuid", None)
        raw_uid = geteuid_fn() if callable(geteuid_fn) else 0
        uid = raw_uid if isinstance(raw_uid, int) else 0
        base_tmp = Path(tempfile.gettempdir())
        if os.name != "nt":
            posix_tmp = Path("/tmp")
            if posix_tmp.is_dir() and not posix_tmp.is_symlink() and len(str(posix_tmp)) < len(str(base_tmp)):
                base_tmp = posix_tmp
        tmp_run_dir = base_tmp / f"dbc_{uid}"
        if tmp_run_dir.is_symlink():
            raise PermissionError(f"Refusing symlinked temp socket directory: {tmp_run_dir}")
        tmp_run_dir.mkdir(parents=True, exist_ok=True)
        if callable(geteuid_fn) and tmp_run_dir.lstat().st_uid != uid:
            raise PermissionError(f"Temp socket directory is not owned by current user: {tmp_run_dir}")
        if os.name != "nt":
            os.chmod(tmp_run_dir, 0o700)
        return tmp_run_dir.resolve()

    @classmethod
    def resolve_socket_file(cls, port: int) -> Path:
        return cls.resolve_socket_dir() / f".s.PGSQL.{port}"

    @staticmethod
    def _platform_artifact_candidates() -> list[str]:
        arch = platform.machine().lower()
        is_arm = arch in ("aarch64", "arm64", "armv8l", "armv8b")
        is_x64 = arch in ("amd64", "x86_64", "x64")

        if BinaryManager.is_windows():
            wow64 = os.environ.get("PROCESSOR_ARCHITEW6432", "").lower()
            proc_arch = os.environ.get("PROCESSOR_ARCHITECTURE", "").lower()
            if is_x64 or is_arm or "amd64" in (wow64, proc_arch) or "arm64" in (wow64, proc_arch):
                return ["embedded-postgres-binaries-windows-amd64"]
            return []
        if BinaryManager.is_mac():
            if is_arm:
                return [
                    "embedded-postgres-binaries-darwin-arm64v8",
                    "embedded-postgres-binaries-darwin-amd64",
                ]
            if is_x64:
                return ["embedded-postgres-binaries-darwin-amd64"]
            return []
        if BinaryManager.is_linux():
            musl = _is_musl_linux()
            if is_arm:
                return (
                    [
                        "embedded-postgres-binaries-linux-arm64v8-alpine",
                        "embedded-postgres-binaries-linux-arm64v8",
                    ]
                    if musl
                    else [
                        "embedded-postgres-binaries-linux-arm64v8",
                        "embedded-postgres-binaries-linux-arm64v8-alpine",
                    ]
                )
            if is_x64:
                return (
                    [
                        "embedded-postgres-binaries-linux-amd64-alpine",
                        "embedded-postgres-binaries-linux-amd64",
                    ]
                    if musl
                    else [
                        "embedded-postgres-binaries-linux-amd64",
                        "embedded-postgres-binaries-linux-amd64-alpine",
                    ]
                )
        return []

    @staticmethod
    def configure_library_environment(env: dict[str, str], binaries_dir: Path | None) -> None:
        lib_paths: list[str] = []
        if binaries_dir is not None:
            for sub in ("lib", "libs"):
                d = binaries_dir / sub
                if d.is_dir():
                    lib_paths.append(str(d.resolve()))
        if not lib_paths:
            return
        if BinaryManager.is_windows():
            bin_dir = str((binaries_dir / "bin").resolve()) if binaries_dir is not None else ""
            existing = env.get("PATH", "")
            prefix = os.pathsep.join([p for p in (bin_dir, *lib_paths) if p])
            env["PATH"] = f"{prefix}{os.pathsep}{existing}" if existing else prefix
        elif BinaryManager.is_mac():
            existing = env.get("DYLD_FALLBACK_LIBRARY_PATH", "")
            joined = os.pathsep.join(lib_paths)
            env["DYLD_FALLBACK_LIBRARY_PATH"] = f"{joined}{os.pathsep}{existing}" if existing else joined
        else:
            existing = env.get("LD_LIBRARY_PATH", "")
            joined = os.pathsep.join(lib_paths)
            env["LD_LIBRARY_PATH"] = f"{joined}{os.pathsep}{existing}" if existing else joined

    @staticmethod
    def _exe_in_bin(binaries_dir: Path | None, name: str) -> Path | None:
        if binaries_dir is None:
            return None
        ext = ".exe" if BinaryManager.is_windows() else ""
        candidate = binaries_dir / "bin" / f"{name}{ext}"
        return candidate if candidate.exists() else None

    @classmethod
    def find_postgres_exe(cls, binaries_dir: Path | None) -> Path | None:
        return cls._exe_in_bin(binaries_dir, "postgres")

    @classmethod
    def find_initdb_exe(cls, binaries_dir: Path | None) -> Path | None:
        return cls._exe_in_bin(binaries_dir, "initdb")

    @classmethod
    def find_pg_ctl_exe(cls, binaries_dir: Path | None) -> Path | None:
        return cls._exe_in_bin(binaries_dir, "pg_ctl")

    @classmethod
    def find_pg_dump_exe(cls, binaries_dir: Path | None) -> Path | None:
        return cls._exe_in_bin(binaries_dir, "pg_dump")

    @classmethod
    def has_pg_dump(cls, binaries_dir: Path | None) -> bool:
        return cls.find_pg_dump_exe(binaries_dir) is not None

    @classmethod
    def detect_capabilities(cls, binaries_dir: Path | None) -> PgCapabilities:
        pg_exe = cls.find_postgres_exe(binaries_dir)
        initdb_exe = cls.find_initdb_exe(binaries_dir)
        pg_ctl_exe = cls.find_pg_ctl_exe(binaries_dir)
        if pg_exe is None or initdb_exe is None or pg_ctl_exe is None:
            return PgCapabilities(False, 0, False)
        try:
            env = os.environ.copy()
            cls.configure_library_environment(env, binaries_dir)
            res = subprocess.run(
                [str(pg_exe.resolve()), "--version"],
                env=env,
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            if res.returncode != 0:
                return PgCapabilities(False, 0, False)
            combined = f"{res.stdout or ''} {res.stderr or ''}"
            m = _VERSION_RE.search(combined)
            major = int(m.group(1)) if m else 17
            return PgCapabilities(True, major, cls.has_pg_dump(binaries_dir))
        except Exception:
            return PgCapabilities(False, 0, False)

    @classmethod
    def _validate_binaries(cls, binaries_dir: Path | None) -> bool:
        return cls.detect_capabilities(binaries_dir).ok

    @classmethod
    def _get_search_bin_dirs(cls) -> list[Path]:
        dirs: list[Path] = []
        if BinaryManager.is_windows():
            for env_var in ("ProgramFiles", "ProgramFiles(x86)"):
                base = os.environ.get(env_var)
                if base:
                    pg_root = Path(base) / "PostgreSQL"
                    if pg_root.is_dir():
                        ver_dirs = sorted(
                            (p / "bin" for p in pg_root.iterdir() if p.is_dir() and (p / "bin").is_dir()),
                            key=lambda p: p.parent.name,
                            reverse=True,
                        )
                        dirs.extend(ver_dirs)
            scoop_pg = Path.home() / "scoop" / "apps" / "postgresql" / "current" / "bin"
            if scoop_pg.is_dir():
                dirs.append(scoop_pg)
            return dirs

        if BinaryManager.is_mac():
            for root in (
                Path("/opt/homebrew/opt"),
                Path("/usr/local/opt"),
                Path("/Applications/Postgres.app/Contents/Versions"),
                Path("/Library/PostgreSQL"),
            ):
                if root.is_dir():
                    for child in sorted(root.iterdir(), key=lambda p: p.name, reverse=True):
                        if child.is_dir() and (
                            "postgresql" in child.name.lower() or child.name.replace(".", "").isdigit()
                        ):
                            b = child / "bin"
                            if b.is_dir():
                                dirs.append(b)
            dirs.extend([Path("/opt/homebrew/bin"), Path("/usr/local/bin")])
            return dirs

        # Linux
        for root in (Path("/usr/lib/postgresql"), Path("/usr")):
            if not root.is_dir():
                continue
            if root.name == "postgresql":
                ver_dirs = sorted(
                    (p / "bin" for p in root.iterdir() if p.is_dir() and (p / "bin").is_dir()),
                    key=lambda p: int(p.name) if p.name.isdigit() else 0,
                    reverse=True,
                )
                dirs.extend(ver_dirs)
            else:
                pgsql_dirs = sorted(
                    (p / "bin" for p in root.glob("pgsql-*") if p.is_dir() and (p / "bin").is_dir()),
                    key=lambda p: p.parent.name,
                    reverse=True,
                )
                dirs.extend(pgsql_dirs)
        dirs.extend([Path("/usr/local/bin"), Path("/usr/bin")])
        return dirs

    @classmethod
    def link_system_postgres(cls, binaries_dir: Path) -> bool:
        ext = ".exe" if BinaryManager.is_windows() else ""
        required = [f"postgres{ext}", f"initdb{ext}", f"pg_ctl{ext}"]
        optional = [f"pg_dump{ext}", f"psql{ext}", f"pg_isready{ext}"]

        for search_bin in cls._get_search_bin_dirs():
            if not all((search_bin / exe).is_file() for exe in required):
                continue
            if not BinaryManager.is_windows() and not all(os.access(search_bin / exe, os.X_OK) for exe in required):
                continue
            dest_bin = binaries_dir / "bin"
            dest_bin.mkdir(parents=True, exist_ok=True)
            try:
                for exe_name in (*required, *optional):
                    src = search_bin / exe_name
                    if not src.is_file():
                        continue
                    dst = dest_bin / exe_name
                    if dst.exists() or dst.is_symlink():
                        dst.unlink()
                    if BinaryManager.is_windows():
                        shutil.copy2(src, dst)
                    else:
                        try:
                            dst.symlink_to(src)
                        except OSError:
                            shutil.copy2(src, dst)
                            os.chmod(dst, 0o700)
                if cls._validate_binaries(binaries_dir):
                    return True
            except OSError:
                continue
        return False

    @classmethod
    def _try_install_system_postgres(cls, binaries_dir: Path) -> bool:
        auto_val = (
            os.environ.get("DBC_AUTO_INSTALL_POSTGRES")
            or os.environ.get("DBC_AUTO_INSTALL")
            or ""
        )
        if auto_val.strip().lower() not in ("1", "true"):
            return False
        if BinaryManager.is_mac():
            brew = shutil.which("brew") or (
                "/opt/homebrew/bin/brew" if Path("/opt/homebrew/bin/brew").is_file() else None
            )
            if brew:
                try:
                    print("[PostgresEngine] Installing postgresql@17 via Homebrew...")
                    subprocess.run([brew, "install", "postgresql@17"], timeout=300, check=False)
                    return cls.link_system_postgres(binaries_dir)
                except Exception:
                    return False
            return False
        if not BinaryManager.is_linux():
            return False
        try:
            geteuid_fn = getattr(os, "geteuid", None)
            is_root = callable(geteuid_fn) and geteuid_fn() == 0
            prefix: list[str] = []
            if not is_root:
                if shutil.which("sudo"):
                    res = subprocess.run(
                        ["sudo", "-n", "true"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=3,
                        check=False,
                    )
                    if res.returncode == 0:
                        prefix = ["sudo", "-n"]
                if not prefix:
                    return False
            if shutil.which("apt-get"):
                subprocess.run([*prefix, "apt-get", "update", "-qq"], timeout=120, check=False)
                subprocess.run([*prefix, "apt-get", "install", "-y", "-qq", "postgresql"], timeout=300, check=False)
            elif shutil.which("dnf"):
                subprocess.run([*prefix, "dnf", "install", "-y", "postgresql-server"], timeout=300, check=False)
            elif shutil.which("apk"):
                subprocess.run([*prefix, "apk", "add", "--no-cache", "postgresql"], timeout=300, check=False)
            elif shutil.which("pacman"):
                subprocess.run([*prefix, "pacman", "-S", "--noconfirm", "postgresql"], timeout=300, check=False)
            return cls.link_system_postgres(binaries_dir)
        except Exception:
            return False

    @classmethod
    def _copy_dir_tree(cls, src_dir: Path, dst_dir: Path) -> None:
        if dst_dir.exists():
            shutil.rmtree(dst_dir, ignore_errors=True)
        shutil.copytree(src_dir, dst_dir, symlinks=True)
        if not BinaryManager.is_windows():
            secure_path(dst_dir, is_dir=True)
            bin_dir = dst_dir / "bin"
            if bin_dir.is_dir():
                for child in bin_dir.iterdir():
                    if not child.is_symlink() and child.is_file():
                        os.chmod(child, 0o700)

    @classmethod
    def _cache_portable_dir(cls, binaries_dir: Path) -> None:
        cache_root = Path.home() / ".dbc" / "postgres_binaries"
        try:
            if cache_root.is_symlink() or binaries_dir.resolve() == cache_root.resolve():
                return
            cache_root.parent.mkdir(parents=True, exist_ok=True)
            secure_path(cache_root.parent, is_dir=True)
            tmp_cache = cache_root.parent / f".postgres_cache_tmp_{os.getpid()}"
            if tmp_cache.exists():
                shutil.rmtree(tmp_cache, ignore_errors=True)
            shutil.copytree(binaries_dir, tmp_cache, symlinks=True)
            if cache_root.exists():
                shutil.rmtree(cache_root, ignore_errors=True)
            os.replace(tmp_cache, cache_root)
            secure_path(cache_root, is_dir=True)
        except Exception:
            pass

    @classmethod
    def _download_portable_postgres(cls, binaries_dir: Path) -> bool:
        candidates = cls._platform_artifact_candidates()
        if not candidates:
            return False

        print(f"[PostgresEngine] Preparing portable PostgreSQL {EMBEDDED_POSTGRES_VERSION} engine...")
        for artifact_id in candidates:
            expected_sha = EMBEDDED_POSTGRES_ARTIFACTS.get(artifact_id)
            if not expected_sha:
                continue
            jar_name = f"{artifact_id}-{EMBEDDED_POSTGRES_VERSION}.jar"
            jar_url = f"{EMBEDDED_POSTGRES_BASE_URL}/{artifact_id}/{EMBEDDED_POSTGRES_VERSION}/{jar_name}"
            m2_jar = (
                Path.home()
                / ".m2"
                / "repository"
                / "io"
                / "zonky"
                / "test"
                / "postgres"
                / artifact_id
                / EMBEDDED_POSTGRES_VERSION
                / jar_name
            )
            tmp_jar: Path | None = None
            tmp_extract: Path | None = None
            try:
                if m2_jar.is_file() and BinaryManager._verify_sha256(m2_jar, expected_sha):
                    jar_path = m2_jar
                else:
                    print(f"[PostgresEngine] Downloading {jar_name}...")
                    fd, tmp_str = tempfile.mkstemp(prefix="dbc_pg_", suffix=".jar")
                    os.close(fd)
                    tmp_jar = Path(tmp_str)
                    req = urllib.request.Request(jar_url, headers={"User-Agent": "DBC-PostgresEngine"})
                    with urllib.request.urlopen(req, timeout=180) as resp, open(tmp_jar, "wb") as out:
                        shutil.copyfileobj(resp, out)
                    if not BinaryManager._verify_sha256(tmp_jar, expected_sha):
                        raise RuntimeError(f"SHA-256 checksum mismatch for {jar_name}")
                    jar_path = tmp_jar

                binaries_dir.parent.mkdir(parents=True, exist_ok=True)
                tmp_extract = binaries_dir.parent / f".pg_extract_tmp_{os.getpid()}_{time.time_ns()}"
                with zipfile.ZipFile(jar_path, "r") as zf:
                    txz_entry = next((n for n in zf.namelist() if n.endswith(".txz")), None)
                    if txz_entry is None:
                        raise RuntimeError(f"No .txz archive found in {jar_name}")
                    txz_bytes = zf.read(txz_entry)
                _extract_txz_safely(txz_bytes, tmp_extract)

                if binaries_dir.exists():
                    shutil.rmtree(binaries_dir, ignore_errors=True)
                os.replace(tmp_extract, binaries_dir)
                tmp_extract = None
                if not BinaryManager.is_windows():
                    secure_path(binaries_dir, is_dir=True)

                if cls._validate_binaries(binaries_dir):
                    cls._cache_portable_dir(binaries_dir)
                    return True
                shutil.rmtree(binaries_dir, ignore_errors=True)
            except Exception as e:
                print(
                    f"[PostgresEngine] Warning: failed to prepare {artifact_id}: {e}",
                    file=sys.stderr,
                )
            finally:
                if tmp_jar is not None:
                    tmp_jar.unlink(missing_ok=True)
                if tmp_extract is not None and tmp_extract.exists():
                    shutil.rmtree(tmp_extract, ignore_errors=True)
        return False

    @classmethod
    def ensure_binaries(cls, binaries_dir: Path) -> bool:
        if cls._validate_binaries(binaries_dir):
            return True

        print("[PostgresEngine] Checking for system-installed PostgreSQL server...")
        if cls.link_system_postgres(binaries_dir):
            print("[PostgresEngine] Successfully linked native PostgreSQL engine from system!")
            return True

        if cls._try_install_system_postgres(binaries_dir):
            print("[PostgresEngine] Successfully installed and linked PostgreSQL engine!")
            return True

        fallback_dir = Path.home() / ".dbc" / "postgres_binaries"
        if binaries_dir.resolve() != fallback_dir.resolve() and cls._validate_binaries(fallback_dir):
            try:
                cls._copy_dir_tree(fallback_dir, binaries_dir)
                if cls._validate_binaries(binaries_dir):
                    return True
            except Exception:
                pass

        if cls._download_portable_postgres(binaries_dir):
            return cls._validate_binaries(binaries_dir)

        print(
            "[PostgresEngine] PostgreSQL binaries were not found and could not be prepared.",
            file=sys.stderr,
        )
        return False

    @staticmethod
    def _is_datadir_initialized(data_dir: Path) -> bool:
        return (data_dir / "PG_VERSION").is_file()

    @classmethod
    def initialize_datadir_if_needed(cls, binaries_dir: Path, data_dir: Path) -> None:
        resolved = data_dir.resolve()
        parent = resolved.parent
        parent.mkdir(parents=True, exist_ok=True)
        sibling_marker = parent / f"{_INIT_MARKER_PREFIX}{data_dir.name}"
        if sibling_marker.exists():
            print(
                f"[PostgresEngine] Detected incomplete initialization for '{data_dir.name}' "
                "from an unexpected interruption. Cleaning up and re-initializing..."
            )
            if data_dir.exists():
                shutil.rmtree(data_dir, ignore_errors=True)
            sibling_marker.unlink(missing_ok=True)

        if cls._is_datadir_initialized(data_dir):
            secure_path(data_dir, is_dir=True)
            return

        if not BinaryManager.is_windows():
            geteuid_fn = getattr(os, "geteuid", None)
            if callable(geteuid_fn) and geteuid_fn() == 0:
                raise RuntimeError(
                    "PostgreSQL refuses to run as root (UID 0). "
                    "Please run Database Creator as a non-root user for PostgreSQL databases."
                )

        initdb_exe = cls.find_initdb_exe(binaries_dir)
        if initdb_exe is None:
            raise FileNotFoundError(f"Could not find initdb in {binaries_dir / 'bin'}")

        if data_dir.exists():
            shutil.rmtree(data_dir, ignore_errors=True)
        sibling_marker.write_text("initializing\n", encoding="utf-8")
        secure_path(sibling_marker, is_dir=False)

        env = os.environ.copy()
        cls.configure_library_environment(env, binaries_dir)
        env["LC_ALL"] = "C"
        res = subprocess.run(
            [
                str(initdb_exe.resolve()),
                "-D",
                str(resolved),
                "-U",
                "postgres",
                "-A",
                "trust",
                "--encoding=UTF8",
                "--no-locale",
            ],
            cwd=str(binaries_dir.resolve()),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        if res.returncode != 0 or not cls._is_datadir_initialized(data_dir):
            details = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()
            if data_dir.exists():
                shutil.rmtree(data_dir, ignore_errors=True)
            raise RuntimeError(f"PostgreSQL initdb failed for '{data_dir.name}': {details}")

        secure_path(data_dir, is_dir=True)
        sibling_marker.unlink(missing_ok=True)

    @staticmethod
    def _has_pg_single_error(output: str) -> bool:
        return bool(re.search(r"\b(?:ERROR|FATAL|PANIC):\s+", output or ""))

    @classmethod
    def _run_single_sql(cls, postgres_exe: Path, data_dir: Path, db_name: str, sql: str, env: dict[str, str]) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(postgres_exe.resolve()), "--single", "-j", "-D", str(data_dir.resolve()), db_name],
            cwd=str(data_dir.resolve()),
            env=env,
            input=sql,
            text=True,
            encoding="utf-8",
            capture_output=True,
            timeout=30,
            check=False,
        )

    @classmethod
    def apply_bootstrap_sql(
        cls,
        binaries_dir: Path,
        data_dir: Path,
        db_name: str,
        safe_user: str,
        password: str,
    ) -> None:
        if safe_user.lower().startswith("pg_"):
            raise ValueError(
                f"Invalid PostgreSQL username '{safe_user}': role names starting with 'pg_' are reserved."
            )
        postgres_exe = cls.find_postgres_exe(binaries_dir)
        if postgres_exe is None:
            raise FileNotFoundError(f"Could not find postgres in {binaries_dir / 'bin'}")

        q_db = _quote_ident(db_name)
        q_user = _quote_ident(safe_user)
        env = os.environ.copy()
        cls.configure_library_environment(env, binaries_dir)
        env["LC_ALL"] = "C"

        marker_path = data_dir / _MANAGED_USER_MARKER_NAME
        prev_user = ""
        if not marker_path.is_symlink() and marker_path.is_file():
            try:
                raw_prev = marker_path.read_text(encoding="utf-8").strip()
                if _SAFE_IDENT_RE.fullmatch(raw_prev):
                    prev_user = raw_prev
            except OSError:
                prev_user = ""

        pw_clause = f"PASSWORD E'{escape_pg_sql_estring(password)}'" if password else "PASSWORD NULL"
        role_stmts: list[str] = [
            "SET password_encryption = 'scram-sha-256';",
            f'ALTER ROLE "postgres" WITH LOGIN {pw_clause};',
        ]
        if safe_user.lower() != "postgres":
            esc_user = escape_pg_sql_estring(safe_user)
            role_stmts.append(
                f"DO $$ BEGIN "
                f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_user}') THEN "
                f"CREATE ROLE {q_user} WITH LOGIN {pw_clause}; "
                f"ELSE ALTER ROLE {q_user} WITH LOGIN {pw_clause}; "
                f"END IF; END $$;"
            )
        if prev_user and prev_user.lower() != "postgres" and prev_user.lower() != safe_user.lower():
            q_prev = _quote_ident(prev_user)
            esc_prev = escape_pg_sql_estring(prev_user)
            role_stmts.append(
                f"DO $$ BEGIN "
                f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_prev}') THEN "
                f"ALTER ROLE {q_prev} WITH NOLOGIN PASSWORD NULL; "
                f"END IF; END $$;"
            )

        res_roles = cls._run_single_sql(
            postgres_exe, data_dir, "postgres", "\n\n".join(role_stmts) + "\n\n", env
        )
        roles_err = (res_roles.stderr or "")
        if res_roles.returncode != 0 or cls._has_pg_single_error(roles_err):
            details = (roles_err or res_roles.stdout or f"exit {res_roles.returncode}").strip()
            raise RuntimeError(f"PostgreSQL role bootstrap failed for '{db_name}': {details}")

        esc_db = escape_pg_sql_estring(db_name)
        res_chk = cls._run_single_sql(
            postgres_exe,
            data_dir,
            "postgres",
            f"SELECT datname FROM pg_database WHERE datname = '{esc_db}';\n\n",
            env,
        )
        chk_err = (res_chk.stderr or "")
        if res_chk.returncode != 0 or cls._has_pg_single_error(chk_err):
            details = (chk_err or res_chk.stdout or f"exit {res_chk.returncode}").strip()
            raise RuntimeError(f"PostgreSQL database check failed for '{db_name}': {details}")

        db_exists = f'"{db_name}"' in (res_chk.stdout or "") or f" {db_name}\n" in (res_chk.stdout or "")
        if not db_exists:
            res_db = cls._run_single_sql(
                postgres_exe, data_dir, "postgres", f"CREATE DATABASE {q_db} OWNER {q_user};\n\n", env
            )
            db_err = (res_db.stderr or "")
            if res_db.returncode != 0 or cls._has_pg_single_error(db_err):
                details = (db_err or res_db.stdout or f"exit {res_db.returncode}").strip()
                raise RuntimeError(f"PostgreSQL CREATE DATABASE failed for '{db_name}': {details}")
        else:
            res_own = cls._run_single_sql(
                postgres_exe, data_dir, "postgres", f"ALTER DATABASE {q_db} OWNER TO {q_user};\n\n", env
            )
            own_err = (res_own.stderr or "")
            if res_own.returncode != 0 or cls._has_pg_single_error(own_err):
                details = (own_err or res_own.stdout or f"exit {res_own.returncode}").strip()
                raise RuntimeError(f"PostgreSQL ALTER DATABASE OWNER failed for '{db_name}': {details}")

        if prev_user and prev_user.lower() != "postgres" and prev_user.lower() != safe_user.lower():
            q_prev = _quote_ident(prev_user)
            esc_prev = escape_pg_sql_estring(prev_user)
            reassign_sql = (
                f"DO $$ BEGIN "
                f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_prev}') THEN "
                f"REASSIGN OWNED BY {q_prev} TO {q_user}; "
                f"END IF; END $$;\n\n"
            )
            cls._run_single_sql(postgres_exe, data_dir, db_name, reassign_sql, env)
            drop_sql = (
                f"DO $$ BEGIN "
                f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_prev}') THEN "
                f"DROP ROLE {q_prev}; "
                f"END IF; END $$;\n\n"
            )
            cls._run_single_sql(postgres_exe, data_dir, "postgres", drop_sql, env)

        if marker_path.is_symlink():
            raise PermissionError(f"Refusing to write symlinked managed-user marker: {marker_path}")
        if os.name != "nt":
            fd = os.open(marker_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as mf:
                mf.write(f"{safe_user}\n")
        else:
            marker_path.write_text(f"{safe_user}\n", encoding="utf-8")
        secure_path(marker_path, is_dir=False)

    @staticmethod
    def write_postgresql_conf(
        conf_path: Path,
        config: DatabaseConfig,
        socket_dir: Path | None,
        tls_bundle: TlsBundle | None,
    ) -> None:
        raw_ip = (config.ip or "127.0.0.1").strip()
        if raw_ip.startswith("[") and raw_ip.endswith("]") and len(raw_ip) > 2:
            raw_ip = raw_ip[1:-1].strip()
        listen_addr = "*" if raw_ip in ("0.0.0.0", "%", "::") else raw_ip

        lines: list[str] = [
            "# Managed by Database Creator (no credentials stored here)",
            f"listen_addresses = '{escape_pg_conf_string(listen_addr)}'",
            f"port = {config.port}",
            "password_encryption = 'scram-sha-256'",
            "wal_level = replica",
            "max_wal_senders = 4",
        ]
        if not BinaryManager.is_windows() and socket_dir is not None:
            lines.append(f"unix_socket_directories = '{escape_pg_conf_string(str(socket_dir.resolve()))}'")
            lines.append("unix_socket_permissions = 0700")
        else:
            lines.append("unix_socket_directories = ''")

        if config.ssl and tls_bundle is not None:
            min_proto = "TLSv1.2" if "tlsv1.2" in (tls_bundle.tls_version or "").lower() else "TLSv1.3"
            lines.extend(
                [
                    "ssl = on",
                    f"ssl_ca_file = '{escape_pg_conf_string(str(tls_bundle.ca_path.resolve()))}'",
                    f"ssl_cert_file = '{escape_pg_conf_string(str(tls_bundle.server_cert_path.resolve()))}'",
                    f"ssl_key_file = '{escape_pg_conf_string(str(tls_bundle.server_key_path.resolve()))}'",
                    f"ssl_min_protocol_version = '{min_proto}'",
                ]
            )
        else:
            lines.append("ssl = off")

        content = "\n".join(lines) + "\n"
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            fd = os.open(conf_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        else:
            conf_path.write_text(content, encoding="utf-8")
        secure_path(conf_path, is_dir=False)

    @staticmethod
    def write_pg_hba_conf(
        hba_path: Path,
        config: DatabaseConfig,
        has_password: bool = True,
    ) -> None:
        auth_method = "scram-sha-256" if has_password else "trust"
        lines: list[str] = [
            "# Managed by Database Creator (no credentials stored here)",
        ]
        if not BinaryManager.is_windows():
            lines.extend(
                [
                    "local all postgres trust",
                    "local replication postgres trust",
                    f"local all all {auth_method}",
                ]
            )

        if config.ssl and config.require_secure_transport:
            lines.append("hostnossl all all 0.0.0.0/0 reject")
            lines.append("hostnossl all all ::/0 reject")
            lines.append("hostnossl replication all 0.0.0.0/0 reject")
            lines.append("hostnossl replication all ::/0 reject")

        conn_type = "hostssl" if config.ssl else "host"
        client_cert_opt = " clientcert=verify-ca" if (config.ssl and config.require_x509) else ""

        allowed_raw = (config.allowed_hosts or "").strip()
        raw_ip = (config.ip or "127.0.0.1").strip()
        if raw_ip.startswith("[") and raw_ip.endswith("]") and len(raw_ip) > 2:
            raw_ip = raw_ip[1:-1].strip()
        is_loopback = raw_ip.lower() in ("", "localhost", "127.0.0.1", "::1") or raw_ip.startswith("127.")

        tcp_cidrs: list[str] = []
        def _add_cidr(entry: str) -> None:
            if entry not in tcp_cidrs:
                tcp_cidrs.append(entry)

        if allowed_raw:
            for token in allowed_raw.split(","):
                for translated in _translate_pg_hba_host_entries(token):
                    _add_cidr(translated)
        elif not is_loopback:
            _add_cidr("0.0.0.0/0")
            _add_cidr("::/0")

        _add_cidr("127.0.0.1/32")
        _add_cidr("::1/128")
        if raw_ip and raw_ip not in ("0.0.0.0", "%", "::", "localhost", "127.0.0.1", "::1"):
            for translated in _translate_pg_hba_host_entries(raw_ip):
                _add_cidr(translated)

        for cidr in tcp_cidrs:
            lines.append(f"{conn_type} all all {cidr} {auth_method}{client_cert_opt}")

        repl_cidrs: list[str] = ["127.0.0.1/32", "::1/128"]
        if raw_ip and raw_ip not in ("0.0.0.0", "%", "::", "localhost", "127.0.0.1", "::1"):
            for translated in _translate_pg_hba_host_entries(raw_ip):
                if translated not in repl_cidrs:
                    repl_cidrs.append(translated)
        for rc in repl_cidrs:
            lines.append(f"{conn_type} replication postgres {rc} {auth_method}{client_cert_opt}")

        content = "\n".join(lines) + "\n"
        hba_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            fd = os.open(hba_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        else:
            hba_path.write_text(content, encoding="utf-8")
        secure_path(hba_path, is_dir=False)

    @staticmethod
    def write_windows_bootstrap_pg_hba_conf(hba_path: Path, config: DatabaseConfig) -> None:
        conn_type = "hostssl" if config.ssl else "host"
        client_cert_opt = " clientcert=verify-ca" if (config.ssl and config.require_x509) else ""
        raw_ip = (config.ip or "127.0.0.1").strip()
        if raw_ip.startswith("[") and raw_ip.endswith("]") and len(raw_ip) > 2:
            raw_ip = raw_ip[1:-1].strip()
        cidrs: list[str] = ["127.0.0.1/32", "::1/128"]
        if raw_ip and raw_ip not in ("0.0.0.0", "%", "::", "localhost", "127.0.0.1", "::1"):
            for translated in _translate_pg_hba_host_entries(raw_ip):
                if translated not in cidrs:
                    cidrs.append(translated)
        lines: list[str] = [
            "# Temporary bootstrap config managed by Database Creator (no credentials stored here)",
        ]
        for cidr in cidrs:
            lines.append(f"{conn_type} all postgres {cidr} trust{client_cert_opt}")
        lines.append("host all all 0.0.0.0/0 reject")
        lines.append("host all all ::/0 reject")
        content = "\n".join(lines) + "\n"
        hba_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            fd = os.open(hba_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        else:
            hba_path.write_text(content, encoding="utf-8")
        secure_path(hba_path, is_dir=False)

    @staticmethod
    def read_postmaster_pid(data_dir: Path) -> int | None:
        pid_file = data_dir / "postmaster.pid"
        if pid_file.is_symlink() or not pid_file.is_file():
            return None
        try:
            raw = pid_file.read_text(encoding="utf-8").strip()
            first_line = raw.splitlines()[0].strip() if raw else ""
            if first_line.isdigit():
                pid = int(first_line)
                return pid if pid > 1 else None
        except OSError:
            return None
        return None

    @staticmethod
    def is_pid_alive(pid: int | None) -> bool:
        if pid is None or pid <= 1:
            return False
        if os.name == "nt":
            import ctypes

            kernel32 = getattr(ctypes, "windll", None)
            if kernel32 is None:
                return False
            k32 = kernel32.kernel32
            process_query_limited = 0x1000
            still_active = 259
            handle = k32.OpenProcess(process_query_limited, False, int(pid))
            if not handle:
                return k32.GetLastError() == 5
            try:
                exit_code = ctypes.c_ulong(0)
                if k32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == still_active
                return False
            finally:
                k32.CloseHandle(handle)
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    @staticmethod
    def kill_pid(pid: int | None) -> None:
        if pid is None or pid <= 1:
            return
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            return
        try:
            os.kill(pid, 9)
        except OSError:
            pass

    @classmethod
    def _exec_wire_sql(cls, sock: socket.socket, sql: str) -> list[bytes]:
        q = sql.encode("utf-8") + b"\x00"
        sock.sendall(b"Q" + struct.pack("!I", len(q) + 4) + q)
        rows: list[bytes] = []
        while True:
            t, pl = _recv_pg_msg(sock)
            if t == b"D":
                rows.append(pl)
            elif t == b"E":
                raise RuntimeError(f"PostgreSQL SQL failed: {_parse_pg_error(pl)}")
            elif t == b"Z":
                return rows

    @classmethod
    def start_via_pg_ctl(cls, binaries_dir: Path, data_dir: Path, log_path: Path) -> int:
        pg_ctl = cls.find_pg_ctl_exe(binaries_dir)
        if pg_ctl is None:
            raise FileNotFoundError(f"Could not find pg_ctl in {binaries_dir / 'bin'}")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        offset = 0
        try:
            if log_path.exists():
                offset = log_path.stat().st_size
        except OSError:
            offset = 0
        env = os.environ.copy()
        cls.configure_library_environment(env, binaries_dir)
        env["LC_ALL"] = "C"
        res = subprocess.run(
            [
                str(pg_ctl.resolve()),
                "-D",
                str(data_dir.resolve()),
                "-l",
                str(log_path.resolve()),
                "-w",
                "-t",
                "30",
                "start",
            ],
            cwd=str(binaries_dir.resolve()),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=40,
            check=False,
        )
        if res.returncode != 0:
            details = f"exit {res.returncode}"
            try:
                if log_path.exists():
                    with log_path.open("rb") as lf:
                        lf.seek(0, os.SEEK_END)
                        end_pos = lf.tell()
                        if end_pos > offset:
                            lf.seek(max(offset, end_pos - 4096))
                            tail = lf.read().decode("utf-8", errors="replace").strip()
                            if tail:
                                details = tail
            except OSError:
                pass
            raise RuntimeError(f"pg_ctl start failed for '{data_dir.name}': {details}")
        if log_path.exists():
            secure_path(log_path, is_dir=False)
        pid = cls.read_postmaster_pid(data_dir)
        if pid is None or not cls.is_pid_alive(pid):
            cls.shutdown(binaries_dir, data_dir)
            raise RuntimeError(f"PostgreSQL started via pg_ctl for '{data_dir.name}', but postmaster PID is missing.")
        return pid

    @classmethod
    def apply_online_bootstrap_sql(
        cls,
        data_dir: Path,
        db_name: str,
        safe_user: str,
        password: str,
        config: DatabaseConfig,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> None:
        if safe_user.lower().startswith("pg_"):
            raise ValueError(
                f"Invalid PostgreSQL username '{safe_user}': role names starting with 'pg_' are reserved."
            )
        q_db = _quote_ident(db_name)
        q_user = _quote_ident(safe_user)
        marker_path = data_dir / _MANAGED_USER_MARKER_NAME
        prev_user = ""
        if not marker_path.is_symlink() and marker_path.is_file():
            try:
                raw_prev = marker_path.read_text(encoding="utf-8").strip()
                if _SAFE_IDENT_RE.fullmatch(raw_prev):
                    prev_user = raw_prev
            except OSError:
                prev_user = ""

        pw_clause = f"PASSWORD E'{escape_pg_sql_estring(password)}'" if password else "PASSWORD NULL"
        role_stmts: list[str] = [
            "SET password_encryption = 'scram-sha-256';",
            f'ALTER ROLE "postgres" WITH LOGIN {pw_clause};',
        ]
        if safe_user.lower() != "postgres":
            esc_user = escape_pg_sql_estring(safe_user)
            role_stmts.append(
                f"DO $$ BEGIN "
                f"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_user}') THEN "
                f"CREATE ROLE {q_user} WITH LOGIN {pw_clause}; "
                f"ELSE ALTER ROLE {q_user} WITH LOGIN {pw_clause}; "
                f"END IF; END $$;"
            )
        if prev_user and prev_user.lower() != "postgres" and prev_user.lower() != safe_user.lower():
            q_prev = _quote_ident(prev_user)
            esc_prev = escape_pg_sql_estring(prev_user)
            role_stmts.append(
                f"DO $$ BEGIN "
                f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_prev}') THEN "
                f"ALTER ROLE {q_prev} WITH NOLOGIN PASSWORD NULL; "
                f"END IF; END $$;"
            )

        sock = cls._open_connection(
            config=config,
            user="postgres",
            database="postgres",
            password="",
            timeout=10.0,
            tls_bundle=tls_bundle,
            override_ca_path=override_ca_path,
            replication=False,
        )
        try:
            cls._exec_wire_sql(sock, "\n".join(role_stmts))
            esc_db = escape_pg_sql_estring(db_name)
            rows = cls._exec_wire_sql(sock, f"SELECT 1 FROM pg_database WHERE datname = '{esc_db}';")
            if not rows:
                cls._exec_wire_sql(sock, f"CREATE DATABASE {q_db} OWNER {q_user};")
            else:
                cls._exec_wire_sql(sock, f"ALTER DATABASE {q_db} OWNER TO {q_user};")

            if prev_user and prev_user.lower() != "postgres" and prev_user.lower() != safe_user.lower():
                q_prev = _quote_ident(prev_user)
                esc_prev = escape_pg_sql_estring(prev_user)
                sock_db = cls._open_connection(
                    config=config,
                    user="postgres",
                    database=db_name,
                    password="",
                    timeout=10.0,
                    tls_bundle=tls_bundle,
                    override_ca_path=override_ca_path,
                    replication=False,
                )
                try:
                    cls._exec_wire_sql(
                        sock_db,
                        f"DO $$ BEGIN "
                        f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_prev}') THEN "
                        f"REASSIGN OWNED BY {q_prev} TO {q_user}; "
                        f"END IF; END $$;",
                    )
                finally:
                    try:
                        sock_db.sendall(b"X" + struct.pack("!I", 4))
                    except Exception:
                        pass
                    sock_db.close()

                cls._exec_wire_sql(
                    sock,
                    f"DO $$ BEGIN "
                    f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{esc_prev}') THEN "
                    f"DROP ROLE {q_prev}; "
                    f"END IF; END $$;",
                )

            if marker_path.is_symlink():
                raise PermissionError(f"Refusing to write symlinked managed-user marker: {marker_path}")
            if os.name != "nt":
                fd = os.open(marker_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as mf:
                    mf.write(f"{safe_user}\n")
            else:
                marker_path.write_text(f"{safe_user}\n", encoding="utf-8")
            secure_path(marker_path, is_dir=False)

            cls.write_pg_hba_conf(data_dir / "pg_hba.conf", config, has_password=bool(password))
            cls._exec_wire_sql(sock, "SELECT pg_reload_conf();")
        finally:
            try:
                sock.sendall(b"X" + struct.pack("!I", 4))
            except Exception:
                pass
            sock.close()

        if password:
            # pg_reload_conf() is asynchronous in PostgreSQL; wait until the postmaster rejects empty trust logins.
            for _ in range(30):
                try:
                    probe = cls._open_connection(
                        config=config,
                        user="postgres",
                        database="postgres",
                        password="",
                        timeout=2.0,
                        tls_bundle=tls_bundle,
                        override_ca_path=override_ca_path,
                        replication=False,
                    )
                    try:
                        probe.sendall(b"X" + struct.pack("!I", 4))
                    except Exception:
                        pass
                    probe.close()
                except Exception:
                    break
                time.sleep(0.05)

    @staticmethod
    def _resolve_connect_host(configured_ip: str | None) -> str:
        ip = (configured_ip or "127.0.0.1").strip()
        if ip.startswith("[") and ip.endswith("]") and len(ip) > 2:
            ip = ip[1:-1].strip()
        if not ip or ip in ("0.0.0.0", "%", "localhost", "127.0.0.1"):
            return "127.0.0.1"
        if ip in ("::", "::1"):
            return "::1"
        return ip

    @classmethod
    def _open_connection(
        cls,
        config: DatabaseConfig,
        user: str,
        database: str | None,
        password: str | None,
        timeout: float,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
        replication: bool = False,
    ) -> socket.socket:
        sock: socket.socket | None = None
        af_unix = getattr(socket, "AF_UNIX", None)
        if not BinaryManager.is_windows() and af_unix is not None:
            try:
                sock_file = cls.resolve_socket_file(config.port)
                if sock_file.exists():
                    us = socket.socket(af_unix, socket.SOCK_STREAM)
                    us.settimeout(timeout)
                    us.connect(str(sock_file))
                    sock = us
            except Exception:
                sock = None

        if sock is None:
            host = cls._resolve_connect_host(config.ip)
            raw_sock = socket.create_connection((host, config.port), timeout=timeout)
            raw_sock.settimeout(timeout)
            if config.ssl:
                try:
                    raw_sock.sendall(struct.pack("!II", 8, _PG_SSL_REQUEST_CODE))
                    reply = _recv_exact(raw_sock, 1)
                    if reply != b"S":
                        raise RuntimeError("PostgreSQL server refused TLS upgrade")
                    has_custom_tls = bool(config.ssl_ca.strip() or config.ssl_cert.strip() or config.ssl_key.strip())
                    ca_path: Path | None = override_ca_path
                    if ca_path is None and tls_bundle is not None:
                        ca_path = tls_bundle.ca_path
                    if ca_path is None and config.ssl_ca.strip():
                        ca_path = Path(config.ssl_ca).resolve()
                    if ca_path is None and tls_bundle is None and not has_custom_tls:
                        managed_ca = Path("certs") / "ca.pem"
                        if managed_ca.is_file() and not managed_ca.is_symlink():
                            ca_path = managed_ca.resolve()
                    ca_file = str(ca_path) if ca_path is not None else None
                    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
                    if hasattr(ssl, "VERIFY_X509_STRICT"):
                        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    if "tlsv1.2" not in (config.tls_version or "").lower():
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_REQUIRED
                    client_cert: Path | None = None
                    client_key: Path | None = None
                    if tls_bundle is not None and tls_bundle.client_cert_path and tls_bundle.client_key_path:
                        client_cert = tls_bundle.client_cert_path
                        client_key = tls_bundle.client_key_path
                    elif (
                        config.require_x509
                        and tls_bundle is not None
                        and tls_bundle.custom_certs
                        and tls_bundle.server_cert_path.is_file()
                        and tls_bundle.server_key_path.is_file()
                    ):
                        client_cert = tls_bundle.server_cert_path
                        client_key = tls_bundle.server_key_path
                    elif config.require_x509 and tls_bundle is None and not has_custom_tls:
                        if database and _SAFE_IDENT_RE.fullmatch(database):
                            per_db_dir = Path("databases") / database / "certs"
                            pc, pk = per_db_dir / "client-cert.pem", per_db_dir / "client-key.pem"
                            if pc.is_file() and pk.is_file() and not pc.is_symlink() and not pk.is_symlink():
                                client_cert, client_key = pc.resolve(), pk.resolve()
                        if client_cert is None:
                            shared_dir = Path("certs") / "client"
                            sc, sk = shared_dir / "client-cert.pem", shared_dir / "client-key.pem"
                            if sc.is_file() and sk.is_file() and not sc.is_symlink() and not sk.is_symlink():
                                client_cert, client_key = sc.resolve(), sk.resolve()
                    if client_cert is not None and client_key is not None:
                        if client_cert.is_file() and client_key.is_file():
                            ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
                    sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                    sock.settimeout(timeout)
                except Exception:
                    raw_sock.close()
                    raise
            else:
                sock = raw_sock

        try:
            params: dict[str, str] = {"user": user}
            if database:
                params["database"] = database
            if replication:
                params["replication"] = "true"
            _send_pg_startup(sock, params)

            while True:
                t, pl = _recv_pg_msg(sock)
                if t == b"R":
                    auth_code = struct.unpack("!I", pl[:4])[0]
                    if auth_code == 0:
                        continue
                    if auth_code == 10:
                        _pg_scram_sha256_auth(sock, password or "", pl[4:])
                    elif auth_code == 12:
                        continue
                    else:
                        raise RuntimeError(f"Unsupported PostgreSQL auth code: {auth_code}")
                elif t == b"E":
                    raise RuntimeError(f"PostgreSQL startup failed: {_parse_pg_error(pl)}")
                elif t == b"Z":
                    return sock
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
            raise

    @classmethod
    def ping(
        cls,
        db_name: str,
        config: DatabaseConfig,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> bool:
        try:
            sock = cls._open_connection(
                config=config,
                user="postgres",
                database="postgres",
                password=config.password,
                timeout=3.0,
                tls_bundle=tls_bundle,
                override_ca_path=override_ca_path,
                replication=False,
            )
            try:
                q = b"SELECT 1;\x00"
                sock.sendall(b"Q" + struct.pack("!I", len(q) + 4) + q)
                while True:
                    t, pl = _recv_pg_msg(sock)
                    if t == b"E":
                        LogManager.debug(f"PostgreSQL ping error for '{db_name}': {_parse_pg_error(pl)}")
                        return False
                    if t == b"Z":
                        return True
            finally:
                try:
                    sock.sendall(b"X" + struct.pack("!I", 4))
                except Exception:
                    pass
                sock.close()
        except Exception as e:
            LogManager.debug(f"PostgreSQL ping failed for '{db_name}': {e}")
            return False

    @classmethod
    def shutdown(cls, binaries_dir: Path, data_dir: Path) -> bool:
        pg_ctl = cls.find_pg_ctl_exe(binaries_dir)
        if pg_ctl is None:
            return False
        try:
            env = os.environ.copy()
            cls.configure_library_environment(env, binaries_dir)
            res = subprocess.run(
                [
                    str(pg_ctl.resolve()),
                    "-D",
                    str(data_dir.resolve()),
                    "-m",
                    "fast",
                    "-w",
                    "-t",
                    "15",
                    "stop",
                ],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=20,
                check=False,
            )
            return res.returncode == 0
        except Exception as e:
            LogManager.debug(f"PostgreSQL pg_ctl stop failed for '{data_dir.name}': {e}")
            return False

    @classmethod
    def create_backup_snapshot(
        cls,
        db_name: str,
        config: DatabaseConfig,
        binaries_dir: Path,
        dest_file: Path,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> str:
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        pg_dump = cls.find_pg_dump_exe(binaries_dir)
        if pg_dump is not None:
            env = os.environ.copy()
            cls.configure_library_environment(env, binaries_dir)
            using_socket = not BinaryManager.is_windows() and cls.resolve_socket_file(config.port).exists()
            if not using_socket and config.password:
                env["PGPASSWORD"] = config.password
            if using_socket:
                host_arg = str(cls.resolve_socket_dir())
            else:
                host_arg = cls._resolve_connect_host(config.ip)
                if config.ssl:
                    env["PGSSLMODE"] = "verify-ca"
                    ca = override_ca_path or (tls_bundle.ca_path if tls_bundle else None)
                    if ca is not None:
                        env["PGSSLROOTCERT"] = str(ca.resolve())
                    if (
                        tls_bundle
                        and tls_bundle.client_cert_path
                        and tls_bundle.client_key_path
                        and tls_bundle.client_cert_path.is_file()
                        and tls_bundle.client_key_path.is_file()
                    ):
                        env["PGSSLCERT"] = str(tls_bundle.client_cert_path.resolve())
                        env["PGSSLKEY"] = str(tls_bundle.client_key_path.resolve())
            with open(dest_file, "wb") as out_f:
                res = subprocess.run(
                    [
                        str(pg_dump.resolve()),
                        "-h",
                        host_arg,
                        "-p",
                        str(config.port),
                        "-U",
                        "postgres",
                        "--no-password",
                        "-d",
                        db_name,
                    ],
                    env=env,
                    stdout=out_f,
                    stderr=subprocess.PIPE,
                    timeout=300,
                    check=False,
                )
            if res.returncode != 0:
                err_txt = (res.stderr or b"").decode("utf-8", errors="replace").strip()
                dest_file.unlink(missing_ok=True)
                raise RuntimeError(f"pg_dump failed (exit {res.returncode}): {err_txt}")
            secure_path(dest_file, is_dir=False)
            return "logical"

        # Portable bundle fallback: stream native PostgreSQL BASE_BACKUP into a tar file in O(1) memory
        caps = cls.detect_capabilities(binaries_dir)
        sql = (
            "BASE_BACKUP (LABEL 'dbc', CHECKPOINT 'fast', WAL true, MANIFEST 'no')"
            if caps.major_version >= 15
            else "BASE_BACKUP LABEL 'dbc' FAST WAL"
        )
        sock = cls._open_connection(
            config=config,
            user="postgres",
            database=None,
            password=config.password,
            timeout=300.0,
            tls_bundle=tls_bundle,
            override_ca_path=override_ca_path,
            replication=True,
        )
        try:
            q = sql.encode("utf-8") + b"\x00"
            sock.sendall(b"Q" + struct.pack("!I", len(q) + 4) + q)
            with open(dest_file, "wb") as tar_f:
                in_legacy_tar = False
                while True:
                    t, pl = _recv_pg_msg(sock)
                    if t == b"d":
                        if caps.major_version >= 15:
                            if pl and pl[0:1] == b"d":
                                tar_f.write(pl[1:])
                        elif in_legacy_tar:
                            tar_f.write(pl)
                    elif t == b"H":
                        in_legacy_tar = True
                    elif t == b"c":
                        in_legacy_tar = False
                    elif t == b"E":
                        raise RuntimeError(f"PostgreSQL BASE_BACKUP failed: {_parse_pg_error(pl)}")
                    elif t == b"Z":
                        break
            secure_path(dest_file, is_dir=False)
            return "base"
        except Exception:
            dest_file.unlink(missing_ok=True)
            raise
        finally:
            try:
                sock.sendall(b"X" + struct.pack("!I", 4))
            except Exception:
                pass
            sock.close()
