import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

from dbc.config.manager import DatabaseConfig
from dbc.core.binary_manager import BinaryManager
from dbc.core.log_manager import LogManager
from dbc.core.security import resolve_unix_socket_path, secure_path
from dbc.core.tls_manager import TlsBundle

EMBEDDED_REDIS_VERSION = "1.4.4"
EMBEDDED_REDIS_GROUP_PATH = f"com/github/codemonstur/embedded-redis/{EMBEDDED_REDIS_VERSION}"
EMBEDDED_REDIS_JAR_NAME = f"embedded-redis-{EMBEDDED_REDIS_VERSION}.jar"
EMBEDDED_REDIS_SHA256 = "b56845f0a81aa0b6a0c32a309e69081ee7bdeadba9efff6374b0fe9af230db63"
EMBEDDED_REDIS_URL = f"https://repo1.maven.org/maven2/{EMBEDDED_REDIS_GROUP_PATH}/{EMBEDDED_REDIS_JAR_NAME}"

_VERSION_RE = re.compile(r"\bv=(\d+)\.")
_SAFE_ACL_USER_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")


@dataclass(frozen=True)
class ServerCapabilities:
    ok: bool
    major_version: int
    supports_tls: bool


def escape_redis_conf_string(value: str) -> str:
    out: list[str] = []
    for ch in value:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\a":
            out.append("\\a")
        elif code < 0x20 or code == 0x7F:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _encode_resp_command(*parts: str) -> bytes:
    chunks = [f"*{len(parts)}\r\n".encode("ascii")]
    for part in parts:
        raw = part.encode("utf-8")
        chunks.append(f"${len(raw)}\r\n".encode("ascii"))
        chunks.append(raw)
        chunks.append(b"\r\n")
    return b"".join(chunks)


class _RespReader:
    def __init__(self, sock: socket.socket):
        self._sock = sock
        self._buf = bytearray()

    def _read_exact(self, count: int) -> bytes:
        while len(self._buf) < count:
            chunk = self._sock.recv(max(4096, count - len(self._buf)))
            if not chunk:
                raise EOFError("Unexpected EOF from Redis/Valkey server")
            self._buf.extend(chunk)
        out = bytes(self._buf[:count])
        del self._buf[:count]
        return out

    def _read_line(self) -> bytes:
        while True:
            idx = self._buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self._buf[:idx])
                del self._buf[: idx + 2]
                return line
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("Unexpected EOF from Redis/Valkey server")
            self._buf.extend(chunk)

    def read_value(self) -> tuple[str, str | int | None]:
        line = self._read_line()
        if not line:
            raise ValueError("Empty RESP reply line")
        prefix = chr(line[0])
        payload = line[1:].decode("utf-8", errors="replace")
        if prefix in ("+", "-"):
            return (prefix, payload)
        if prefix == ":":
            return (":", int(payload))
        if prefix == "$":
            length = int(payload)
            if length < 0:
                return ("$", None)
            data = self._read_exact(length)
            crlf = self._read_exact(2)
            if crlf != b"\r\n":
                raise ValueError("Malformed RESP bulk string terminator")
            return ("$", data.decode("utf-8", errors="replace"))
        if prefix == "*":
            count = int(payload)
            if count < 0:
                return ("*", None)
            for _ in range(count):
                self.read_value()
            return ("*", f"array({count})")
        raise ValueError(f"Unsupported RESP prefix: {prefix!r}")


class RedisEngine:
    @staticmethod
    def configure_library_environment(env: dict[str, str], binaries_dir: Path | None) -> None:
        lib_paths: list[str] = []
        if binaries_dir is not None:
            for sub in ("libs", "lib"):
                d = binaries_dir / sub
                if d.is_dir():
                    lib_paths.append(str(d.resolve()))
        if BinaryManager.is_mac():
            for mac_dir in (
                "/opt/homebrew/opt/openssl@3/lib",
                "/usr/local/opt/openssl@3/lib",
                "/opt/local/lib",
            ):
                if Path(mac_dir).is_dir():
                    lib_paths.append(mac_dir)
        if not lib_paths:
            return
        var_name = (
            "PATH"
            if BinaryManager.is_windows()
            else ("DYLD_FALLBACK_LIBRARY_PATH" if BinaryManager.is_mac() else "LD_LIBRARY_PATH")
        )
        combined = os.pathsep.join(lib_paths)
        existing = env.get(var_name, "")
        if existing:
            combined = combined + os.pathsep + existing
        env[var_name] = combined

    @staticmethod
    def _platform_entry_candidates() -> list[str]:
        if BinaryManager.is_windows():
            arches = {
                os.environ.get("PROCESSOR_ARCHITEW6432", "").strip().lower(),
                os.environ.get("PROCESSOR_ARCHITECTURE", "").strip().lower(),
                platform.machine().strip().lower(),
            }
            if any(a in ("amd64", "x86_64", "x64", "arm64", "aarch64") or a.startswith("armv8") for a in arches):
                return ["redis-server-5.0.14.1-windows-amd64.exe"]
            return []
        arch = platform.machine().strip().lower()
        if BinaryManager.is_mac():
            if arch in ("arm64", "aarch64") or arch.startswith("armv8"):
                return [
                    "redis-server-6.2.6-v5-darwin-arm64",
                    "redis-server-6.2.6-v5-darwin-amd64",
                ]
            if arch in ("x86_64", "amd64", "x64"):
                return ["redis-server-6.2.6-v5-darwin-amd64"]
            return []
        if BinaryManager.is_linux():
            if arch in ("x86_64", "amd64", "x64"):
                return ["redis-server-6.2.6-v5-linux-amd64"]
            if arch in ("arm64", "aarch64") or arch.startswith("armv8"):
                return ["redis-server-6.2.7-linux-arm64"]
            if arch in ("i386", "i486", "i586", "i686", "x86"):
                return ["redis-server-6.2.7-linux-386"]
        return []

    @staticmethod
    def resolve_binaries_dir(preferred_dir: Path | None = None) -> Path:
        if preferred_dir is None:
            preferred_dir = Path("redis_binaries")
        if BinaryManager.can_execute_in_directory(preferred_dir):
            return preferred_dir
        fallback_dir = Path.home() / ".dbc" / "redis_binaries"
        print(
            f"\n[RedisEngine] NOTICE: Directory '{preferred_dir.resolve()}' "
            "does not permit binary execution."
        )
        print(f"[RedisEngine] Relocating Redis/Valkey binaries to: {fallback_dir.resolve()}\n")
        fallback_dir.mkdir(parents=True, exist_ok=True)
        return fallback_dir

    @staticmethod
    def find_server_exe(binaries_dir: Path | None, preferred_engine: str = "redis") -> Path | None:
        if binaries_dir is None or not binaries_dir.is_dir():
            return None
        bin_dir = binaries_dir / "bin"
        if not bin_dir.is_dir():
            return None
        ext = ".exe" if BinaryManager.is_windows() else ""
        if preferred_engine.strip().lower() == "valkey":
            order = (f"valkey-server{ext}", f"redis-server{ext}")
        else:
            order = (f"redis-server{ext}", f"valkey-server{ext}")
        for name in order:
            candidate = bin_dir / name
            if candidate.is_file() and (BinaryManager.is_windows() or os.access(candidate, os.X_OK)):
                return candidate
        return None

    @classmethod
    def detect_server_capabilities(
        cls,
        server_exe: Path | None,
        binaries_dir: Path | None = None,
    ) -> ServerCapabilities:
        if server_exe is None or not server_exe.is_file():
            return ServerCapabilities(False, 0, False)
        eff_bin_dir = binaries_dir
        if eff_bin_dir is None and server_exe.parent.name == "bin":
            eff_bin_dir = server_exe.parent.parent
        env = os.environ.copy()
        cls.configure_library_environment(env, eff_bin_dir)

        try:
            res = subprocess.run(
                [str(server_exe.resolve()), "--version"],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if res.returncode != 0:
                return ServerCapabilities(False, 0, False)
            out = f"{res.stdout or ''}\n{res.stderr or ''}"
            match = _VERSION_RE.search(out)
            major = int(match.group(1)) if match else 6
        except Exception:
            return ServerCapabilities(False, 0, False)

        supports_tls = False
        if major >= 6:
            try:
                probe = subprocess.run(
                    [str(server_exe.resolve()), "--tls-port", "0", "--dbc-probe-stop"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                probe_lower = f"{probe.stdout or ''}\n{probe.stderr or ''}".lower()
                supports_tls = ("dbc-probe-stop" in probe_lower) and ("tls is not supported" not in probe_lower)
            except Exception:
                supports_tls = False
        return ServerCapabilities(True, major, supports_tls)

    @classmethod
    def _prune_invalid_binaries(cls, binaries_dir: Path | None) -> None:
        if binaries_dir is None or not binaries_dir.is_dir():
            return
        if binaries_dir.name.lower() == "databases":
            return
        bin_dir = binaries_dir / "bin"
        if not bin_dir.is_dir():
            return
        ext = ".exe" if BinaryManager.is_windows() else ""
        for name in (f"valkey-server{ext}", f"redis-server{ext}"):
            candidate = bin_dir / name
            if candidate.exists() or candidate.is_symlink():
                caps = cls.detect_server_capabilities(candidate, binaries_dir)
                if not caps.ok:
                    try:
                        candidate.unlink()
                    except OSError:
                        pass

    @classmethod
    def _validate_binaries(cls, binaries_dir: Path | None, require_tls: bool = False) -> bool:
        server_exe = cls.find_server_exe(binaries_dir)
        if server_exe is None:
            return False
        caps = cls.detect_server_capabilities(server_exe, binaries_dir)
        if not caps.ok:
            return False
        if require_tls and not caps.supports_tls:
            return False
        return True

    @classmethod
    def ensure_binaries(
        cls,
        binaries_dir: Path,
        require_tls: bool = False,
        preferred_engine: str = "redis",
    ) -> bool:
        cls._prune_invalid_binaries(binaries_dir)
        existing = cls.find_server_exe(binaries_dir, preferred_engine)
        if existing is not None:
            caps = cls.detect_server_capabilities(existing, binaries_dir)
            if caps.ok and (not require_tls or caps.supports_tls):
                return True

        print("[RedisEngine] Checking for system-installed Valkey/Redis server...")
        if cls.link_system_redis(binaries_dir, require_tls=require_tls):
            print("[RedisEngine] Successfully linked native Valkey/Redis engine from system!")
            return True

        if cls._try_install_system_redis(binaries_dir, require_tls=require_tls):
            print("[RedisEngine] Successfully installed and linked Valkey/Redis engine!")
            return True

        if require_tls and BinaryManager.is_windows():
            print(
                "[RedisEngine] TLS is enabled for this Redis/Valkey database, but the portable Windows "
                "Redis 5.0 binary is built without TLS support.",
                file=sys.stderr,
            )
            print(
                "[RedisEngine] Please install a TLS-capable Valkey or Redis 6+ binary on Windows "
                "or set ssl = false.",
                file=sys.stderr,
            )
            return False

        fallback_dir = Path.home() / ".dbc" / "redis_binaries"
        if binaries_dir.resolve() != fallback_dir.resolve() and cls._validate_binaries(
            fallback_dir, require_tls=require_tls
        ):
            src_exe = cls.find_server_exe(fallback_dir, preferred_engine)
            if src_exe is not None:
                dest_dir = binaries_dir / "bin"
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest_exe = dest_dir / src_exe.name
                tmp_fd, tmp_name = tempfile.mkstemp(prefix=".redis_tmp_", dir=str(dest_dir))
                os.close(tmp_fd)
                tmp_path = Path(tmp_name)
                try:
                    shutil.copy2(src_exe, tmp_path)
                    if not BinaryManager.is_windows() and not tmp_path.is_symlink():
                        os.chmod(tmp_path, 0o700)
                    dest_exe.unlink(missing_ok=True)
                    os.replace(tmp_path, dest_exe)
                finally:
                    tmp_path.unlink(missing_ok=True)
                if cls._validate_binaries(binaries_dir, require_tls=require_tls):
                    return True

        if cls._download_portable_redis(binaries_dir, require_tls=require_tls):
            return cls._validate_binaries(binaries_dir, require_tls=require_tls)

        if require_tls:
            print(
                "[RedisEngine] TLS is enabled for this Redis/Valkey database, but no TLS-capable "
                "valkey-server/redis-server was found.",
                file=sys.stderr,
            )
            print(
                "[RedisEngine] Install Valkey or Redis with TLS support "
                "(e.g., valkey-server / redis-server) or set ssl = false.",
                file=sys.stderr,
            )
        else:
            print(
                "[RedisEngine] Redis/Valkey server binary was not found and could not be prepared.",
                file=sys.stderr,
            )
        return False

    @classmethod
    def _get_search_paths(cls) -> list[str]:
        if BinaryManager.is_windows():
            paths: list[str] = []
            for env_var in ("ProgramFiles", "ProgramFiles(x86)"):
                base = os.environ.get(env_var)
                if base and Path(base).is_dir():
                    for sub in ("Valkey", "Redis"):
                        d = Path(base) / sub
                        if d.is_dir():
                            paths.append(str(d))
                            if (d / "bin").is_dir():
                                paths.append(str(d / "bin"))
            home = Path.home()
            for extra in (
                home / "scoop" / "apps" / "valkey" / "current",
                home / "scoop" / "apps" / "redis" / "current",
                Path("C:/ProgramData/chocolatey/bin"),
            ):
                if extra.is_dir():
                    paths.append(str(extra))
            return paths
        return [
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
        ]

    @classmethod
    def link_system_redis(cls, binaries_dir: Path, require_tls: bool = False) -> bool:
        ext = ".exe" if BinaryManager.is_windows() else ""
        search_paths = cls._get_search_paths()
        bin_dir = binaries_dir / "bin"
        linked_valid = False

        for server_name in (f"valkey-server{ext}", f"redis-server{ext}"):
            found = cls._find_exe(server_name, search_paths)
            if found is None:
                continue
            caps = cls.detect_server_capabilities(found)
            if not caps.ok:
                continue
            if require_tls and not caps.supports_tls:
                continue
            bin_dir.mkdir(parents=True, exist_ok=True)
            cls._safe_link_or_copy(found, bin_dir / server_name)
            linked_valid = True

        for cli_name in (f"valkey-cli{ext}", f"redis-cli{ext}"):
            found = cls._find_exe(cli_name, search_paths)
            if found is not None:
                bin_dir.mkdir(parents=True, exist_ok=True)
                cls._safe_link_or_copy(found, bin_dir / cli_name)

        return linked_valid

    @classmethod
    def _try_install_system_redis(cls, binaries_dir: Path, require_tls: bool = False) -> bool:
        auto_val = (
            os.environ.get("DBC_AUTO_INSTALL_REDIS")
            or os.environ.get("DBC_AUTO_INSTALL_MARIADB")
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
                for pkg in ("valkey", "redis"):
                    try:
                        print(f"[RedisEngine] Installing {pkg} via Homebrew...")
                        subprocess.run([brew, "install", pkg], timeout=300, check=False)
                        if cls.link_system_redis(binaries_dir, require_tls=require_tls):
                            return True
                    except Exception:
                        pass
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
                for pkg in ("valkey", "redis-server"):
                    subprocess.run([*prefix, "apt-get", "install", "-y", "-qq", pkg], timeout=300, check=False)
                    if cls.link_system_redis(binaries_dir, require_tls=require_tls):
                        return True
            elif shutil.which("dnf"):
                for pkg in ("valkey", "redis"):
                    subprocess.run([*prefix, "dnf", "install", "-y", pkg], timeout=300, check=False)
                    if cls.link_system_redis(binaries_dir, require_tls=require_tls):
                        return True
            elif shutil.which("yum"):
                for pkg in ("valkey", "redis"):
                    subprocess.run([*prefix, "yum", "install", "-y", pkg], timeout=300, check=False)
                    if cls.link_system_redis(binaries_dir, require_tls=require_tls):
                        return True
            elif shutil.which("apk"):
                for pkg in ("valkey", "redis"):
                    subprocess.run([*prefix, "apk", "add", "--no-cache", pkg], timeout=300, check=False)
                    if cls.link_system_redis(binaries_dir, require_tls=require_tls):
                        return True
            elif shutil.which("pacman"):
                for pkg in ("valkey", "redis"):
                    subprocess.run([*prefix, "pacman", "-S", "--noconfirm", pkg], timeout=300, check=False)
                    if cls.link_system_redis(binaries_dir, require_tls=require_tls):
                        return True
        except Exception:
            pass
        return False

    @classmethod
    def _download_portable_redis(cls, binaries_dir: Path, require_tls: bool = False) -> bool:
        candidates = cls._platform_entry_candidates()
        if not candidates:
            return False

        m2_jar = (
            Path.home()
            / ".m2"
            / "repository"
            / "com"
            / "github"
            / "codemonstur"
            / "embedded-redis"
            / EMBEDDED_REDIS_VERSION
            / EMBEDDED_REDIS_JAR_NAME
        )

        tmp_path: Path | None = None
        try:
            print("[RedisEngine] Preparing portable Redis engine...")
            if m2_jar.is_file() and BinaryManager._verify_sha256(m2_jar, EMBEDDED_REDIS_SHA256):
                jar_path = m2_jar
            else:
                print(f"[RedisEngine] Downloading portable Redis bundle ({EMBEDDED_REDIS_VERSION})...")
                fd, tmp_str = tempfile.mkstemp(prefix="dbc_redis_", suffix=".jar")
                os.close(fd)
                tmp_path = Path(tmp_str)
                req = urllib.request.Request(EMBEDDED_REDIS_URL, headers={"User-Agent": "DBC-RedisEngine"})
                with urllib.request.urlopen(req, timeout=120) as resp, open(tmp_path, "wb") as out:
                    shutil.copyfileobj(resp, out)
                if not BinaryManager._verify_sha256(tmp_path, EMBEDDED_REDIS_SHA256):
                    tmp_path.unlink(missing_ok=True)
                    raise RuntimeError("SHA-256 checksum mismatch for downloaded embedded-redis jar")
                jar_path = tmp_path

            bin_dir = binaries_dir / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)
            ext = ".exe" if BinaryManager.is_windows() else ""
            dest_exe = bin_dir / f"redis-server{ext}"

            with zipfile.ZipFile(jar_path, "r") as zf:
                names = set(zf.namelist())
                for entry_name in candidates:
                    if entry_name not in names:
                        continue
                    ex_fd, ex_tmp_str = tempfile.mkstemp(prefix=".redis_extract_", dir=str(bin_dir))
                    os.close(ex_fd)
                    ex_tmp = Path(ex_tmp_str)
                    try:
                        with zf.open(entry_name) as src_f, open(ex_tmp, "wb") as dst_f:
                            shutil.copyfileobj(src_f, dst_f)
                        if not BinaryManager.is_windows() and not ex_tmp.is_symlink():
                            os.chmod(ex_tmp, 0o700)
                        if dest_exe.exists() or dest_exe.is_symlink():
                            dest_exe.unlink()
                        os.replace(ex_tmp, dest_exe)
                    finally:
                        ex_tmp.unlink(missing_ok=True)

                    if cls._validate_binaries(binaries_dir, require_tls=require_tls):
                        cls._cache_portable_binary(binaries_dir, dest_exe)
                        return True
                    try:
                        dest_exe.unlink(missing_ok=True)
                    except OSError:
                        pass

            if BinaryManager.is_mac():
                print(
                    "[RedisEngine] Hint: On macOS, install Valkey/Redis or OpenSSL 3 "
                    "(e.g. 'brew install valkey' or 'brew install openssl@3').",
                    file=sys.stderr,
                )
            elif BinaryManager.is_linux():
                print(
                    "[RedisEngine] Hint: On Linux, the portable Redis 6.2 x86_64 binary requires "
                    "OpenSSL 3 (libssl.so.3/libcrypto.so.3) or install 'valkey'/'redis-server'.",
                    file=sys.stderr,
                )
            return False
        except Exception as e:
            print(f"[RedisEngine] Warning: failed to prepare portable Redis binary: {e}", file=sys.stderr)
            return False
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    @classmethod
    def _cache_portable_binary(cls, binaries_dir: Path, src_exe: Path) -> None:
        cache_root = Path.home() / ".dbc" / "redis_binaries"
        try:
            if cache_root.is_symlink() or binaries_dir.resolve() == cache_root.resolve():
                return
            cache_bin = cache_root / "bin"
            cache_bin.mkdir(parents=True, exist_ok=True)
            secure_path(cache_root, is_dir=True)
            secure_path(cache_bin, is_dir=True)
            tmp_fd, tmp_str = tempfile.mkstemp(prefix=".redis_cache_", dir=str(cache_bin))
            os.close(tmp_fd)
            tmp_path = Path(tmp_str)
            try:
                shutil.copy2(src_exe, tmp_path)
                if not BinaryManager.is_windows() and not tmp_path.is_symlink():
                    os.chmod(tmp_path, 0o700)
                os.replace(tmp_path, cache_bin / src_exe.name)
            finally:
                tmp_path.unlink(missing_ok=True)
        except Exception:
            pass

    @staticmethod
    def _find_exe(name: str, search_paths: list[str]) -> Path | None:
        for p in search_paths:
            candidate = Path(p) / name
            if candidate.is_file() and (BinaryManager.is_windows() or os.access(candidate, os.X_OK)):
                return candidate
        found = shutil.which(name)
        return Path(found) if found else None

    @staticmethod
    def _safe_link_or_copy(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        if BinaryManager.is_windows():
            shutil.copy2(src, dst)
            return
        try:
            dst.symlink_to(src)
        except Exception:
            shutil.copy2(src, dst)
            if not dst.is_symlink():
                os.chmod(dst, 0o700)

    @staticmethod
    def _norm_conf_path(path: Path) -> str:
        resolved = str(path.resolve())
        return resolved.replace("\\", "/") if BinaryManager.is_windows() else resolved

    @classmethod
    def _build_base_conf_lines(
        cls,
        data_dir: Path,
        config: DatabaseConfig,
        socket_path: Path | None,
        tls_bundle: TlsBundle | None,
        allow_unprotected_wildcard: bool = False,
    ) -> list[str]:
        bind_ip = (config.ip or "127.0.0.1").strip()
        if bind_ip.startswith("[") and bind_ip.endswith("]") and len(bind_ip) > 2:
            bind_ip = bind_ip[1:-1].strip()
        protected_mode = "no" if (bind_ip == "%" and allow_unprotected_wildcard) else "yes"
        lines: list[str] = [
            "daemonize no",
            f"protected-mode {protected_mode}",
        ]
        if bind_ip and bind_ip != "%":
            lines.append(f'bind "{escape_redis_conf_string(bind_ip)}"')

        if config.ssl and tls_bundle is not None:
            tls_protocols = " ".join(p.strip() for p in tls_bundle.tls_version.split(",") if p.strip())
            lines.append("port 0")
            lines.append(f"tls-port {config.port}")
            lines.append(f'tls-ca-cert-file "{escape_redis_conf_string(cls._norm_conf_path(tls_bundle.ca_path))}"')
            lines.append(
                f'tls-cert-file "{escape_redis_conf_string(cls._norm_conf_path(tls_bundle.server_cert_path))}"'
            )
            lines.append(f'tls-key-file "{escape_redis_conf_string(cls._norm_conf_path(tls_bundle.server_key_path))}"')
            if tls_protocols:
                lines.append(f'tls-protocols "{escape_redis_conf_string(tls_protocols)}"')
            lines.append(f"tls-auth-clients {'yes' if config.require_x509 else 'no'}")
        else:
            lines.append(f"port {config.port}")

        if not BinaryManager.is_windows() and socket_path is not None:
            lines.append(f'unixsocket "{escape_redis_conf_string(str(socket_path.resolve()))}"')
            lines.append("unixsocketperm 700")

        pid_file = data_dir / "redis.pid"
        lines.extend(
            [
                f'dir "{escape_redis_conf_string(cls._norm_conf_path(data_dir))}"',
                'dbfilename "dump.rdb"',
                f'pidfile "{escape_redis_conf_string(cls._norm_conf_path(pid_file))}"',
                "save 3600 1",
                "save 300 100",
                "save 60 10000",
                "rdbcompression yes",
                "rdbchecksum yes",
            ]
        )
        return lines

    @classmethod
    def write_redis_conf(
        cls,
        conf_path: Path,
        data_dir: Path,
        config: DatabaseConfig,
        socket_path: Path | None,
        tls_bundle: TlsBundle | None,
        major_version: int = 6,
    ) -> None:
        lines = cls._build_base_conf_lines(
            data_dir=data_dir,
            config=config,
            socket_path=socket_path,
            tls_bundle=tls_bundle,
            allow_unprotected_wildcard=False,
        )
        lines.append("# Authentication credentials are supplied in-memory by Database Creator")
        if major_version >= 6 and not BinaryManager.is_windows():
            lines.append("user default off resetpass")

        content = "\n".join(lines) + "\n"
        conf_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            fd = os.open(conf_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        else:
            conf_path.write_text(content, encoding="utf-8")
        secure_path(conf_path, is_dir=False)

    @classmethod
    def build_runtime_conf_bytes(
        cls,
        data_dir: Path,
        config: DatabaseConfig,
        socket_path: Path | None,
        tls_bundle: TlsBundle | None,
        major_version: int = 6,
    ) -> bytes:
        username = (config.username or "default").strip() or "default"
        password = config.password or ""
        is_default_user = username.lower() == "default"
        lines = cls._build_base_conf_lines(
            data_dir=data_dir,
            config=config,
            socket_path=socket_path,
            tls_bundle=tls_bundle,
            allow_unprotected_wildcard=not bool(password),
        )

        if major_version >= 6:
            if not is_default_user and not _SAFE_ACL_USER_RE.fullmatch(username):
                raise ValueError(f"Invalid Redis/Valkey ACL username: '{username}'")
            auth_clause = f'">{escape_redis_conf_string(password)}"' if password else "nopass"
            if is_default_user:
                lines.append(f"user default on resetpass {auth_clause} ~* +@all")
            else:
                lines.append("user default off resetpass")
                lines.append(f"user {username} on resetpass {auth_clause} ~* +@all")
        else:
            if not is_default_user:
                print(
                    f"[RedisEngine] WARNING: Redis {major_version}.x does not support ACL users; "
                    f"falling back to single 'requirepass' password (username '{username}' ignored).",
                    file=sys.stderr,
                )
            if password:
                lines.append(f'requirepass "{escape_redis_conf_string(password)}"')

        return ("\n".join(lines) + "\n").encode("utf-8")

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
        db_name: str,
        config: DatabaseConfig,
        timeout: float,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> socket.socket:
        af_unix = getattr(socket, "AF_UNIX", None)
        if os.name != "nt" and af_unix is not None and db_name:
            try:
                sock_path = resolve_unix_socket_path(config.port, db_name)
                if sock_path.exists():
                    us = socket.socket(af_unix, socket.SOCK_STREAM)
                    us.settimeout(timeout)
                    us.connect(str(sock_path))
                    return us
            except Exception:
                pass

        host = cls._resolve_connect_host(config.ip)
        raw_sock = socket.create_connection((host, config.port), timeout=timeout)
        raw_sock.settimeout(timeout)
        if not config.ssl:
            return raw_sock

        try:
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
                shared_dir = Path("certs") / "client"
                sc, sk = shared_dir / "client-cert.pem", shared_dir / "client-key.pem"
                if sc.is_file() and sk.is_file() and not sc.is_symlink() and not sk.is_symlink():
                    client_cert, client_key = sc.resolve(), sk.resolve()
            if client_cert is not None and client_key is not None:
                if client_cert.is_file() and client_key.is_file():
                    ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            tls_sock.settimeout(timeout)
            return tls_sock
        except Exception:
            raw_sock.close()
            raise

    @staticmethod
    def _authenticate(sock: socket.socket, reader: _RespReader, config: DatabaseConfig) -> None:
        username = (config.username or "default").strip() or "default"
        password = config.password or ""
        is_default_user = username.lower() == "default"
        if not is_default_user:
            sock.sendall(_encode_resp_command("AUTH", username, password))
            kind, val = reader.read_value()
            if kind == "-" and isinstance(val, str) and "wrong number of arguments" in val.lower() and password:
                sock.sendall(_encode_resp_command("AUTH", password))
                kind, val = reader.read_value()
            if kind == "-":
                raise RuntimeError(f"Redis/Valkey AUTH failed: {val}")
        elif password:
            sock.sendall(_encode_resp_command("AUTH", password))
            kind, val = reader.read_value()
            if kind == "-":
                raise RuntimeError(f"Redis/Valkey AUTH failed: {val}")

    @classmethod
    def apply_runtime_auth(
        cls,
        db_name: str,
        config: DatabaseConfig,
        major_version: int,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> None:
        username = (config.username or "default").strip() or "default"
        password = config.password or ""
        is_default_user = username.lower() == "default"
        raw_ip = (config.ip or "127.0.0.1").strip()
        if raw_ip.startswith("[") and raw_ip.endswith("]") and len(raw_ip) > 2:
            raw_ip = raw_ip[1:-1].strip()
        is_loopback = raw_ip.lower() in ("", "localhost", "127.0.0.1", "::1") or raw_ip.startswith("127.")

        if major_version >= 6 and not is_default_user and not _SAFE_ACL_USER_RE.fullmatch(username):
            raise ValueError(f"Invalid Redis/Valkey ACL username: '{username}'")

        sock = cls._open_connection(
            db_name, config, timeout=5.0, tls_bundle=tls_bundle, override_ca_path=override_ca_path
        )
        try:
            reader = _RespReader(sock)

            def _cmd(*parts: str) -> None:
                sock.sendall(_encode_resp_command(*parts))
                kind, val = reader.read_value()
                if kind == "-":
                    raise RuntimeError(f"Redis runtime auth command {parts[0]} failed: {val}")

            if major_version >= 6:
                auth_token = f">{password}" if password else "nopass"
                if is_default_user:
                    _cmd("ACL", "SETUSER", "default", "on", "resetpass", auth_token, "~*", "+@all")
                else:
                    _cmd("ACL", "SETUSER", username, "on", "resetpass", auth_token, "~*", "+@all")
                    _cmd("ACL", "SETUSER", "default", "off", "resetpass")
            else:
                if not is_default_user:
                    print(
                        f"[RedisEngine] WARNING: Redis {major_version}.x does not support ACL users; "
                        f"falling back to single 'requirepass' password (username '{username}' ignored).",
                        file=sys.stderr,
                    )
                if password:
                    _cmd("CONFIG", "SET", "requirepass", password)

            if not password and not is_loopback:
                _cmd("CONFIG", "SET", "protected-mode", "no")
        finally:
            try:
                sock.close()
            except Exception:
                pass

    @classmethod
    def send_command(
        cls,
        db_name: str,
        config: DatabaseConfig,
        *command: str,
        timeout: float = 5.0,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
        authenticate: bool = True,
    ) -> tuple[str, str | int | None]:
        sock = cls._open_connection(db_name, config, timeout, tls_bundle=tls_bundle, override_ca_path=override_ca_path)
        try:
            reader = _RespReader(sock)
            if authenticate:
                cls._authenticate(sock, reader, config)
            sock.sendall(_encode_resp_command(*command))
            return reader.read_value()
        finally:
            try:
                sock.close()
            except Exception:
                pass

    @classmethod
    def ping(
        cls,
        db_name: str,
        config: DatabaseConfig,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> bool:
        try:
            kind, val = cls.send_command(
                db_name,
                config,
                "PING",
                timeout=3.0,
                tls_bundle=tls_bundle,
                override_ca_path=override_ca_path,
                authenticate=True,
            )
            return kind == "+" and str(val).upper() == "PONG"
        except Exception as e:
            LogManager.debug(f"Redis/Valkey ping failed for '{db_name}': {e}")
            return False

    @classmethod
    def shutdown(
        cls,
        db_name: str,
        config: DatabaseConfig,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> bool:
        try:
            sock = cls._open_connection(
                db_name, config, timeout=5.0, tls_bundle=tls_bundle, override_ca_path=override_ca_path
            )
            try:
                reader = _RespReader(sock)
                cls._authenticate(sock, reader, config)
                sock.sendall(_encode_resp_command("SHUTDOWN", "SAVE"))
                try:
                    kind, val = reader.read_value()
                    if kind == "-":
                        LogManager.debug(f"Redis/Valkey SHUTDOWN SAVE returned error for '{db_name}': {val}")
                        return False
                except (EOFError, OSError):
                    pass
                return True
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
        except Exception as e:
            LogManager.debug(f"Redis/Valkey shutdown command failed for '{db_name}': {e}")
            return False

    @classmethod
    def create_backup_snapshot(
        cls,
        db_name: str,
        config: DatabaseConfig,
        data_dir: Path,
        dest_rdb_path: Path,
        tls_bundle: TlsBundle | None = None,
        override_ca_path: Path | None = None,
    ) -> None:
        sock = cls._open_connection(
            db_name, config, timeout=300.0, tls_bundle=tls_bundle, override_ca_path=override_ca_path
        )
        try:
            reader = _RespReader(sock)
            cls._authenticate(sock, reader, config)
            for attempt in range(60):
                sock.sendall(_encode_resp_command("SAVE"))
                kind, val = reader.read_value()
                if kind == "+" and str(val).upper() == "OK":
                    break
                if kind == "-" and "background save already in progress" in str(val).lower() and attempt < 59:
                    time.sleep(0.5)
                    continue
                raise RuntimeError(f"Redis/Valkey SAVE failed: {val}")
            else:
                raise RuntimeError("Redis/Valkey SAVE timed out waiting for background save")
        finally:
            try:
                sock.close()
            except Exception:
                pass

        src_rdb = data_dir / "dump.rdb"
        if not src_rdb.is_file():
            raise FileNotFoundError(f"Expected RDB snapshot not found at {src_rdb}")

        dest_rdb_path.parent.mkdir(parents=True, exist_ok=True)
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                shutil.copy2(src_rdb, dest_rdb_path)
                secure_path(dest_rdb_path, is_dir=False)
                return
            except OSError as e:
                last_err = e
                if attempt < 4:
                    time.sleep(0.1)
        if last_err is not None:
            raise last_err
