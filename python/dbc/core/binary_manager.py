import hashlib
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path


class BinaryManager:
    PORTABLE_MARIADB_SHA256 = {
        "mariaDB4j-db-winx64": "a941b22d68ab235c889e34918aef22a27582c8e67dc0723f5867c78d1c3e8720",
        "mariaDB4j-db-linux64": "5c6dcab86a79b6cd6b8957ce48a66a97312150ee86fab8ae658495ab09841854",
        "mariaDB4j-db-macos-arm64": "5628e691585552456ac4b26a2674b78c011a9638fa3e87c4c3a05b6841909b4b",
    }

    @staticmethod
    def _verify_sha256(file_path: Path, expected_hex: str) -> bool:
        try:
            h = hashlib.sha256()
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest().lower() == expected_hex.lower()
        except Exception:
            return False

    @staticmethod
    def is_windows() -> bool:
        return sys.platform.startswith("win")

    @staticmethod
    def is_mac() -> bool:
        return sys.platform == "darwin"

    @staticmethod
    def is_linux() -> bool:
        return sys.platform.startswith("linux")

    @staticmethod
    def is_arm64() -> bool:
        arch = platform.machine().lower()
        return arch in ("aarch64", "arm64") or arch.startswith("armv8")

    @staticmethod
    def is_x86_64() -> bool:
        arch = platform.machine().lower()
        return arch in ("x86_64", "amd64", "x64")

    @classmethod
    def configure_library_environment(cls, env: dict[str, str], binaries_dir: Path) -> None:
        lib_paths: list[str] = []
        for sub in ("libs", "lib"):
            d = binaries_dir / sub
            if d.is_dir():
                lib_paths.append(str(d.resolve()))
        if not lib_paths:
            return
        var_name = "PATH" if cls.is_windows() else ("DYLD_FALLBACK_LIBRARY_PATH" if cls.is_mac() else "LD_LIBRARY_PATH")
        combined = os.pathsep.join(lib_paths)
        bin_dir = binaries_dir / "bin"
        if cls.is_windows() and bin_dir.is_dir():
            combined = str(bin_dir.resolve()) + os.pathsep + combined
        existing = env.get(var_name, "")
        if existing:
            combined = combined + os.pathsep + existing
        env[var_name] = combined

    @classmethod
    def resolve_binaries_dir(cls, preferred_dir: Path | None = None) -> Path:
        if preferred_dir is None:
            preferred_dir = Path("mariaDB_binaries")
        if cls.can_execute_in_directory(preferred_dir):
            return preferred_dir

        fallback_dir = Path.home() / ".dbc" / "mariaDB_binaries"
        print(
            f"\n[BinaryManager] NOTICE: Directory '{preferred_dir.resolve()}' "
            "does not permit binary execution (mounted with noexec or NTFS permissions)."
        )
        print(f"[BinaryManager] Relocating MariaDB engine binaries to: {fallback_dir.resolve()}")
        print("[BinaryManager] Database tables will still be safely stored in the project's 'databases/' folder.\n")
        fallback_dir.mkdir(parents=True, exist_ok=True)
        return fallback_dir

    @classmethod
    def can_execute_in_directory(cls, directory: Path) -> bool:
        if cls.is_windows():
            return True
        test_dir = directory.resolve()
        while test_dir != test_dir.parent and not test_dir.exists():
            test_dir = test_dir.parent
        if not test_dir.exists():
            return True
        test_script = test_dir / f".dbc_exec_check_{time.time_ns()}.sh"
        try:
            test_script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            test_script.chmod(test_script.stat().st_mode | stat.S_IXUSR)
            res = subprocess.run(
                [str(test_script.resolve())],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
                check=False,
            )
            return res.returncode == 0
        except Exception:
            return False
        finally:
            try:
                if test_script.exists():
                    test_script.unlink()
            except Exception:
                pass

    @classmethod
    def validate_binaries(cls, binaries_dir: Path | None) -> bool:
        if binaries_dir is None or not binaries_dir.is_dir():
            return False
        bin_dir = binaries_dir / "bin"
        if not bin_dir.is_dir():
            return False
        ext = ".exe" if cls.is_windows() else ""
        candidates = [f"mariadbd{ext}", f"mysqld{ext}", f"my_print_defaults{ext}"]
        test_exe = next((bin_dir / c for c in candidates if (bin_dir / c).exists()), None)
        if test_exe is None:
            return False

        cls.ensure_executable_permissions(binaries_dir)
        try:
            env = os.environ.copy()
            cls.configure_library_environment(env, binaries_dir)
            res = subprocess.run(
                [str(test_exe.resolve()), "--version"],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
            if res.returncode != 0:
                return False
        except Exception:
            return False

        if cls.is_linux():
            share_dir = binaries_dir / "share"
            if not share_dir.is_dir():
                return False
            has_help = (
                (share_dir / "fill_help_tables.sql").exists()
                or (share_dir / "mysql" / "fill_help_tables.sql").exists()
                or (share_dir / "mariadb" / "fill_help_tables.sql").exists()
            )
            if not has_help:
                return False
        return True

    @classmethod
    def ensure_binaries(cls, binaries_dir: Path) -> bool:
        if cls.validate_binaries(binaries_dir):
            cls.ensure_executable_permissions(binaries_dir)
            return True

        fallback_dir = Path.home() / ".dbc" / "mariaDB_binaries"
        if binaries_dir.resolve() != fallback_dir.resolve() and cls.validate_binaries(fallback_dir):
            cls._copy_binaries_tree(fallback_dir, binaries_dir)
            if cls.validate_binaries(binaries_dir):
                cls.ensure_executable_permissions(binaries_dir)
                return True

        if binaries_dir.exists() and any(binaries_dir.iterdir()):
            print(f"[BinaryManager] Cleaning up invalid binaries in {binaries_dir.name}...")
            cls.clean_binaries_dir(binaries_dir)

        if cls._download_portable_mariadb(binaries_dir):
            cls.ensure_executable_permissions(binaries_dir)
            if cls.validate_binaries(binaries_dir):
                return True
            cls.clean_binaries_dir(binaries_dir)

        print("[BinaryManager] Checking for system-installed MariaDB/MySQL engine...")
        if cls.link_system_mariadb(binaries_dir):
            cls.ensure_executable_permissions(binaries_dir)
            print("[BinaryManager] Successfully linked native MariaDB/MySQL engine from system!")
            return True

        if cls._try_install_system_mariadb(binaries_dir):
            cls.ensure_executable_permissions(binaries_dir)
            print("[BinaryManager] Successfully installed and configured MariaDB!")
            return True

        print("\n[BinaryManager] MariaDB engine was not found in 'mariaDB_binaries/' or system PATH.", file=sys.stderr)
        print(
            "[BinaryManager] Please install MariaDB Server & Client on your system or place binaries in 'mariaDB_binaries/'.\n",
            file=sys.stderr,
        )
        return False

    @classmethod
    def _download_portable_mariadb(cls, binaries_dir: Path) -> bool:
        if cls.is_windows():
            artifact, os_dir = "mariaDB4j-db-winx64", "winx64"
        elif cls.is_linux() and cls.is_x86_64():
            artifact, os_dir = "mariaDB4j-db-linux64", "linux"
        elif cls.is_mac() and cls.is_arm64():
            artifact, os_dir = "mariaDB4j-db-macos-arm64", "osx"
        else:
            return False

        version = "11.4.5"
        expected_sha256 = cls.PORTABLE_MARIADB_SHA256[artifact]
        prefix = f"ch/vorburger/mariadb4j/mariadb-{version}/{os_dir}/"
        m2_jar = (
            Path.home()
            / ".m2"
            / "repository"
            / "ch"
            / "vorburger"
            / "mariaDB4j"
            / artifact
            / version
            / f"{artifact}-{version}.jar"
        )
        url = f"https://repo1.maven.org/maven2/ch/vorburger/mariaDB4j/{artifact}/{version}/{artifact}-{version}.jar"

        try:
            print("[BinaryManager] Preparing portable MariaDB engine...")
            binaries_dir.mkdir(parents=True, exist_ok=True)
            if m2_jar.is_file() and cls._verify_sha256(m2_jar, expected_sha256):
                jar_path = m2_jar
                tmp_path = None
            else:
                print(f"[BinaryManager] Downloading portable MariaDB {version} ({os_dir})...")
                fd, tmp_str = tempfile.mkstemp(prefix="dbc_mariadb_", suffix=".jar")
                os.close(fd)
                tmp_path = Path(tmp_str)
                req = urllib.request.Request(url, headers={"User-Agent": "DBC-BinaryManager"})
                with urllib.request.urlopen(req, timeout=120) as resp, open(tmp_path, "wb") as out:
                    shutil.copyfileobj(resp, out)
                if not cls._verify_sha256(tmp_path, expected_sha256):
                    tmp_path.unlink(missing_ok=True)
                    raise RuntimeError("SHA-256 checksum mismatch for downloaded MariaDB archive")
                jar_path = tmp_path

            try:
                cls._extract_mariadb_archive(jar_path, prefix, binaries_dir)
            finally:
                if tmp_path is not None:
                    tmp_path.unlink(missing_ok=True)

            cls.ensure_executable_permissions(binaries_dir)
            return cls.validate_binaries(binaries_dir)
        except Exception as e:
            print(f"[BinaryManager] Warning: could not prepare portable MariaDB archive: {e}", file=sys.stderr)
            return False

    @staticmethod
    def _extract_mariadb_archive(jar_path: Path, prefix: str, binaries_dir: Path) -> None:
        base_resolved = binaries_dir.resolve()
        with zipfile.ZipFile(jar_path, "r") as zf:
            for member in zf.infolist():
                if member.filename.startswith(prefix) and not member.is_dir():
                    rel = member.filename[len(prefix) :].lstrip("/\\")
                    if not rel:
                        continue
                    dest = (base_resolved / rel).resolve()
                    if not dest.is_relative_to(base_resolved):
                        raise RuntimeError(f"Unsafe archive entry path: {member.filename}")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(member) as src_f, open(dest, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)

    @classmethod
    def _copy_binaries_tree(cls, src_dir: Path, dst_dir: Path) -> None:
        try:
            dst_dir.mkdir(parents=True, exist_ok=True)
            for item in src_dir.iterdir():
                if item.name in ('"', "databases"):
                    continue
                cls._safe_link_or_copy(item, dst_dir / item.name)
        except Exception:
            pass

    @classmethod
    def ensure_executable_permissions(cls, binaries_dir: Path) -> None:
        if not binaries_dir.exists():
            return
        bin_dir = binaries_dir / "bin"
        sbin_dir = binaries_dir / "sbin"
        libexec_dir = binaries_dir / "libexec"
        scripts_dir = binaries_dir / "scripts"
        if not cls.is_windows():
            for d in (bin_dir, sbin_dir, libexec_dir, scripts_dir):
                if d.is_dir():
                    for f in d.iterdir():
                        if f.is_file():
                            try:
                                f.chmod(f.stat().st_mode | stat.S_IXUSR | stat.S_IRUSR)
                            except Exception:
                                pass

        ext = ".exe" if cls.is_windows() else ""
        cls._ensure_alias_pair(bin_dir, f"mariadbd{ext}", f"mysqld{ext}")
        cls._ensure_alias_pair(bin_dir, f"mariadb{ext}", f"mysql{ext}")
        cls._ensure_alias_pair(bin_dir, f"mariadb-dump{ext}", f"mysqldump{ext}")
        cls._ensure_alias_pair(bin_dir, f"mariadb-admin{ext}", f"mysqladmin{ext}")

        if not cls.is_windows():
            script_install = scripts_dir / "mariadb-install-db"
            bin_install = bin_dir / "mariadb-install-db"
            sbin_install = sbin_dir / "mariadb-install-db"
            if script_install.exists() and not bin_install.exists():
                cls._safe_link_or_copy(script_install, bin_install)
            elif bin_install.exists() and not script_install.exists():
                cls._safe_link_or_copy(bin_install, script_install)
            if bin_install.exists() and not sbin_install.exists():
                cls._safe_link_or_copy(bin_install, sbin_install)
            cls._ensure_alias_pair(bin_dir, "mariadb-install-db", "mysql_install_db")
            cls._ensure_alias_pair(scripts_dir, "mariadb-install-db", "mysql_install_db")

    @classmethod
    def _ensure_alias_pair(cls, directory: Path, name_a: str, name_b: str) -> None:
        if not directory.is_dir():
            return
        file_a = directory / name_a
        file_b = directory / name_b
        if file_a.exists() and not file_b.exists():
            cls._safe_link_or_copy(file_a, file_b)
        elif file_b.exists() and not file_a.exists():
            cls._safe_link_or_copy(file_b, file_a)

    @classmethod
    def _get_search_paths(cls) -> list[str]:
        if cls.is_windows():
            win_paths: list[str] = []
            for env_var in ("ProgramFiles", "ProgramFiles(x86)"):
                base = os.environ.get(env_var)
                if base and Path(base).is_dir():
                    for pattern in ("MariaDB*", "MySQL/MySQL Server*"):
                        for matched in sorted(Path(base).glob(pattern), reverse=True):
                            if (matched / "bin").is_dir():
                                win_paths.append(str(matched / "bin"))
            for extra in ("C:/xampp/mysql/bin", "C:/wamp64/bin/mariadb", "C:/laragon/bin/mysql"):
                if Path(extra).is_dir():
                    win_paths.append(extra)
            return win_paths
        return [
            "/usr/sbin",
            "/usr/bin",
            "/usr/libexec",
            "/usr/scripts",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/opt/homebrew/bin",
        ]

    @staticmethod
    def _is_mariadb_share_dir(path: Path) -> bool:
        if not path.is_dir():
            return False
        markers = (
            path / "fill_help_tables.sql",
            path / "mysql_system_tables.sql",
            path / "maria_add_gis_sp_bootstrap.sql",
            path / "english" / "errmsg.sys",
        )
        return any(m.exists() for m in markers)

    @classmethod
    def link_system_mariadb(cls, binaries_dir: Path) -> bool:
        ext = ".exe" if cls.is_windows() else ""
        search_paths = cls._get_search_paths()
        server_exe = cls._find_exe(f"mariadbd{ext}", f"mysqld{ext}", paths=search_paths)
        if server_exe is None:
            return False

        bin_dir = binaries_dir / "bin"
        sbin_dir = binaries_dir / "sbin"
        libexec_dir = binaries_dir / "libexec"
        scripts_dir = binaries_dir / "scripts"
        share_dir = binaries_dir / "share"
        lib_dir = binaries_dir / "lib"
        for d in (bin_dir, sbin_dir, libexec_dir, scripts_dir, share_dir, lib_dir):
            d.mkdir(parents=True, exist_ok=True)

        cls._safe_link_or_copy(server_exe, bin_dir / f"mariadbd{ext}")
        cls._safe_link_or_copy(server_exe, bin_dir / f"mysqld{ext}")
        cls._safe_link_or_copy(server_exe, sbin_dir / f"mariadbd{ext}")
        cls._safe_link_or_copy(server_exe, sbin_dir / f"mysqld{ext}")
        cls._safe_link_or_copy(server_exe, libexec_dir / f"mariadbd{ext}")
        cls._safe_link_or_copy(server_exe, libexec_dir / f"mysqld{ext}")

        mappings = {
            f"mysqladmin{ext}": [f"mariadb-admin{ext}", f"mysqladmin{ext}"],
            f"mysqldump{ext}": [f"mariadb-dump{ext}", f"mysqldump{ext}"],
            f"mysql{ext}": [f"mariadb{ext}", f"mysql{ext}"],
            f"my_print_defaults{ext}": [f"my_print_defaults{ext}"],
            f"mariadb-install-db{ext}": [f"mariadb-install-db{ext}", f"mysql_install_db{ext}"],
            f"resolveip{ext}": [f"resolveip{ext}"],
        }
        for target_name, search_names in mappings.items():
            found = cls._find_exe(*search_names, paths=search_paths)
            if found:
                cls._safe_link_or_copy(found, bin_dir / target_name)
                if "my_print_defaults" in target_name:
                    cls._safe_link_or_copy(found, sbin_dir / target_name)
                    cls._safe_link_or_copy(found, libexec_dir / target_name)
                elif "mysqladmin" in target_name or "resolveip" in target_name:
                    cls._safe_link_or_copy(found, sbin_dir / target_name)
                if "install-db" in target_name:
                    cls._safe_link_or_copy(found, scripts_dir / target_name)
                    cls._safe_link_or_copy(found, sbin_dir / target_name)

        server_parent = server_exe.parent.parent
        share_candidates = [
            Path("/usr/share/mysql"),
            Path("/usr/share/mariadb"),
            Path("/usr/local/share/mysql"),
            Path("/usr/local/share/mariadb"),
            Path("/opt/homebrew/share/mariadb"),
            Path("/opt/homebrew/share/mysql"),
            server_parent / "share" / "mysql",
            server_parent / "share" / "mariadb",
            server_parent / "share",
        ]
        help_source: Path | None = None
        for sp_path in share_candidates:
            if sp_path.is_dir():
                if (sp_path / "fill_help_tables.sql").exists():
                    help_source = sp_path
                    break
                if help_source is None and cls._is_mariadb_share_dir(sp_path):
                    help_source = sp_path

        if help_source is not None:
            cls._safe_link_or_copy(help_source, share_dir / "mysql")
            cls._safe_link_or_copy(help_source, share_dir / "mariadb")
            for item in help_source.iterdir():
                target = share_dir / item.name
                if not target.exists():
                    cls._safe_link_or_copy(item, target)

        plugin_candidates = [
            Path("/usr/lib/mysql/plugin"),
            Path("/usr/lib/mariadb/plugin"),
            Path("/usr/lib/aarch64-linux-gnu/mariadb19/plugin"),
            Path("/usr/lib/aarch64-linux-gnu/mariadb20/plugin"),
            Path("/usr/lib/aarch64-linux-gnu/mysql/plugin"),
            Path("/usr/lib/x86_64-linux-gnu/mariadb19/plugin"),
            Path("/usr/lib/x86_64-linux-gnu/mariadb20/plugin"),
            Path("/usr/lib/x86_64-linux-gnu/mysql/plugin"),
            Path("/usr/lib64/mysql/plugin"),
            Path("/usr/lib64/mariadb/plugin"),
            Path("/usr/local/lib/mysql/plugin"),
            Path("/opt/homebrew/lib/plugin"),
            server_exe.parent.parent / "lib" / "plugin",
        ]
        for pcf in plugin_candidates:
            if pcf.is_dir():
                cls._safe_link_or_copy(pcf, lib_dir / "plugin")
                lib_mysql = lib_dir / "mysql"
                lib_mysql.mkdir(parents=True, exist_ok=True)
                cls._safe_link_or_copy(pcf, lib_mysql / "plugin")
                break

        cls.ensure_executable_permissions(binaries_dir)
        return cls.validate_binaries(binaries_dir)

    @classmethod
    def _try_install_system_mariadb(cls, binaries_dir: Path) -> bool:
        if os.environ.get("DBC_AUTO_INSTALL_MARIADB", "").strip().lower() not in ("1", "true"):
            return False
        if cls.is_mac():
            brew = cls._find_exe("brew", paths=["/opt/homebrew/bin", "/usr/local/bin"])
            if brew is not None:
                try:
                    print("[BinaryManager] Installing MariaDB via Homebrew...")
                    subprocess.run([str(brew), "install", "mariadb"], timeout=300, check=False)
                    return cls.link_system_mariadb(binaries_dir)
                except Exception:
                    pass
            return False
        if not cls.is_linux():
            return False
        try:
            geteuid_fn = getattr(os, "geteuid", None)
            is_root = callable(geteuid_fn) and geteuid_fn() == 0
            prefix: list[str] = []
            if not is_root:
                if shutil.which("sudo"):
                    res = subprocess.run(["sudo", "-n", "true"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False)
                    if res.returncode == 0:
                        prefix = ["sudo", "-n"]
                if not prefix:
                    return False

            if shutil.which("apt-get"):
                print("[BinaryManager] Running apt-get to install mariadb-server and mariadb-client...")
                subprocess.run([*prefix, "apt-get", "update", "-qq"], timeout=120, check=False)
                subprocess.run([*prefix, "apt-get", "install", "-y", "-qq", "mariadb-server", "mariadb-client"], timeout=300, check=False)
            elif shutil.which("dnf"):
                print("[BinaryManager] Running dnf to install mariadb-server...")
                subprocess.run([*prefix, "dnf", "install", "-y", "mariadb-server", "mariadb"], timeout=300, check=False)
            elif shutil.which("yum"):
                print("[BinaryManager] Running yum to install mariadb-server...")
                subprocess.run([*prefix, "yum", "install", "-y", "mariadb-server", "mariadb"], timeout=300, check=False)
            elif shutil.which("apk"):
                print("[BinaryManager] Running apk to install mariadb...")
                subprocess.run([*prefix, "apk", "add", "--no-cache", "mariadb", "mariadb-client"], timeout=300, check=False)
            elif shutil.which("pacman"):
                print("[BinaryManager] Running pacman to install mariadb...")
                subprocess.run([*prefix, "pacman", "-S", "--noconfirm", "mariadb"], timeout=300, check=False)
            else:
                return False

            return cls.link_system_mariadb(binaries_dir)
        except Exception:
            return False

    @classmethod
    def clean_binaries_dir(cls, binaries_dir: Path) -> None:
        if not binaries_dir.exists():
            return
        if binaries_dir.name.lower() == "databases":
            print("[BinaryManager] CRITICAL SAFETY: Refusing to delete databases directory!", file=sys.stderr)
            return
        for child in binaries_dir.iterdir():
            if child.name.lower() == "databases" or child.name == '"':
                continue
            try:
                if child.is_symlink() or child.is_file():
                    child.unlink()
                elif child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
            except Exception:
                pass
        binaries_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _safe_link_or_copy(src: Path, dst: Path) -> None:
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists() or dst.is_symlink():
                if dst.is_dir() and not dst.is_symlink():
                    shutil.rmtree(dst)
                else:
                    dst.unlink()
            try:
                dst.symlink_to(src)
            except Exception:
                if src.is_dir():
                    shutil.copytree(src, dst, dirs_exist_ok=True)
                else:
                    shutil.copy2(src, dst)
        except Exception as e:
            print(f"[BinaryManager] Warning: failed to link/copy {src} to {dst}: {e}", file=sys.stderr)

    @staticmethod
    def _find_exe(*names: str, paths: list[str]) -> Path | None:
        for name in names:
            for p in paths:
                candidate = Path(p) / name
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return candidate
            which_res = shutil.which(name)
            if which_res:
                return Path(which_res)
        return None
