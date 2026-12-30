import hashlib
import os
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


def secure_path(path: Path, is_dir: bool = False) -> None:
    """Apply strict owner-only permissions (0600/0700 on POSIX, full owner ACL on Windows)."""
    if not path.exists():
        return
    try:
        if os.name != "nt":
            os.chmod(path, 0o700 if is_dir else 0o600)
        else:
            principal = ""
            try:
                res = subprocess.run(["whoami"], capture_output=True, text=True, timeout=5, check=False)
                if res.returncode == 0 and res.stdout.strip():
                    principal = res.stdout.strip()
            except Exception:
                pass
            if not principal:
                principal = os.environ.get("USERNAME", "")
            if principal:
                perm = f"{principal}:(OI)(CI)(F)" if is_dir else f"{principal}:(F)"
                subprocess.run(
                    ["icacls", str(path), "/inheritance:r", "/grant:r", perm],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
    except Exception:
        print(f"Warning: Failed to set strict file permissions for {path.name}", file=sys.stderr)


def _resolve_private_runtime_dir(sub_dir: str) -> Path:
    candidate = Path.home() / ".dbc" / sub_dir
    try:
        if candidate.is_symlink():
            raise OSError(f"Refusing symlinked runtime directory: {candidate}")
        candidate.mkdir(parents=True, exist_ok=True)
        secure_path(candidate, is_dir=True)
        return candidate
    except Exception:
        fallback = Path("databases") / f".{sub_dir}"
        fallback.mkdir(parents=True, exist_ok=True)
        secure_path(fallback, is_dir=True)
        return fallback


def create_secure_temp_file(prefix: str, suffix: str) -> Path:
    """Create a 0600 temporary file inside a private 0700 runtime directory."""
    runtime_dir = _resolve_private_runtime_dir("tmp")
    fd, path_str = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=str(runtime_dir))
    os.close(fd)
    p = Path(path_str)
    secure_path(p, is_dir=False)
    return p


def resolve_unix_socket_path(port: int, db_name: str) -> Path:
    """Resolve a safe 0700-protected Unix socket path respecting the 104/108-byte limit."""
    run_dir = Path.home() / ".dbc" / "run"
    if run_dir.is_symlink():
        raise PermissionError(f"Refusing symlinked socket directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=True)
    secure_path(run_dir, is_dir=True)

    file_name = f"dbc_{port}_{db_name}.sock"
    candidate = (run_dir / file_name).resolve()
    if len(str(candidate)) <= 96:
        return candidate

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
    if not tmp_run_dir.exists():
        tmp_run_dir.mkdir(parents=True, exist_ok=True)
    elif callable(geteuid_fn) and tmp_run_dir.lstat().st_uid != uid:
        raise PermissionError(f"Temp socket directory is not owned by current user: {tmp_run_dir}")
    if os.name != "nt":
        os.chmod(tmp_run_dir, 0o700)
    fallback = (tmp_run_dir / file_name).resolve()
    if len(str(fallback)) <= 96:
        return fallback
    digest = hashlib.sha256(db_name.encode("utf-8")).hexdigest()[:16]
    return (tmp_run_dir / f"dbc_{port}_{digest}.sock").resolve()


def _escape_my_cnf_value(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def format_my_cnf_bytes(
    password: str | None,
    ssl_ca: Path | str | None = None,
    ssl_verify_server_cert: bool = True,
) -> bytes:
    """Format a MariaDB client defaults payload in memory with escaped values."""
    lines = ["[client]\n"]
    if password:
        lines.append(f'password="{_escape_my_cnf_value(password)}"\n')
    if ssl_ca is not None and str(ssl_ca).strip():
        ca_resolved = str(Path(ssl_ca).resolve())
        lines.append(f'ssl-ca="{_escape_my_cnf_value(ca_resolved)}"\n')
        if not ssl_verify_server_cert:
            lines.append("ssl-verify-server-cert=0\n")
    return "".join(lines).encode("utf-8")


@contextmanager
def mariadb_client_auth(
    password: str | None,
    env: dict[str, str],
    ssl_ca: Path | str | None = None,
    ssl_verify_server_cert: bool = True,
) -> Iterator[tuple[list[str], tuple[int, ...]]]:
    """Provide MariaDB client auth args without writing plaintext passwords to disk."""
    has_ca = ssl_ca is not None and bool(str(ssl_ca).strip())
    if not password and not has_ca:
        yield ["--no-defaults"], ()
        return

    if os.name != "nt" and Path("/dev/fd").is_dir():
        r_fd, w_fd = os.pipe()
        try:
            payload = format_my_cnf_bytes(password, ssl_ca=ssl_ca, ssl_verify_server_cert=ssl_verify_server_cert)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                written += os.write(w_fd, view[written:])
        finally:
            os.close(w_fd)
        try:
            yield [f"--defaults-file=/dev/fd/{r_fd}"], (r_fd,)
        finally:
            os.close(r_fd)
        return

    added_pwd = False
    if password:
        env["MYSQL_PWD"] = password
        added_pwd = True
    args = ["--no-defaults"]
    if ssl_ca is not None and has_ca:
        args.append(f"--ssl-ca={Path(ssl_ca).resolve()}")
        if not ssl_verify_server_cert:
            args.append("--ssl-verify-server-cert=0")
    try:
        yield args, ()
    finally:
        if added_pwd:
            env.pop("MYSQL_PWD", None)


def escape_sql_literal(val: str) -> str:
    """Escape a string for safe inclusion inside single-quoted SQL literals."""
    return (
        val.replace("\\", "\\\\")
        .replace("'", "''")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\0", "\\0")
    )
