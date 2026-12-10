import os
import subprocess
import sys
import tempfile
from pathlib import Path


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

    uid = os.geteuid() if hasattr(os, "geteuid") else 0
    tmp_run_dir = Path(tempfile.gettempdir()) / f"dbc_{uid}"
    if tmp_run_dir.is_symlink():
        raise PermissionError(f"Refusing symlinked temp socket directory: {tmp_run_dir}")
    if not tmp_run_dir.exists():
        tmp_run_dir.mkdir(parents=True, exist_ok=True)
    elif hasattr(os, "geteuid") and tmp_run_dir.lstat().st_uid != uid:
        raise PermissionError(f"Temp socket directory is not owned by current user: {tmp_run_dir}")
    if os.name != "nt":
        os.chmod(tmp_run_dir, 0o700)
    return (tmp_run_dir / file_name).resolve()


def write_my_cnf(cnf_path: Path, password: str | None) -> None:
    """Write a MariaDB client defaults file with escaped quotes, backslashes, and newlines."""
    lines = ["[client]\n"]
    if password:
        escaped = (
            password.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
        )
        lines.append(f'password="{escaped}"\n')
    cnf_path.write_text("".join(lines), encoding="utf-8")


def escape_sql_literal(val: str) -> str:
    """Escape a string for safe inclusion inside single-quoted SQL literals."""
    return (
        val.replace("\\", "\\\\")
        .replace("'", "''")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\0", "\\0")
    )
