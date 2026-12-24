import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipapp
import zipfile
from pathlib import Path

BUNDLED_WHEELS = [
    ("prompt_toolkit", "3.0.53", "01c0891d7f9237d5e339f7d3e42cdae80b7534abb1c7c0e3352efba6231492f2"),
    ("wcwidth", "0.2.14", "a7bb560c8aee30f9957e5f9895805edd20602f2d7f720186dfd906e82b4982e1"),
    ("tzdata", "2026.6", "0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec"),
    ("tomli", "2.5.0", "32a7b79ac57a2e83670ce329ccf675798bc5a2094783a63676866b70503f2e2b"),
]


def _install_via_pip(build_dir: Path) -> bool:
    pkgs = [f"{name}=={ver}" for name, ver, _ in BUNDLED_WHEELS]
    res = subprocess.run(
        [
            sys.executable, "-m", "pip", "install",
            "--no-compile",
            "--no-deps",
            "--only-binary=:all:",
            "--target", str(build_dir),
            *pkgs,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0 and (build_dir / "prompt_toolkit").is_dir()


def _safe_extract_zip_bytes(zip_bytes: bytes, dest_dir: Path) -> None:
    base_resolved = dest_dir.resolve()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            rel = member.filename.lstrip("/\\")
            if not rel:
                continue
            target = (base_resolved / rel).resolve()
            if not target.is_relative_to(base_resolved):
                raise RuntimeError(f"Unsafe wheel entry path: {member.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src_f, open(target, "wb") as dst_f:
                shutil.copyfileobj(src_f, dst_f)


def _install_via_pypi_wheels(build_dir: Path, version: str) -> None:
    user_agent = f"DBC-Builder/{version}"
    for pkg_name, pkg_ver, expected_sha256 in BUNDLED_WHEELS:
        url = f"https://pypi.org/pypi/{pkg_name}/{pkg_ver}/json"
        req = urllib.request.Request(url, headers={"User-Agent": user_agent})
        with urllib.request.urlopen(req, timeout=30) as resp:
            meta = json.loads(resp.read().decode("utf-8"))
        wheel_url = None
        for file_info in meta.get("urls", []):
            if file_info.get("packagetype") == "bdist_wheel" and file_info.get("filename", "").endswith("-none-any.whl"):
                wheel_url = file_info.get("url")
                break
        if not wheel_url:
            raise RuntimeError(f"Could not find pure-Python wheel for {pkg_name}=={pkg_ver} on PyPI")
        wreq = urllib.request.Request(wheel_url, headers={"User-Agent": user_agent})
        with urllib.request.urlopen(wreq, timeout=60) as wresp:
            wheel_bytes = wresp.read()
        actual_sha256 = hashlib.sha256(wheel_bytes).hexdigest().lower()
        if actual_sha256 != expected_sha256.lower():
            raise RuntimeError(
                f"SHA-256 mismatch for {pkg_name}=={pkg_ver}: expected {expected_sha256}, got {actual_sha256}"
            )
        _safe_extract_zip_bytes(wheel_bytes, build_dir)


def build():
    project_dir = Path(__file__).resolve().parent
    root_dir = project_dir.parent
    version_file = root_dir / "VERSION"
    version = version_file.read_text(encoding="utf-8").strip() if version_file.exists() else "UNKNOWN"
    license_file = root_dir / "LICENSE"

    with tempfile.TemporaryDirectory() as build_dir_str:
        build_dir = Path(build_dir_str) / "bundle"
        build_dir.mkdir(parents=True, exist_ok=True)

        if not _install_via_pip(build_dir):
            _install_via_pypi_wheels(build_dir, version)

        shutil.copytree(
            project_dir / "dbc",
            build_dir / "dbc",
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        shutil.copy2(project_dir / "dbc" / "__main__.py", build_dir / "__main__.py")

        (build_dir / "VERSION").write_text(version + "\n", encoding="utf-8")
        (build_dir / "dbc" / "VERSION").write_text(version + "\n", encoding="utf-8")
        if license_file.is_file():
            shutil.copy2(license_file, build_dir / "LICENSE")

        output_pyz = project_dir / "DBC.pyz"
        zipapp.create_archive(
            build_dir,
            target=output_pyz,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )
        print(f"Successfully built {output_pyz} (v{version})")


if __name__ == "__main__":
    build()
