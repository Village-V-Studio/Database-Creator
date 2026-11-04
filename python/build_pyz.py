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
    ("prompt_toolkit", "3.0.53"),
    ("wcwidth", "0.2.14"),
]


def _install_via_pip(build_dir: Path) -> bool:
    pkgs = [f"{name}=={ver}" for name, ver in BUNDLED_WHEELS]
    res = subprocess.run(
        [
            sys.executable, "-m", "pip", "install",
            "--no-compile",
            "--only-binary=:all:",
            "--target", str(build_dir),
            *pkgs,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0 and (build_dir / "prompt_toolkit").is_dir()


def _install_via_pypi_wheels(build_dir: Path) -> None:
    for pkg_name, pkg_ver in BUNDLED_WHEELS:
        url = f"https://pypi.org/pypi/{pkg_name}/{pkg_ver}/json"
        req = urllib.request.Request(url, headers={"User-Agent": "DBC-Builder/1.2"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            meta = json.loads(resp.read().decode("utf-8"))
        wheel_url = None
        for file_info in meta.get("urls", []):
            if file_info.get("packagetype") == "bdist_wheel" and file_info.get("filename", "").endswith("-none-any.whl"):
                wheel_url = file_info.get("url")
                break
        if not wheel_url:
            raise RuntimeError(f"Could not find pure-Python wheel for {pkg_name}=={pkg_ver} on PyPI")
        wreq = urllib.request.Request(wheel_url, headers={"User-Agent": "DBC-Builder/1.2"})
        with urllib.request.urlopen(wreq, timeout=60) as wresp:
            wheel_bytes = wresp.read()
        with zipfile.ZipFile(io.BytesIO(wheel_bytes), "r") as zf:
            zf.extractall(build_dir)


def build():
    project_dir = Path(__file__).resolve().parent
    root_dir = project_dir.parent
    version_file = root_dir / "VERSION"
    version = version_file.read_text(encoding="utf-8").strip() if version_file.exists() else "UNKNOWN"

    with tempfile.TemporaryDirectory() as build_dir_str:
        build_dir = Path(build_dir_str) / "bundle"
        build_dir.mkdir(parents=True, exist_ok=True)

        if not _install_via_pip(build_dir):
            _install_via_pypi_wheels(build_dir)

        shutil.copytree(
            project_dir / "dbc",
            build_dir / "dbc",
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        shutil.copy2(project_dir / "dbc" / "__main__.py", build_dir / "__main__.py")

        (build_dir / "VERSION").write_text(version + "\n", encoding="utf-8")
        (build_dir / "dbc" / "VERSION").write_text(version + "\n", encoding="utf-8")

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
