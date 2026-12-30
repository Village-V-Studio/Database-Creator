import ipaddress
import os
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from dbc.config.manager import DatabaseConfig
from dbc.core.security import create_secure_temp_file, secure_path

_DB_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
_DNS_SAN_RE = re.compile(
    r"^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)


@dataclass(frozen=True)
class TlsBundle:
    ca_path: Path
    server_cert_path: Path
    server_key_path: Path
    client_cert_path: Path | None
    client_key_path: Path | None
    tls_version: str
    custom_certs: bool


@dataclass(frozen=True)
class CertInfo:
    path: Path
    subject: str
    not_after: datetime | None
    sans: list[str]
    canonical_sans: set[str]

    def formatted_expiry(self) -> str:
        if self.not_after is None:
            return "unknown"
        return self.not_after.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass(frozen=True)
class TlsStatus:
    db_name: str
    enabled: bool
    custom_certs: bool
    tls_version: str
    require_secure_transport: bool
    require_x509: bool
    ca_path: Path | None
    server_cert_path: Path | None
    server_key_path: Path | None
    client_cert_path: Path | None
    client_key_path: Path | None
    ca_info: CertInfo | None
    server_info: CertInfo | None
    client_info: CertInfo | None
    expected_sans: list[str]
    error: str | None


class TlsManager:
    CA_VALIDITY_DAYS = 3650
    LEAF_VALIDITY_DAYS = 825
    RENEW_BEFORE = timedelta(days=7)

    def __init__(self, certs_dir: Path | None = None, databases_dir: Path | None = None):
        self.certs_dir = (certs_dir or Path("certs")).resolve()
        self.databases_dir = (databases_dir or Path("databases")).resolve()
        self._lock = threading.Lock()

    @property
    def ca_cert_path(self) -> Path:
        return self.certs_dir / "ca.pem"

    @property
    def ca_key_path(self) -> Path:
        return self.certs_dir / "ca-key.pem"

    @property
    def shared_client_dir(self) -> Path:
        return self.certs_dir / "client"

    @property
    def shared_client_cert_path(self) -> Path:
        return self.shared_client_dir / "client-cert.pem"

    @property
    def shared_client_key_path(self) -> Path:
        return self.shared_client_dir / "client-key.pem"

    def get_db_certs_dir(self, db_name: str) -> Path:
        self.validate_db_name(db_name)
        return self.databases_dir / db_name / "certs"

    def get_db_server_cert_path(self, db_name: str) -> Path:
        return self.get_db_certs_dir(db_name) / "server-cert.pem"

    def get_db_server_key_path(self, db_name: str) -> Path:
        return self.get_db_certs_dir(db_name) / "server-key.pem"

    def get_db_client_cert_path(self, db_name: str) -> Path:
        return self.get_db_certs_dir(db_name) / "client-cert.pem"

    def get_db_client_key_path(self, db_name: str) -> Path:
        return self.get_db_certs_dir(db_name) / "client-key.pem"

    @staticmethod
    def validate_db_name(db_name: str) -> None:
        if not db_name or len(db_name) > 64 or not _DB_NAME_RE.fullmatch(db_name):
            raise ValueError(
                f"Invalid database name for TLS: '{db_name}'. "
                "Only 1-64 letters, numbers, hyphens, and underscores are allowed."
            )

    @staticmethod
    def validate_tls_version(tls_version: str | None) -> str:
        if not tls_version or not tls_version.strip():
            return "TLSv1.3"
        accepted: list[str] = []
        for raw in tls_version.split(","):
            token = raw.strip().lower()
            if not token:
                continue
            if token == "tlsv1.2":
                val = "TLSv1.2"
            elif token == "tlsv1.3":
                val = "TLSv1.3"
            else:
                raise ValueError(
                    f"Invalid tls-version entry '{raw.strip()}'. Only 'TLSv1.2' and 'TLSv1.3' are supported."
                )
            if val not in accepted:
                accepted.append(val)
        if not accepted:
            raise ValueError("tls-version must specify 'TLSv1.3' or 'TLSv1.2,TLSv1.3'.")
        return ",".join(accepted)

    @staticmethod
    def _normalize_bind_ip(configured_ip: str | None) -> str:
        if not configured_ip or not configured_ip.strip():
            return "127.0.0.1"
        ip = configured_ip.strip()
        if ip.startswith("[") and ip.endswith("]") and len(ip) > 2:
            ip = ip[1:-1].strip()
        return ip or "127.0.0.1"

    @staticmethod
    def _is_ip_literal(value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    @classmethod
    def canonicalize_san(cls, san_type: str, value: str) -> str:
        upper = san_type.strip().upper()
        clean = value.strip()
        if upper == "IP":
            if clean.startswith("[") and clean.endswith("]") and len(clean) > 2:
                clean = clean[1:-1].strip()
            try:
                addr = ipaddress.ip_address(clean)
            except ValueError as e:
                raise ValueError(f"Invalid IP address for SAN canonicalization: '{value}'.") from e
            return f"IP:{addr.packed.hex()}"
        return f"DNS:{clean.lower()}"

    @classmethod
    def build_server_sans(cls, configured_ip: str | None, extra_ssl_san: str | None) -> list[str]:
        canonical_to_display: dict[str, str] = {}

        def _add(san_type: str, raw_val: str) -> None:
            val = raw_val.strip()
            if san_type == "IP":
                if val.startswith("[") and val.endswith("]") and len(val) > 2:
                    val = val[1:-1].strip()
                if not cls._is_ip_literal(val):
                    raise ValueError(f"Invalid IP SAN value: '{raw_val}'.")
                key = cls.canonicalize_san("IP", val)
                canonical_to_display.setdefault(key, f"IP:{val}")
            else:
                if not val or len(val) > 253 or not _DNS_SAN_RE.fullmatch(val):
                    raise ValueError(f"Invalid DNS SAN value: '{raw_val}'.")
                key = cls.canonicalize_san("DNS", val)
                canonical_to_display.setdefault(key, f"DNS:{val}")

        def _add_unprefixed(val: str) -> None:
            clean = val.strip()
            if clean.startswith("[") and clean.endswith("]") and len(clean) > 2:
                clean = clean[1:-1].strip()
            if cls._is_ip_literal(clean):
                _add("IP", clean)
            else:
                _add("DNS", clean)

        _add("DNS", "localhost")
        _add("IP", "127.0.0.1")
        _add("IP", "::1")

        norm_ip = cls._normalize_bind_ip(configured_ip)
        if norm_ip and norm_ip not in ("0.0.0.0", "%", "::"):
            _add_unprefixed(norm_ip)

        if extra_ssl_san and extra_ssl_san.strip():
            for raw in extra_ssl_san.split(","):
                token = raw.strip()
                if not token:
                    continue
                upper = token.upper()
                if upper.startswith("IP:"):
                    _add("IP", token[3:])
                elif upper.startswith("DNS:"):
                    _add("DNS", token[4:])
                elif ":" in token and not cls._is_ip_literal(token):
                    raise ValueError(f"Unsupported SAN entry '{token}'. Use 'IP:<addr>' or 'DNS:<host>'.")
                else:
                    _add_unprefixed(token)

        return list(canonical_to_display.values())

    @classmethod
    def _canonical_san_set(cls, san_entries: list[str]) -> set[str]:
        out: set[str] = set()
        for entry in san_entries:
            if ":" in entry:
                t, v = entry.split(":", 1)
                out.add(cls.canonicalize_san(t, v))
        return out

    @staticmethod
    def find_openssl_executable() -> str | None:
        found = shutil.which("openssl")
        if found:
            return found
        if os.name == "nt":
            for candidate in (
                r"C:\Program Files\Git\usr\bin\openssl.exe",
                r"C:\Program Files\Git\mingw64\bin\openssl.exe",
                r"C:\Program Files\OpenSSL\bin\openssl.exe",
                r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
                r"C:\Program Files (x86)\OpenSSL-Win32\bin\openssl.exe",
            ):
                if Path(candidate).is_file():
                    return candidate
        else:
            for candidate in (
                "/opt/homebrew/opt/openssl@3/bin/openssl",
                "/opt/homebrew/bin/openssl",
                "/usr/local/opt/openssl@3/bin/openssl",
                "/usr/local/bin/openssl",
                "/usr/bin/openssl",
            ):
                p = Path(candidate)
                if p.is_file() and os.access(p, os.X_OK):
                    return candidate
        return None

    @classmethod
    def _require_openssl(cls) -> str:
        exe = cls.find_openssl_executable()
        if not exe:
            raise RuntimeError(
                "OpenSSL CLI ('openssl') was not found in PATH. "
                "Install OpenSSL (Linux: 'apt install openssl' / 'dnf install openssl', "
                "macOS: 'brew install openssl', Windows: Git for Windows or 'winget install ShiningLight.OpenSSL.Light'), "
                "or configure custom PEM paths (ssl-ca, ssl-cert, ssl-key) in config.toml."
            )
        return exe

    @staticmethod
    def _assert_not_symlink(path: Path) -> None:
        if path.is_symlink():
            raise PermissionError(f"Refusing to use symlinked TLS path: {path}")

    @classmethod
    def _assert_managed_path_safe(cls, base_dir: Path, target: Path) -> None:
        cls._assert_not_symlink(base_dir)
        norm_base = base_dir.absolute()
        norm_target = target.absolute()
        if not norm_target.is_relative_to(norm_base):
            raise PermissionError(f"TLS path escapes managed directory: {norm_target}")
        current = norm_base
        for part in norm_target.relative_to(norm_base).parts:
            current = current / part
            cls._assert_not_symlink(current)

    @classmethod
    def _validate_custom_file(cls, label: str, path: Path) -> Path:
        cls._assert_not_symlink(path)
        if not path.exists():
            raise ValueError(f"Custom {label} file does not exist: {path.absolute()}")
        if not path.is_file():
            raise ValueError(f"Custom {label} path is not a regular file: {path.absolute()}")
        if not os.access(path, os.R_OK):
            raise ValueError(f"Custom {label} file is not readable: {path.absolute()}")
        return path.resolve()

    @staticmethod
    def _has_custom_cert_config(config: DatabaseConfig) -> bool:
        return bool(config.ssl_ca.strip() or config.ssl_cert.strip() or config.ssl_key.strip())

    def ensure_database_tls(self, db_name: str, config: DatabaseConfig) -> TlsBundle:
        with self._lock:
            self.validate_db_name(db_name)
            tls_version = self.validate_tls_version(config.tls_version)

            if self._has_custom_cert_config(config):
                if not (config.ssl_ca.strip() and config.ssl_cert.strip() and config.ssl_key.strip()):
                    raise ValueError(
                        f"When using custom TLS certificates for '{db_name}', "
                        "all three of ssl-ca, ssl-cert, and ssl-key must be specified."
                    )
                ca_path = self._validate_custom_file("ssl-ca", Path(config.ssl_ca))
                cert_path = self._validate_custom_file("ssl-cert", Path(config.ssl_cert))
                key_path = self._validate_custom_file("ssl-key", Path(config.ssl_key))
                return TlsBundle(ca_path, cert_path, key_path, None, None, tls_version, True)

            required_display_sans = self.build_server_sans(config.ip, config.ssl_san)
            required_canonical_sans = self._canonical_san_set(required_display_sans)

            ca_cert = self.ca_cert_path
            ca_key = self.ca_key_path
            client_cert = self.shared_client_cert_path
            client_key = self.shared_client_key_path
            db_certs_dir = self.get_db_certs_dir(db_name)
            server_cert = self.get_db_server_cert_path(db_name)
            server_key = self.get_db_server_key_path(db_name)
            db_client_cert = self.get_db_client_cert_path(db_name)
            db_client_key = self.get_db_client_key_path(db_name)

            self._assert_managed_path_safe(self.certs_dir, ca_cert)
            self._assert_managed_path_safe(self.certs_dir, ca_key)
            self._assert_managed_path_safe(self.certs_dir, client_cert)
            self._assert_managed_path_safe(self.certs_dir, client_key)
            self._assert_managed_path_safe(self.databases_dir, server_cert)
            self._assert_managed_path_safe(self.databases_dir, server_key)
            self._assert_managed_path_safe(self.databases_dir, db_client_cert)
            self._assert_managed_path_safe(self.databases_dir, db_client_key)

            ca_created = False
            openssl: str | None = None
            if not ca_cert.is_file() or not ca_key.is_file():
                if ca_cert.is_file() and not ca_key.is_file():
                    raise RuntimeError(
                        f"Found Root CA certificate '{ca_cert}' without its private key '{ca_key}'. "
                        "Restore ca-key.pem or remove ca.pem to regenerate the Root CA."
                    )
                openssl = self._require_openssl()
                self._generate_root_ca(openssl, ca_cert, ca_key)
                ca_created = True
                print(f"[TLS] Generated shared Root CA: {ca_cert}")
            elif not self._is_valid_ca_cert(ca_cert, ca_key):
                print(
                    f"[TLS] WARNING: Existing Root CA '{ca_cert}' is invalid, expired, or does not match "
                    f"'{ca_key}'. Regenerating Root CA and leaf certificates..."
                )
                openssl = self._require_openssl()
                self._generate_root_ca(openssl, ca_cert, ca_key)
                ca_created = True
                print(f"[TLS] Regenerated shared Root CA: {ca_cert}")
            else:
                secure_path(self.certs_dir, is_dir=True)
                secure_path(ca_cert, is_dir=False)
                secure_path(ca_key, is_dir=False)

            if (
                ca_created
                or not client_cert.is_file()
                or not client_key.is_file()
                or not self._is_valid_leaf_cert(client_cert, client_key, ca_cert, None)
            ):
                if openssl is None:
                    openssl = self._require_openssl()
                self._generate_client_cert(openssl, ca_cert, ca_key, client_cert, client_key, "dbc-client")
                print(f"[TLS] Generated shared PKCS#8 mTLS client certificate: {client_cert}")
            else:
                secure_path(self.shared_client_dir, is_dir=True)
                secure_path(client_cert, is_dir=False)
                secure_path(client_key, is_dir=False)

            needs_server = (
                ca_created
                or not server_cert.is_file()
                or not server_key.is_file()
                or not self._is_valid_leaf_cert(server_cert, server_key, ca_cert, required_canonical_sans)
            )
            if needs_server:
                if openssl is None:
                    openssl = self._require_openssl()
                had_existing = server_cert.is_file()
                self._generate_server_cert(
                    openssl, ca_cert, ca_key, server_cert, server_key, f"dbc-{db_name}", required_display_sans
                )
                if had_existing:
                    print(
                        f"[TLS] Updated server certificate SANs/validity for '{db_name}': "
                        + ", ".join(required_display_sans)
                    )
                else:
                    print(f"[TLS] Generated server certificate for '{db_name}': {server_cert}")
            else:
                secure_path(db_certs_dir, is_dir=True)
                secure_path(server_cert, is_dir=False)
                secure_path(server_key, is_dir=False)

            has_db_client = db_client_cert.is_file() or db_client_key.is_file()
            if has_db_client:
                needs_db_client = (
                    ca_created
                    or not db_client_cert.is_file()
                    or not db_client_key.is_file()
                    or not self._is_valid_leaf_cert(db_client_cert, db_client_key, ca_cert, None)
                )
                if needs_db_client:
                    if openssl is None:
                        openssl = self._require_openssl()
                    self._generate_client_cert(
                        openssl, ca_cert, ca_key, db_client_cert, db_client_key, f"dbc-client-{db_name}"
                    )
                    print(
                        f"[TLS] Regenerated per-DB PKCS#8 mTLS client certificate for '{db_name}': {db_client_cert}"
                    )
                else:
                    secure_path(db_client_cert, is_dir=False)
                    secure_path(db_client_key, is_dir=False)

            return TlsBundle(
                ca_cert,
                server_cert,
                server_key,
                db_client_cert if has_db_client else client_cert,
                db_client_key if has_db_client else client_key,
                tls_version,
                False,
            )

    def rotate_database_tls(
        self,
        db_name: str,
        config: DatabaseConfig,
        rotate_shared_client: bool = False,
        per_db_client: bool = False,
    ) -> TlsBundle:
        with self._lock:
            self.validate_db_name(db_name)
            tls_version = self.validate_tls_version(config.tls_version)

            if self._has_custom_cert_config(config):
                raise RuntimeError(
                    f"Database '{db_name}' uses custom PEM paths (ssl-ca/ssl-cert/ssl-key). "
                    "Rotate custom certificates externally."
                )

            openssl = self._require_openssl()
            required_display_sans = self.build_server_sans(config.ip, config.ssl_san)

            ca_cert = self.ca_cert_path
            ca_key = self.ca_key_path
            client_cert = self.shared_client_cert_path
            client_key = self.shared_client_key_path
            server_cert = self.get_db_server_cert_path(db_name)
            server_key = self.get_db_server_key_path(db_name)
            db_client_cert = self.get_db_client_cert_path(db_name)
            db_client_key = self.get_db_client_key_path(db_name)

            self._assert_managed_path_safe(self.certs_dir, ca_cert)
            self._assert_managed_path_safe(self.certs_dir, ca_key)
            self._assert_managed_path_safe(self.certs_dir, client_cert)
            self._assert_managed_path_safe(self.certs_dir, client_key)
            self._assert_managed_path_safe(self.databases_dir, server_cert)
            self._assert_managed_path_safe(self.databases_dir, server_key)
            self._assert_managed_path_safe(self.databases_dir, db_client_cert)
            self._assert_managed_path_safe(self.databases_dir, db_client_key)

            ca_regenerated = False
            if not ca_cert.is_file() or not ca_key.is_file():
                if ca_cert.is_file():
                    raise RuntimeError(f"Root CA certificate exists without ca-key.pem: {ca_key}")
                self._generate_root_ca(openssl, ca_cert, ca_key)
                ca_regenerated = True
                print(f"[TLS] Generated shared Root CA: {ca_cert}")
            elif not self._is_valid_ca_cert(ca_cert, ca_key):
                print(
                    f"[TLS] WARNING: Existing Root CA '{ca_cert}' is invalid, expired, or does not match "
                    f"'{ca_key}'. Regenerating Root CA..."
                )
                self._generate_root_ca(openssl, ca_cert, ca_key)
                ca_regenerated = True
                print(f"[TLS] Regenerated shared Root CA: {ca_cert}")

            self._generate_server_cert(
                openssl, ca_cert, ca_key, server_cert, server_key, f"dbc-{db_name}", required_display_sans
            )
            suffix = "." if ca_regenerated else " (Root CA kept unchanged)."
            print(f"[TLS] Rotated server certificate for '{db_name}'{suffix}")

            if (
                rotate_shared_client
                or ca_regenerated
                or not client_cert.is_file()
                or not client_key.is_file()
                or not self._is_valid_leaf_cert(client_cert, client_key, ca_cert, None)
            ):
                self._generate_client_cert(openssl, ca_cert, ca_key, client_cert, client_key, "dbc-client")
                print(f"[TLS] Generated/rotated shared client certificate: {client_cert}")

            eff_client_cert = client_cert
            eff_client_key = client_key
            if per_db_client:
                self._generate_client_cert(
                    openssl, ca_cert, ca_key, db_client_cert, db_client_key, f"dbc-client-{db_name}"
                )
                print(f"[TLS] Generated/rotated per-DB PKCS#8 client certificate for '{db_name}': {db_client_cert}")
                eff_client_cert = db_client_cert
                eff_client_key = db_client_key
            elif db_client_cert.is_file() or db_client_key.is_file():
                if (
                    ca_regenerated
                    or not db_client_cert.is_file()
                    or not db_client_key.is_file()
                    or not self._is_valid_leaf_cert(db_client_cert, db_client_key, ca_cert, None)
                ):
                    self._generate_client_cert(
                        openssl, ca_cert, ca_key, db_client_cert, db_client_key, f"dbc-client-{db_name}"
                    )
                    print(f"[TLS] Regenerated per-DB PKCS#8 client certificate for '{db_name}': {db_client_cert}")
                eff_client_cert = db_client_cert
                eff_client_key = db_client_key

            return TlsBundle(ca_cert, server_cert, server_key, eff_client_cert, eff_client_key, tls_version, False)

    def rotate_shared_client_cert(self) -> Path:
        with self._lock:
            openssl = self._require_openssl()
            ca_cert = self.ca_cert_path
            ca_key = self.ca_key_path
            client_cert = self.shared_client_cert_path
            client_key = self.shared_client_key_path

            self._assert_managed_path_safe(self.certs_dir, ca_cert)
            self._assert_managed_path_safe(self.certs_dir, ca_key)
            self._assert_managed_path_safe(self.certs_dir, client_cert)
            self._assert_managed_path_safe(self.certs_dir, client_key)

            if not ca_cert.is_file() or not ca_key.is_file():
                if ca_cert.is_file():
                    raise RuntimeError(f"Root CA certificate exists without ca-key.pem: {ca_key}")
                self._generate_root_ca(openssl, ca_cert, ca_key)
                print(f"[TLS] Generated shared Root CA: {ca_cert}")
            elif not self._is_valid_ca_cert(ca_cert, ca_key):
                self._generate_root_ca(openssl, ca_cert, ca_key)
                print(f"[TLS] Regenerated shared Root CA: {ca_cert}")

            self._generate_client_cert(openssl, ca_cert, ca_key, client_cert, client_key, "dbc-client")
            print(f"[TLS] Rotated shared PKCS#8 mTLS client certificate: {client_cert}")
            return client_cert

    def describe_database_tls_status(self, db_name: str, config: DatabaseConfig) -> TlsStatus:
        error: str | None = None
        expected_sans: list[str] = []
        try:
            tls_version = self.validate_tls_version(config.tls_version)
            expected_sans = self.build_server_sans(config.ip, config.ssl_san)
        except Exception as e:
            tls_version = config.tls_version
            error = str(e)

        custom = self._has_custom_cert_config(config)
        ca_path = (Path(config.ssl_ca).resolve() if config.ssl_ca.strip() else None) if custom else self.ca_cert_path
        server_cert_path = (
            (Path(config.ssl_cert).resolve() if config.ssl_cert.strip() else None)
            if custom
            else self.get_db_server_cert_path(db_name)
        )
        server_key_path = (
            (Path(config.ssl_key).resolve() if config.ssl_key.strip() else None)
            if custom
            else self.get_db_server_key_path(db_name)
        )
        db_client_cert = self.get_db_client_cert_path(db_name)
        db_client_key = self.get_db_client_key_path(db_name)
        if custom:
            client_cert_path = None
            client_key_path = None
        elif db_client_cert.is_file() and db_client_key.is_file():
            client_cert_path = db_client_cert
            client_key_path = db_client_key
        else:
            client_cert_path = self.shared_client_cert_path
            client_key_path = self.shared_client_key_path

        return TlsStatus(
            db_name=db_name,
            enabled=config.ssl,
            custom_certs=custom,
            tls_version=tls_version,
            require_secure_transport=config.require_secure_transport,
            require_x509=config.require_x509,
            ca_path=ca_path,
            server_cert_path=server_cert_path,
            server_key_path=server_key_path,
            client_cert_path=client_cert_path,
            client_key_path=client_key_path,
            ca_info=self._safe_inspect(ca_path),
            server_info=self._safe_inspect(server_cert_path),
            client_info=self._safe_inspect(client_cert_path),
            expected_sans=expected_sans,
            error=error,
        )

    @classmethod
    def _safe_inspect(cls, cert_path: Path | None) -> CertInfo | None:
        if cert_path is None or cert_path.is_symlink() or not cert_path.is_file():
            return None
        try:
            return cls.inspect_certificate(cert_path)
        except Exception:
            return None

    _MONTHS = {
        "jan": 1,
        "feb": 2,
        "mar": 3,
        "apr": 4,
        "may": 5,
        "jun": 6,
        "jul": 7,
        "aug": 8,
        "sep": 9,
        "oct": 10,
        "nov": 11,
        "dec": 12,
    }

    @classmethod
    def _parse_openssl_date(cls, raw_date: str) -> datetime | None:
        tokens = raw_date.strip().split()
        if len(tokens) < 4:
            return None
        try:
            month = cls._MONTHS[tokens[0].lower()[:3]]
            day = int(tokens[1])
            hh, mm, ss = (int(x) for x in tokens[2].split(":"))
            year = int(tokens[3])
            return datetime(year, month, day, hh, mm, ss, tzinfo=timezone.utc)
        except (KeyError, ValueError):
            return None

    @classmethod
    def inspect_certificate(cls, cert_path: Path) -> CertInfo:
        openssl = cls.find_openssl_executable()
        if openssl:
            res = subprocess.run(
                [openssl, "x509", "-in", str(cert_path), "-noout", "-subject", "-enddate", "-text"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"Failed to inspect certificate '{cert_path}': {(res.stderr or res.stdout).strip()}")
            subject = ""
            not_after: datetime | None = None
            display_sans: list[str] = []
            lines = res.stdout.splitlines()
            for idx, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("subject="):
                    subject = stripped[len("subject="):].strip()
                elif stripped.startswith("Subject:"):
                    subject = stripped[len("Subject:"):].strip()
                elif stripped.startswith("notAfter="):
                    not_after = cls._parse_openssl_date(stripped[len("notAfter="):])
                elif stripped.startswith("X509v3 Subject Alternative Name:") and idx + 1 < len(lines):
                    san_line = lines[idx + 1].strip()
                    for part in san_line.split(","):
                        item = part.strip()
                        if item.startswith("DNS:"):
                            display_sans.append(f"DNS:{item[4:].strip()}")
                        elif item.startswith("IP Address:"):
                            display_sans.append(f"IP:{item[len('IP Address:'):].strip()}")
            return CertInfo(cert_path, subject, not_after, display_sans, cls._canonical_san_set(display_sans))

        # Pure-stdlib fallback when openssl CLI is unavailable
        decode_cert_fn = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if not callable(decode_cert_fn):
            raise RuntimeError(f"Cannot inspect certificate '{cert_path}': openssl CLI is not available.")
        raw_decoded = decode_cert_fn(str(cert_path))
        if not isinstance(raw_decoded, dict):
            raise RuntimeError(f"Cannot inspect certificate '{cert_path}': invalid decoded certificate format.")
        decoded: dict[Any, Any] = raw_decoded
        subject_parts = [f"{k}={v}" for rdn in decoded.get("subject", ()) for k, v in rdn]
        not_after_raw = decoded.get("notAfter")
        not_after = cls._parse_openssl_date(not_after_raw) if isinstance(not_after_raw, str) else None
        display_sans = []
        for s_type, s_val in decoded.get("subjectAltName", ()):
            if s_type == "DNS":
                display_sans.append(f"DNS:{s_val}")
            elif s_type == "IP Address":
                display_sans.append(f"IP:{s_val}")
        return CertInfo(
            cert_path,
            ", ".join(subject_parts),
            not_after,
            display_sans,
            cls._canonical_san_set(display_sans),
        )

    @classmethod
    def _key_matches_certificate(cls, key_path: Path, cert_path: Path) -> bool:
        try:
            if key_path.stat().st_size == 0 or cert_path.stat().st_size == 0:
                return False
            openssl = cls.find_openssl_executable()
            if not openssl:
                return True
            r_key = subprocess.run(
                [openssl, "pkey", "-in", str(key_path), "-pubout"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            r_cert = subprocess.run(
                [openssl, "x509", "-in", str(cert_path), "-pubkey", "-noout"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            key_pub = (r_key.stdout or "").replace("\r\n", "\n").strip()
            cert_pub = (r_cert.stdout or "").replace("\r\n", "\n").strip()
            return r_key.returncode == 0 and r_cert.returncode == 0 and bool(key_pub) and key_pub == cert_pub
        except Exception:
            return False

    @classmethod
    def _is_valid_ca_cert(cls, ca_cert_path: Path, ca_key_path: Path) -> bool:
        try:
            if ca_cert_path.stat().st_size == 0 or ca_key_path.stat().st_size == 0:
                return False
            info = cls.inspect_certificate(ca_cert_path)
            if info.not_after is None or info.not_after < datetime.now(timezone.utc) + cls.RENEW_BEFORE:
                return False
            openssl = cls.find_openssl_executable()
            if openssl:
                r = subprocess.run(
                    [openssl, "x509", "-in", str(ca_cert_path), "-noout", "-text"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if r.returncode != 0 or "CA:TRUE" not in r.stdout:
                    return False
            return cls._key_matches_certificate(ca_key_path, ca_cert_path)
        except Exception:
            return False

    @classmethod
    def _is_valid_leaf_cert(
        cls,
        cert_path: Path,
        key_path: Path,
        ca_cert_path: Path,
        required_canonical_sans: set[str] | None,
    ) -> bool:
        try:
            if cert_path.stat().st_size == 0 or key_path.stat().st_size == 0:
                return False
            info = cls.inspect_certificate(cert_path)
            if info.not_after is None or info.not_after < datetime.now(timezone.utc) + cls.RENEW_BEFORE:
                return False
            if required_canonical_sans is not None and info.canonical_sans != required_canonical_sans:
                return False
            openssl = cls.find_openssl_executable()
            if openssl:
                res = subprocess.run(
                    [openssl, "verify", "-CAfile", str(ca_cert_path), str(cert_path)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if res.returncode != 0:
                    return False
            return cls._key_matches_certificate(key_path, cert_path)
        except Exception:
            return False

    def _ensure_secure_dir(self, directory: Path) -> None:
        self._assert_not_symlink(directory)
        directory.mkdir(parents=True, exist_ok=True)
        secure_path(directory, is_dir=True)

    def _atomic_replace(self, src: Path, target: Path) -> None:
        self._assert_not_symlink(target)
        os.replace(src, target)

    @staticmethod
    def _mktemp_in(directory: Path, prefix: str, suffix: str) -> Path:
        fd, name = tempfile.mkstemp(prefix=prefix, suffix=suffix, dir=str(directory))
        os.close(fd)
        p = Path(name)
        secure_path(p, is_dir=False)
        return p

    @staticmethod
    def _run_openssl(openssl: str, *args: str) -> None:
        res = subprocess.run(
            [openssl, *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if res.returncode != 0:
            details = (res.stderr or res.stdout or "").strip()
            subcmd = args[0] if args else ""
            raise RuntimeError(
                f"openssl {subcmd} failed (exit {res.returncode})" + (f": {details}" if details else "")
            )

    def _generate_root_ca(self, openssl: str, ca_cert: Path, ca_key: Path) -> None:
        self._ensure_secure_dir(self.certs_dir)
        tmp_raw = self._mktemp_in(self.certs_dir, ".ca_raw_", ".pem")
        tmp_key = self._mktemp_in(self.certs_dir, ".ca_key_", ".pem")
        tmp_cert = self._mktemp_in(self.certs_dir, ".ca_cert_", ".pem")
        tmp_cnf = create_secure_temp_file("dbc_ca_", ".cnf")
        try:
            tmp_cnf.write_text(
                "[req]\n"
                "distinguished_name = dn\n"
                "x509_extensions = v3_ca\n"
                "prompt = no\n"
                "[dn]\n"
                "CN = DBC Root CA\n"
                "O = Database Creator\n"
                "[v3_ca]\n"
                "basicConstraints = critical,CA:TRUE\n"
                "keyUsage = critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier = hash\n"
                "authorityKeyIdentifier = keyid:always\n",
                encoding="utf-8",
            )
            self._run_openssl(openssl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(tmp_raw))
            self._run_openssl(openssl, "pkcs8", "-topk8", "-nocrypt", "-in", str(tmp_raw), "-out", str(tmp_key))
            self._run_openssl(
                openssl,
                "req",
                "-new",
                "-x509",
                "-sha384",
                "-days",
                str(self.CA_VALIDITY_DAYS),
                "-key",
                str(tmp_key),
                "-out",
                str(tmp_cert),
                "-config",
                str(tmp_cnf),
            )
            self._atomic_replace(tmp_key, ca_key)
            self._atomic_replace(tmp_cert, ca_cert)
            secure_path(ca_key, is_dir=False)
            secure_path(ca_cert, is_dir=False)
        finally:
            for p in (tmp_raw, tmp_key, tmp_cert, tmp_cnf):
                p.unlink(missing_ok=True)

    def _generate_server_cert(
        self,
        openssl: str,
        ca_cert: Path,
        ca_key: Path,
        cert_out: Path,
        key_out: Path,
        common_name: str,
        display_sans: list[str],
    ) -> None:
        self._ensure_secure_dir(cert_out.parent)
        self._generate_signed_leaf(
            openssl,
            ca_cert,
            ca_key,
            cert_out,
            key_out,
            common_name,
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            f"subjectAltName = {','.join(display_sans)}\n",
        )

    def _generate_client_cert(
        self,
        openssl: str,
        ca_cert: Path,
        ca_key: Path,
        cert_out: Path,
        key_out: Path,
        common_name: str,
    ) -> None:
        self._ensure_secure_dir(cert_out.parent)
        self._generate_signed_leaf(
            openssl,
            ca_cert,
            ca_key,
            cert_out,
            key_out,
            common_name,
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature\n"
            "extendedKeyUsage = clientAuth\n",
        )

    @staticmethod
    def _random_positive_serial_hex() -> str:
        raw = bytearray(secrets.token_bytes(16))
        raw[0] = (raw[0] & 0x7F) | 0x40
        return raw.hex().upper()

    def _generate_signed_leaf(
        self,
        openssl: str,
        ca_cert: Path,
        ca_key: Path,
        cert_out: Path,
        key_out: Path,
        common_name: str,
        extensions_block: str,
    ) -> None:
        parent = cert_out.parent
        tmp_raw = self._mktemp_in(parent, ".raw_", ".pem")
        tmp_key = self._mktemp_in(parent, ".key_", ".pem")
        tmp_cert = self._mktemp_in(parent, ".cert_", ".pem")
        tmp_req_cnf = create_secure_temp_file("dbc_req_", ".cnf")
        tmp_ext_cnf = create_secure_temp_file("dbc_ext_", ".cnf")
        tmp_csr = create_secure_temp_file("dbc_leaf_", ".csr")
        tmp_srl = create_secure_temp_file("dbc_srl_", ".srl")
        try:
            safe_cn = re.sub(r"[^a-zA-Z0-9._-]", "_", common_name)[:64]
            tmp_req_cnf.write_text(
                "[req]\n"
                "distinguished_name = dn\n"
                "prompt = no\n"
                "[dn]\n"
                f"CN = {safe_cn}\n"
                "O = Database Creator\n",
                encoding="utf-8",
            )
            tmp_ext_cnf.write_text(extensions_block, encoding="utf-8")
            tmp_srl.write_text(f"{self._random_positive_serial_hex()}\n", encoding="utf-8")

            self._run_openssl(openssl, "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(tmp_raw))
            self._run_openssl(openssl, "pkcs8", "-topk8", "-nocrypt", "-in", str(tmp_raw), "-out", str(tmp_key))
            self._run_openssl(
                openssl,
                "req",
                "-new",
                "-sha384",
                "-key",
                str(tmp_key),
                "-out",
                str(tmp_csr),
                "-config",
                str(tmp_req_cnf),
            )
            self._run_openssl(
                openssl,
                "x509",
                "-req",
                "-sha384",
                "-days",
                str(self.LEAF_VALIDITY_DAYS),
                "-in",
                str(tmp_csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAserial",
                str(tmp_srl),
                "-out",
                str(tmp_cert),
                "-extfile",
                str(tmp_ext_cnf),
            )
            self._atomic_replace(tmp_key, key_out)
            self._atomic_replace(tmp_cert, cert_out)
            secure_path(key_out, is_dir=False)
            secure_path(cert_out, is_dir=False)
        finally:
            for p in (tmp_raw, tmp_key, tmp_cert, tmp_req_cnf, tmp_ext_cnf, tmp_csr, tmp_srl):
                p.unlink(missing_ok=True)
