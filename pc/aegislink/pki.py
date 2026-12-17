"""PKI, ECDSA P-256 Certificate Authority, mTLS SSLContext builders, and Trusted Device Store."""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import ipaddress
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


class PKIError(Exception):
    """Raised when certificate generation, signing, or validation fails."""


def _find_openssl() -> str | None:
    """Locate the OpenSSL CLI, including common Windows install paths not on PATH."""
    env_bin = os.environ.get("AEGISLINK_OPENSSL")
    if env_bin and Path(env_bin).is_file():
        return env_bin

    found = shutil.which("openssl")
    if found:
        return found

    if sys.platform == "win32":
        candidates: list[Path] = []
        git_bin = shutil.which("git")
        if git_bin:
            # e.g. C:\Program Files\Git\cmd\git.exe -> C:\Program Files\Git\usr\bin\openssl.exe
            git_root = Path(git_bin).resolve().parent.parent
            candidates.extend(
                [
                    git_root / "usr" / "bin" / "openssl.exe",
                    git_root / "mingw64" / "bin" / "openssl.exe",
                ]
            )
        for env_var in ("ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(env_var)
            if base:
                b = Path(base)
                candidates.extend(
                    [
                        b / "Git" / "usr" / "bin" / "openssl.exe",
                        b / "Git" / "mingw64" / "bin" / "openssl.exe",
                        b / "OpenSSL-Win64" / "bin" / "openssl.exe",
                        b / "OpenSSL-Win32" / "bin" / "openssl.exe",
                        b / "OpenSSL" / "bin" / "openssl.exe",
                    ]
                )
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            candidates.append(Path(local_app) / "Programs" / "Git" / "usr" / "bin" / "openssl.exe")
        user_profile = os.environ.get("USERPROFILE")
        if user_profile:
            candidates.append(Path(user_profile) / "scoop" / "shims" / "openssl.exe")
        candidates.extend(
            [
                Path(r"C:\OpenSSL-Win64\bin\openssl.exe"),
                Path(r"C:\ProgramData\chocolatey\bin\openssl.exe"),
                Path(r"C:\msys64\usr\bin\openssl.exe"),
            ]
        )
        for path in candidates:
            if path.is_file():
                return str(path)

    return None


def _has_cryptography() -> bool:
    try:
        import cryptography.x509  # noqa: F401

        return True
    except ImportError:
        return False


def is_pem_key_encrypted(path: Path) -> bool:
    """Return True if a PEM private key file is encrypted at rest."""
    if not path.exists():
        return False
    head = path.read_bytes()[:256]
    return b"ENCRYPTED PRIVATE KEY" in head or b"Proc-Type: 4,ENCRYPTED" in head


def _run_openssl(
    args: list[str],
    input_bytes: bytes | None = None,
    extra_env: dict[str, str] | None = None,
) -> bytes:
    openssl_bin = _find_openssl()
    if not openssl_bin:
        raise PKIError(
            "OpenSSL CLI ('openssl') was not found on PATH and the Python 'cryptography' "
            "package is not installed. Install Git for Windows / OpenSSL (or set AEGISLINK_OPENSSL)."
        )
    env = None
    if extra_env:
        env = os.environ.copy()
        env.update(extra_env)
    try:
        proc = subprocess.run(
            [openssl_bin, *args],
            input=input_bytes,
            capture_output=True,
            check=True,
            env=env,
        )
        return proc.stdout
    except FileNotFoundError as exc:
        raise PKIError(f"OpenSSL CLI ('{openssl_bin}') could not be executed.") from exc
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace").strip()
        raise PKIError(f"OpenSSL failed ({' '.join(args[:3])}): {stderr}") from exc


def cert_pem_to_der(cert_pem: bytes) -> bytes:
    """Convert a PEM-encoded X.509 certificate to DER bytes."""
    return ssl.PEM_cert_to_DER_cert(cert_pem.decode("ascii"))


def cert_fingerprint_sha256(cert_der: bytes) -> str:
    """Return lowercase colon-free SHA-256 hex digest of a DER-encoded X.509 certificate."""
    return hashlib.sha256(cert_der).hexdigest()


def cert_file_fingerprint_sha256(cert_path: Path) -> str:
    """Compute SHA-256 hex digest of a PEM certificate file."""
    return cert_fingerprint_sha256(cert_pem_to_der(cert_path.read_bytes()))


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Windows does not support POSIX 0600 modes via os.chmod
        pass


def detect_local_sans(extra_hosts: list[str] | None = None) -> tuple[list[str], list[str]]:
    """Collect DNS names and IP addresses for the server certificate SAN extension."""
    dns_names: set[str] = {"localhost", socket.gethostname()}
    ip_addrs: set[str] = {"127.0.0.1", "::1"}

    # Best-effort primary LAN IP discovery without sending external packets
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip_addrs.add(s.getsockname()[0])
    except OSError:
        pass

    for host in extra_hosts or []:
        host = host.strip()
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
            ip_addrs.add(host)
        except ValueError:
            dns_names.add(host)

    return sorted(dns_names), sorted(ip_addrs)


@dataclasses.dataclass
class TrustedDevice:
    fingerprint: str
    device_name: str
    paired_at: str
    revoked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TrustedDevice":
        return cls(
            fingerprint=str(data["fingerprint"]).lower(),
            device_name=str(data.get("device_name", "Android Device")),
            paired_at=str(data.get("paired_at", "")),
            revoked=bool(data.get("revoked", False)),
        )


class TrustedDeviceStore:
    """Persistent allowlist of paired Android client certificate SHA-256 fingerprints."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._devices: dict[str, TrustedDevice] = {}
        self.reload()

    def reload(self) -> None:
        if not self.path.exists():
            self._devices = {}
            return
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self._devices = {
            fp.lower(): TrustedDevice.from_dict(entry)
            for fp, entry in raw.get("devices", {}).items()
        }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"devices": {fp: dev.to_dict() for fp, dev in self._devices.items()}}
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        _chmod_private(tmp)
        tmp.replace(self.path)

    def add_device(self, fingerprint: str, device_name: str) -> TrustedDevice:
        fp = fingerprint.lower()
        dev = TrustedDevice(
            fingerprint=fp,
            device_name=device_name,
            paired_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            revoked=False,
        )
        self._devices[fp] = dev
        self.save()
        return dev

    def is_trusted(self, fingerprint: str) -> bool:
        self.reload()
        dev = self._devices.get(fingerprint.lower())
        return dev is not None and not dev.revoked

    def get(self, fingerprint: str) -> TrustedDevice | None:
        self.reload()
        return self._devices.get(fingerprint.lower())

    def revoke(self, fingerprint_prefix: str) -> TrustedDevice | None:
        self.reload()
        prefix = fingerprint_prefix.lower()
        matches = [dev for fp, dev in self._devices.items() if fp.startswith(prefix)]
        if len(matches) != 1:
            return None
        matches[0].revoked = True
        self.save()
        return matches[0]

    def list_devices(self) -> list[TrustedDevice]:
        self.reload()
        return list(self._devices.values())


class PKIManager:
    """Manages the local ECDSA P-256 CA and server/client certificates for AegisLink."""

    def __init__(self, state_dir: Path, passphrase: str | None = None) -> None:
        self.state_dir = state_dir
        self.pki_dir = state_dir / "pki"
        self.ca_key = self.pki_dir / "ca.key"
        self.ca_cert = self.pki_dir / "ca.crt"
        self.server_key = self.pki_dir / "pc.key"
        self.server_cert = self.pki_dir / "pc.crt"
        self.trusted_store = TrustedDeviceStore(state_dir / "trusted_devices.json")
        self.passphrase: str | None = passphrase

    def is_initialized(self) -> bool:
        return all(
            p.exists()
            for p in (self.ca_key, self.ca_cert, self.server_key, self.server_cert)
        )

    def has_encrypted_keys(self) -> bool:
        return is_pem_key_encrypted(self.server_key) or is_pem_key_encrypted(self.ca_key)

    def verify_passphrase(self, passphrase: str | None) -> bool:
        """Verify that `passphrase` can decrypt the server (and CA) private keys."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(
                certfile=str(self.server_cert),
                keyfile=str(self.server_key),
                password=passphrase,
            )
            if is_pem_key_encrypted(self.ca_key):
                ca_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ca_ctx.load_cert_chain(
                    certfile=str(self.ca_cert),
                    keyfile=str(self.ca_key),
                    password=passphrase,
                )
            return True
        except (ssl.SSLError, OSError, ValueError, TypeError):
            return False

    def set_passphrase(
        self, new_passphrase: str | None, current_passphrase: str | None = None
    ) -> None:
        """Encrypt, re-encrypt, or decrypt ca.key and pc.key in place without changing certificates."""
        if not self.is_initialized():
            raise PKIError("PKI is not initialized. Run 'aegislink init' first.")
        cur = current_passphrase if current_passphrase is not None else self.passphrase
        for key_path in (self.ca_key, self.server_key):
            self._reencrypt_key_file(key_path, cur, new_passphrase)
        self.passphrase = new_passphrase or None

    def _reencrypt_key_file(
        self, key_path: Path, current_passphrase: str | None, new_passphrase: str | None
    ) -> None:
        encrypted_now = is_pem_key_encrypted(key_path)
        if _find_openssl() is None and _has_cryptography():
            from cryptography.hazmat.primitives import serialization

            pw_in = current_passphrase.encode("utf-8") if (encrypted_now and current_passphrase) else None
            try:
                key = serialization.load_pem_private_key(key_path.read_bytes(), password=pw_in)
            except Exception as exc:
                raise PKIError(f"Failed to decrypt {key_path.name}: {exc}") from exc
            enc = (
                serialization.BestAvailableEncryption(new_passphrase.encode("utf-8"))
                if new_passphrase
                else serialization.NoEncryption()
            )
            fmt = (
                serialization.PrivateFormat.PKCS8
                if new_passphrase
                else serialization.PrivateFormat.TraditionalOpenSSL
            )
            out_bytes = key.private_bytes(serialization.Encoding.PEM, fmt, enc)
        else:
            args = ["pkcs8", "-topk8", "-in", str(key_path)]
            extra_env: dict[str, str] = {}
            if encrypted_now:
                if not current_passphrase:
                    raise PKIError(f"{key_path.name} is encrypted; current passphrase is required.")
                args.extend(["-passin", "env:AEGISLINK_PASS_IN"])
                extra_env["AEGISLINK_PASS_IN"] = current_passphrase
            if new_passphrase:
                args.extend(["-v2", "aes-256-cbc", "-passout", "env:AEGISLINK_PASS_OUT"])
                extra_env["AEGISLINK_PASS_OUT"] = new_passphrase
            else:
                args.append("-nocrypt")
            out_bytes = _run_openssl(args, extra_env=extra_env or None)

        tmp = key_path.with_suffix(".key.tmp")
        tmp.write_bytes(out_bytes)
        _chmod_private(tmp)
        tmp.replace(key_path)

    def ca_fingerprint(self) -> str:
        return cert_file_fingerprint_sha256(self.ca_cert)

    def server_fingerprint(self) -> str:
        return cert_file_fingerprint_sha256(self.server_cert)

    def init_pki(
        self,
        pc_name: str | None = None,
        extra_hosts: list[str] | None = None,
        force: bool = False,
        passphrase: str | None = None,
    ) -> dict[str, str]:
        """Generate a local ECDSA P-256 CA and PC server certificate."""
        if self.is_initialized() and not force:
            return {
                "ca_fingerprint": self.ca_fingerprint(),
                "server_fingerprint": self.server_fingerprint(),
            }

        self.pki_dir.mkdir(parents=True, exist_ok=True)
        cn = (pc_name or socket.gethostname() or "AegisLink-PC").replace("/", "_")
        dns_names, ip_addrs = detect_local_sans(extra_hosts)
        effective_pass = passphrase if passphrase is not None else self.passphrase

        if _find_openssl() is None and _has_cryptography():
            self._init_pki_cryptography(cn, dns_names, ip_addrs)
            if effective_pass:
                self.set_passphrase(effective_pass, current_passphrase=None)
            return {
                "ca_fingerprint": self.ca_fingerprint(),
                "server_fingerprint": self.server_fingerprint(),
            }

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            ca_cfg = tmp / "ca.cnf"
            ca_cfg.write_text(
                "[req]\n"
                "distinguished_name=dn\n"
                "x509_extensions=v3_ca\n"
                "prompt=no\n"
                "[dn]\n"
                f"CN=AegisLink Local CA ({cn})\n"
                "[v3_ca]\n"
                "basicConstraints=critical,CA:TRUE,pathlen:0\n"
                "keyUsage=critical,keyCertSign,cRLSign\n"
                "subjectKeyIdentifier=hash\n",
                encoding="utf-8",
            )

            # 1. Generate ECDSA P-256 CA private key + self-signed CA cert (10 years)
            _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.ca_key)])
            _chmod_private(self.ca_key)
            _run_openssl(
                [
                    "req",
                    "-x509",
                    "-new",
                    "-sha256",
                    "-days",
                    "3650",
                    "-key",
                    str(self.ca_key),
                    "-config",
                    str(ca_cfg),
                    "-extensions",
                    "v3_ca",
                    "-out",
                    str(self.ca_cert),
                ]
            )

            # 2. Generate PC server ECDSA P-256 key + CSR
            _run_openssl(
                ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.server_key)]
            )
            _chmod_private(self.server_key)
            server_csr = tmp / "pc.csr"
            _run_openssl(
                [
                    "req",
                    "-new",
                    "-sha256",
                    "-key",
                    str(self.server_key),
                    "-subj",
                    f"/CN={cn}",
                    "-out",
                    str(server_csr),
                ]
            )

            san_entries = [f"DNS:{d}" for d in dns_names] + [f"IP:{ip}" for ip in ip_addrs]
            server_ext = tmp / "server.ext"
            server_ext.write_text(
                "[v3_server]\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                f"subjectAltName={','.join(san_entries)}\n",
                encoding="utf-8",
            )

            _run_openssl(
                [
                    "x509",
                    "-req",
                    "-sha256",
                    "-days",
                    "1825",
                    "-in",
                    str(server_csr),
                    "-CA",
                    str(self.ca_cert),
                    "-CAkey",
                    str(self.ca_key),
                    "-CAcreateserial",
                    "-extfile",
                    str(server_ext),
                    "-extensions",
                    "v3_server",
                    "-out",
                    str(self.server_cert),
                ]
            )

        if effective_pass:
            self.set_passphrase(effective_pass, current_passphrase=None)

        return {
            "ca_fingerprint": self.ca_fingerprint(),
            "server_fingerprint": self.server_fingerprint(),
        }

    def _init_pki_cryptography(self, cn: str, dns_names: list[str], ip_addrs: list[str]) -> None:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = now - datetime.timedelta(minutes=5)

        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"AegisLink Local CA ({cn})")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        self.ca_key.write_bytes(
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        _chmod_private(self.ca_key)
        self.ca_cert.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

        server_key = ec.generate_private_key(ec.SECP256R1())
        server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        sans: list[x509.GeneralName] = [x509.DNSName(d) for d in dns_names] + [
            x509.IPAddress(ipaddress.ip_address(ip)) for ip in ip_addrs
        ]
        server_cert = (
            x509.CertificateBuilder()
            .subject_name(server_name)
            .issuer_name(ca_name)
            .public_key(server_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(now + datetime.timedelta(days=1825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        self.server_key.write_bytes(
            server_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        _chmod_private(self.server_key)
        self.server_cert.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))

    def _sign_client_csr_cryptography(self, csr_pem: bytes, days: int) -> bytes:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.x509.oid import ExtendedKeyUsageOID

        try:
            csr = x509.load_pem_x509_csr(csr_pem)
        except Exception as exc:
            raise PKIError(f"Invalid PEM CSR: {exc}") from exc
        if not csr.is_signature_valid:
            raise PKIError("CSR signature verification failed.")

        ca_cert = x509.load_pem_x509_certificate(self.ca_cert.read_bytes())
        pw_bytes = self.passphrase.encode("utf-8") if (is_pem_key_encrypted(self.ca_key) and self.passphrase) else None
        try:
            ca_key = serialization.load_pem_private_key(self.ca_key.read_bytes(), password=pw_bytes)
        except Exception as exc:
            raise PKIError(f"Failed to decrypt CA private key: {exc}") from exc
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM)

    def sign_client_csr(self, csr_pem: bytes, device_name: str, days: int = 1825) -> tuple[bytes, str]:
        """Validate and sign an Android client CSR using the local CA, returning (cert_pem, sha256)."""
        if not self.is_initialized():
            raise PKIError("PKI is not initialized. Run 'aegislink init' first.")
        if b"BEGIN CERTIFICATE REQUEST" not in csr_pem:
            raise PKIError("Invalid PEM CSR.")

        if _find_openssl() is None and _has_cryptography():
            cert_pem = self._sign_client_csr_cryptography(csr_pem, days)
            fp = cert_fingerprint_sha256(cert_pem_to_der(cert_pem))
            self.trusted_store.add_device(fp, device_name)
            return cert_pem, fp

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            csr_file = tmp / "client.csr"
            cert_file = tmp / "client.crt"
            ext_file = tmp / "client.ext"

            csr_file.write_bytes(csr_pem)
            # Verify CSR signature before signing
            _run_openssl(["req", "-in", str(csr_file), "-noout", "-verify"])

            ext_file.write_text(
                "[v3_client]\n"
                "basicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=clientAuth\n",
                encoding="utf-8",
            )

            sign_args = [
                "x509",
                "-req",
                "-sha256",
                "-days",
                str(days),
                "-in",
                str(csr_file),
                "-CA",
                str(self.ca_cert),
                "-CAkey",
                str(self.ca_key),
                "-CAcreateserial",
                "-extfile",
                str(ext_file),
                "-extensions",
                "v3_client",
                "-out",
                str(cert_file),
            ]
            extra_env: dict[str, str] | None = None
            if is_pem_key_encrypted(self.ca_key):
                if not self.passphrase:
                    raise PKIError("CA private key is encrypted; passphrase is required to sign client CSR.")
                sign_args.extend(["-passin", "env:AEGISLINK_CA_PASS"])
                extra_env = {"AEGISLINK_CA_PASS": self.passphrase}

            _run_openssl(sign_args, extra_env=extra_env)

            cert_pem = cert_file.read_bytes()
            fp = cert_fingerprint_sha256(cert_pem_to_der(cert_pem))
            self.trusted_store.add_device(fp, device_name)
            return cert_pem, fp

    def generate_client_key_and_csr(self, device_name: str) -> tuple[bytes, bytes]:
        """Utility for tests/CLI clients: generate ECDSA P-256 private key PEM and CSR PEM."""
        safe_cn = device_name.replace("/", "_")[:60] or "Android-Client"
        if _find_openssl() is None and _has_cryptography():
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import NameOID

            key = ec.generate_private_key(ec.SECP256R1())
            csr = (
                x509.CertificateSigningRequestBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, safe_cn)]))
                .sign(key, hashes.SHA256())
            )
            key_pem = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
            return key_pem, csr.public_bytes(serialization.Encoding.PEM)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            key_file = tmp / "client.key"
            csr_file = tmp / "client.csr"
            _run_openssl(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_file)])
            _run_openssl(
                [
                    "req",
                    "-new",
                    "-sha256",
                    "-key",
                    str(key_file),
                    "-subj",
                    f"/CN={safe_cn}",
                    "-out",
                    str(csr_file),
                ]
            )
            return key_file.read_bytes(), csr_file.read_bytes()

    def create_server_ssl_context(self, require_client_cert: bool = True) -> ssl.SSLContext:
        """Build a hardened TLS 1.3 SSLContext for the PC daemon."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        pw = self.passphrase if is_pem_key_encrypted(self.server_key) else None
        try:
            ctx.load_cert_chain(certfile=str(self.server_cert), keyfile=str(self.server_key), password=pw)
        except ssl.SSLError as exc:
            raise PKIError(f"Failed to load server private key (wrong passphrase?): {exc}") from exc
        if require_client_cert:
            ctx.load_verify_locations(cafile=str(self.ca_cert))
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def create_client_ssl_context(self, client_cert: Path, client_key: Path) -> ssl.SSLContext:
        """Build a hardened TLS 1.3 mTLS client SSLContext (used by tests/CLI simulator)."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=str(self.ca_cert))
        ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
        ctx.check_hostname = False  # Pinned strictly to local CA + server cert fingerprint
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx
