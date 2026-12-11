"""PKI, ECDSA P-256 Certificate Authority, mTLS SSLContext builders, and Trusted Device Store."""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Any


class PKIError(Exception):
    """Raised when certificate generation, signing, or validation fails."""


def _run_openssl(args: list[str], input_bytes: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(
            ["openssl", *args],
            input=input_bytes,
            capture_output=True,
            check=True,
        )
        return proc.stdout
    except FileNotFoundError as exc:
        raise PKIError("OpenSSL CLI ('openssl') is required but was not found on PATH.") from exc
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

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.pki_dir = state_dir / "pki"
        self.ca_key = self.pki_dir / "ca.key"
        self.ca_cert = self.pki_dir / "ca.crt"
        self.server_key = self.pki_dir / "pc.key"
        self.server_cert = self.pki_dir / "pc.crt"
        self.trusted_store = TrustedDeviceStore(state_dir / "trusted_devices.json")

    def is_initialized(self) -> bool:
        return all(
            p.exists()
            for p in (self.ca_key, self.ca_cert, self.server_key, self.server_cert)
        )

    def ca_fingerprint(self) -> str:
        return cert_file_fingerprint_sha256(self.ca_cert)

    def server_fingerprint(self) -> str:
        return cert_file_fingerprint_sha256(self.server_cert)

    def init_pki(
        self,
        pc_name: str | None = None,
        extra_hosts: list[str] | None = None,
        force: bool = False,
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

        return {
            "ca_fingerprint": self.ca_fingerprint(),
            "server_fingerprint": self.server_fingerprint(),
        }

    def sign_client_csr(self, csr_pem: bytes, device_name: str, days: int = 1825) -> tuple[bytes, str]:
        """Validate and sign an Android client CSR using the local CA, returning (cert_pem, sha256)."""
        if not self.is_initialized():
            raise PKIError("PKI is not initialized. Run 'aegislink init' first.")
        if b"BEGIN CERTIFICATE REQUEST" not in csr_pem:
            raise PKIError("Invalid PEM CSR.")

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

            _run_openssl(
                [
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
            )

            cert_pem = cert_file.read_bytes()
            fp = cert_fingerprint_sha256(cert_pem_to_der(cert_pem))
            self.trusted_store.add_device(fp, device_name)
            return cert_pem, fp

    def generate_client_key_and_csr(self, device_name: str) -> tuple[bytes, bytes]:
        """Utility for tests/CLI clients: generate ECDSA P-256 private key PEM and CSR PEM."""
        safe_cn = device_name.replace("/", "_")[:60] or "Android-Client"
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
        ctx.load_cert_chain(certfile=str(self.server_cert), keyfile=str(self.server_key))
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
