"""Ephemeral one-time TLS pairing server for enrolling Android devices."""

from __future__ import annotations

import asyncio
import hmac
import json
import secrets
import socket
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from .pki import PKIError, PKIManager, detect_local_sans


@dataclass
class PairingSession:
    token: str
    host: str
    tunnel_port: int
    pair_port: int
    server_fingerprint: str
    ca_fingerprint: str
    pc_name: str
    expires_at: float
    completed: bool = False

    def pairing_uri(self) -> str:
        params = urllib.parse.urlencode(
            {
                "host": self.host,
                "port": str(self.tunnel_port),
                "pair_port": str(self.pair_port),
                "fp": self.server_fingerprint,
                "ca": self.ca_fingerprint,
                "token": self.token,
                "name": self.pc_name,
            }
        )
        return f"aegislink://pair?{params}"


def _pick_default_host(explicit_host: str | None) -> str:
    if explicit_host:
        return explicit_host
    _, ips = detect_local_sans()
    for ip in ips:
        if not ip.startswith("127.") and ":" not in ip:
            return ip
    return "127.0.0.1"


class PairingServer:
    """Short-lived TLS 1.3 enrollment endpoint that signs one CSR using a one-time token.

    Protocol (line-delimited JSON over TLS 1.3):
      Client -> Server:
        {"token": "<hex>", "device_name": "Pixel 9", "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----..."}
      Server -> Client:
        {"ok": true, "client_cert_pem": "...", "ca_cert_pem": "...", "fingerprint": "...", "pc_name": "..."}
        or
        {"ok": false, "error": "..."}
    """

    def __init__(
        self,
        pki: PKIManager,
        bind_host: str = "0.0.0.0",
        pair_port: int = 8444,
        tunnel_port: int = 8443,
        advertise_host: str | None = None,
        pc_name: str | None = None,
        ttl_seconds: int = 300,
        advertise_pair_port: int | None = None,
    ) -> None:
        self.pki = pki
        self.bind_host = bind_host
        self.pair_port = pair_port
        self.tunnel_port = tunnel_port
        self.advertise_host = _pick_default_host(advertise_host)
        self.pc_name = pc_name or socket.gethostname() or "AegisLink-PC"
        self.ttl_seconds = ttl_seconds
        # Public pairing port when behind a tunnel (e.g. ngrok); defaults to the bound port.
        self.advertise_pair_port = advertise_pair_port
        self._server: asyncio.AbstractServer | None = None
        self._done_event = asyncio.Event()
        self.paired_result: dict[str, Any] | None = None
        self.session: PairingSession | None = None

    async def start(self) -> PairingSession:
        ssl_ctx = self.pki.create_server_ssl_context(require_client_cert=False)
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.bind_host,
            port=self.pair_port,
            ssl=ssl_ctx,
            limit=65536,
        )
        actual_port = self._server.sockets[0].getsockname()[1]
        self.bound_pair_port = actual_port
        self.session = PairingSession(
            token=secrets.token_hex(32),
            host=self.advertise_host,
            tunnel_port=self.tunnel_port,
            pair_port=self.advertise_pair_port or actual_port,
            server_fingerprint=self.pki.server_fingerprint(),
            ca_fingerprint=self.pki.ca_fingerprint(),
            pc_name=self.pc_name,
            expires_at=time.monotonic() + self.ttl_seconds,
        )
        return self.session

    async def wait_for_pairing(self) -> dict[str, Any] | None:
        if not self.session:
            raise RuntimeError("PairingServer.start() must be called first")
        remaining = max(0.0, self.session.expires_at - time.monotonic())
        try:
            await asyncio.wait_for(self._done_event.wait(), timeout=remaining)
            return self.paired_result
        except asyncio.TimeoutError:
            return None
        finally:
            await self.stop()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not raw_line:
                return
            req = json.loads(raw_line.decode("utf-8"))
            resp = self._process_enrollment(req)
            writer.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
            await writer.drain()
            if resp.get("ok"):
                self._done_event.set()
        except Exception as exc:
            err = {"ok": False, "error": f"Enrollment error: {exc}"}
            try:
                writer.write((json.dumps(err) + "\n").encode("utf-8"))
                await writer.drain()
            except OSError:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    def _process_enrollment(self, req: Any) -> dict[str, Any]:
        if not isinstance(req, dict):
            return {"ok": False, "error": "Invalid request payload"}
        if self.session is None or self.session.completed:
            return {"ok": False, "error": "Pairing session already completed"}
        if time.monotonic() > self.session.expires_at:
            return {"ok": False, "error": "Pairing token expired"}

        provided_token = str(req.get("token", ""))
        if not hmac.compare_digest(provided_token, self.session.token):
            return {"ok": False, "error": "Invalid pairing token"}

        # If the PC's keys are passphrase-protected, require the Android app to supply it once during enrollment
        if self.pki.has_encrypted_keys() and self.pki.passphrase:
            provided_pw = str(req.get("passphrase", ""))
            if not provided_pw or not hmac.compare_digest(provided_pw, self.pki.passphrase):
                return {
                    "ok": False,
                    "error": "PC key passphrase is required (or incorrect). Enter the passphrase in the Pairing tab.",
                }

        device_name = str(req.get("device_name", "Android Device")).strip()[:64] or "Android Device"
        csr_pem_str = str(req.get("csr_pem", ""))
        if len(csr_pem_str) > 16384:
            return {"ok": False, "error": "CSR too large"}

        try:
            cert_pem, fp = self.pki.sign_client_csr(csr_pem_str.encode("utf-8"), device_name)
        except PKIError as exc:
            return {"ok": False, "error": str(exc)}

        # Invalidate one-time token immediately after successful enrollment
        self.session.completed = True
        self.paired_result = {
            "device_name": device_name,
            "fingerprint": fp,
        }
        return {
            "ok": True,
            "client_cert_pem": cert_pem.decode("ascii"),
            "ca_cert_pem": self.pki.ca_cert.read_text(encoding="ascii"),
            "fingerprint": fp,
            "pc_name": self.pc_name,
        }
