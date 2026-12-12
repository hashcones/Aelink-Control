"""Optional ngrok TCP tunnel support.

Exposes the local mTLS daemon (and optionally the one-time pairing port) through
ngrok *TCP* tunnels so a phone can reach the PC across CGNAT / cellular / strict
firewalls without port forwarding.

Security note: ngrok only forwards raw TCP bytes. TLS 1.3 + mTLS terminates on
this PC and the Android app pins the server/CA fingerprints, so ngrok can never
read or tamper with traffic. Unauthenticated phones are still rejected by mTLS.

Requirements:
  * The ``ngrok`` v3 agent installed and on PATH (or pass ``ngrok_bin``).
  * An authtoken configured (``ngrok config add-authtoken <token>``) or exported
    as ``NGROK_AUTHTOKEN``. ngrok requires a verified account for TCP tunnels.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

log = logging.getLogger(__name__)


class NgrokError(RuntimeError):
    pass


@dataclass
class NgrokEndpoint:
    name: str
    local_port: int
    public_host: str
    public_port: int

    @property
    def address(self) -> str:
        return f"{self.public_host}:{self.public_port}"


class NgrokTunnelManager:
    """Runs one ``ngrok`` agent process and creates TCP tunnels via its local API."""

    def __init__(self, ngrok_bin: str | None = None, startup_timeout: float = 20.0) -> None:
        self.ngrok_bin = ngrok_bin or shutil.which("ngrok")
        self.startup_timeout = startup_timeout
        self._proc: asyncio.subprocess.Process | None = None
        self._api: str | None = None
        self._log_task: asyncio.Task | None = None
        self.endpoints: dict[str, NgrokEndpoint] = {}
        self.last_error: str = ""

    async def start(self) -> None:
        if not self.ngrok_bin:
            raise NgrokError(
                "ngrok executable not found. Install it from https://ngrok.com/download "
                "and run `ngrok config add-authtoken <token>` (or pass --ngrok-bin)."
            )
        try:
            self._proc = await asyncio.create_subprocess_exec(
                self.ngrok_bin, "start", "--none", "--log", "stdout", "--log-format", "json",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
        except OSError as exc:
            raise NgrokError(f"Could not launch ngrok ({self.ngrok_bin}): {exc}") from None
        web_addr = await self._wait_for_web_addr()
        self._api = f"http://{web_addr}/api"
        self._log_task = asyncio.create_task(self._drain_logs())

    async def _wait_for_web_addr(self) -> str:
        assert self._proc and self._proc.stdout
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.startup_timeout
        last_err = ""
        while loop.time() < deadline:
            try:
                line = await asyncio.wait_for(self._proc.stdout.readline(), deadline - loop.time())
            except asyncio.TimeoutError:
                break
            if not line:
                break
            try:
                rec = json.loads(line)
            except ValueError:
                last_err = line.decode(errors="replace").strip()
                continue
            if rec.get("lvl") in ("eror", "crit") or rec.get("err") not in (None, "<nil>"):
                last_err = str(rec.get("err") or rec.get("msg"))
            if rec.get("msg") == "starting web service" and rec.get("addr"):
                return str(rec["addr"])
        await self.stop()
        raise NgrokError(f"ngrok agent failed to start: {last_err or 'timed out'}")

    async def _drain_logs(self) -> None:
        assert self._proc and self._proc.stdout
        while True:
            line = await self._proc.stdout.readline()
            if not line:
                log.warning("ngrok agent exited")
                return
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("lvl") in ("eror", "crit", "warn"):
                err = rec.get("err")
                if err and err != "<nil>":
                    self.last_error = str(err)
                log.debug("ngrok: %s %s", rec.get("msg"), rec.get("err", ""))

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            f"{self._api}{path}", data=data, method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")
            try:
                detail = json.loads(detail).get("msg", detail)
            except ValueError:
                pass
            raise NgrokError(f"ngrok API error ({exc.code}): {detail}", exc.code) from None

    async def open_tcp(self, name: str, local_port: int, remote_addr: str | None = None) -> NgrokEndpoint:
        if not self._api:
            raise NgrokError("ngrok agent not started")
        body: dict = {"name": name, "proto": "tcp", "addr": f"127.0.0.1:{local_port}"}
        if remote_addr:
            body["remote_addr"] = remote_addr
        # The agent answers 503 until its session with the ngrok cloud is established.
        # A request that "failed" may still have created the tunnel, so always check for an
        # existing tunnel with our name before retrying or giving up.
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 30
        while True:
            if self._proc is None or self._proc.returncode is not None:
                raise NgrokError(f"ngrok agent exited: {self.last_error or 'unknown error'}")
            try:
                res = await asyncio.to_thread(self._request, "POST", "/tunnels", body)
                break
            except NgrokError as exc:
                existing = await self._get_tunnel(name)
                if existing:
                    res = existing
                    break
                code = exc.args[1] if len(exc.args) > 1 else None
                if code == 503 and loop.time() < deadline:
                    await asyncio.sleep(1)
                    continue
                hint = f" (last ngrok error: {self.last_error})" if self.last_error else ""
                if code == 503:
                    hint += (". ngrok never connected: check your authtoken, that your account is "
                             "verified for TCP tunnels, and your internet connection")
                raise NgrokError(f"{exc.args[0]}{hint}") from None
        url = urllib.parse.urlparse(res.get("public_url", ""))
        if url.scheme != "tcp" or not url.hostname or not url.port:
            raise NgrokError(f"Unexpected ngrok tunnel response: {res}")
        ep = NgrokEndpoint(name, local_port, url.hostname, url.port)
        self.endpoints[name] = ep
        return ep

    async def _get_tunnel(self, name: str) -> dict | None:
        try:
            res = await asyncio.to_thread(self._request, "GET", f"/tunnels/{urllib.parse.quote(name)}")
        except NgrokError:
            return None
        return res if str(res.get("public_url", "")).startswith("tcp://") else None

    async def close_tunnel(self, name: str) -> None:
        if self._api and name in self.endpoints:
            try:
                await asyncio.to_thread(self._request, "DELETE", f"/tunnels/{urllib.parse.quote(name)}")
            except Exception:  # noqa: BLE001
                pass
            self.endpoints.pop(name, None)

    async def stop(self) -> None:
        if self._log_task:
            self._log_task.cancel()
            self._log_task = None
        if self._proc and self._proc.returncode is None:
            self._proc.terminate()
            try:
                await asyncio.wait_for(self._proc.wait(), 5)
            except asyncio.TimeoutError:
                self._proc.kill()
        self._proc = None
        self._api = None
