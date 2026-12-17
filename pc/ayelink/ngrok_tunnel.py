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
import secrets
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
        self._session_ready = asyncio.Event()
        self.endpoints: dict[str, NgrokEndpoint] = {}
        self.last_error: str = ""

    async def start(self) -> None:
        if not self.ngrok_bin:
            raise NgrokError(
                "ngrok executable not found. Install it from https://ngrok.com/download "
                "and run `ngrok config add-authtoken <token>` (or pass --ngrok-bin)."
            )
        self._session_ready.clear()
        self.last_error = ""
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
            if rec.get("msg") == "client session established":
                self._session_ready.set()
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
            if rec.get("msg") == "client session established":
                self._session_ready.set()
            if rec.get("lvl") in ("eror", "crit", "warn"):
                err = rec.get("err")
                if err and err != "<nil>":
                    self.last_error = str(err)
                log.debug("ngrok: %s %s", rec.get("msg"), rec.get("err", ""))

    async def _wait_for_session(self, timeout: float = 30.0) -> None:
        """Wait until the ngrok agent has established its cloud session."""
        if self._session_ready.is_set():
            return
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            if self._session_ready.is_set():
                return
            if self._proc is None or self._proc.returncode is not None:
                raise NgrokError(f"ngrok agent exited: {self.last_error or 'unknown error'}")
            try:
                status = await asyncio.to_thread(self._request, "GET", "/status")
                if status.get("status") == "online":
                    self._session_ready.set()
                    return
            except NgrokError as exc:
                # Older ngrok agents without /api/status return 404; fall back to POST retries.
                if len(exc.args) > 1 and exc.args[1] == 404:
                    return
            await asyncio.sleep(0.25)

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
            raw_err = exc.read().decode(errors="replace")
            detail = raw_err
            try:
                parsed = json.loads(raw_err)
                msg = parsed.get("msg") or raw_err
                sub = (parsed.get("details") or {}).get("err")
                detail = f"{msg}: {sub}" if sub else msg
            except ValueError:
                pass
            raise NgrokError(f"ngrok API error ({exc.code}): {detail}", exc.code) from None

    async def open_tcp(self, name: str, local_port: int, remote_addr: str | None = None) -> NgrokEndpoint:
        if not self._api:
            raise NgrokError("ngrok agent not started")
        await self._wait_for_session()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 30
        while True:
            if self._proc is None or self._proc.returncode is not None:
                raise NgrokError(f"ngrok agent exited: {self.last_error or 'unknown error'}")
            # Use a fresh unique tunnel name on each attempt so we never collide with
            # a tunnel defined in ngrok.yml or a failed prior attempt.
            tunnel_name = f"{name}-{secrets.token_hex(4)}"
            body: dict = {"name": tunnel_name, "proto": "tcp", "addr": f"127.0.0.1:{local_port}"}
            if remote_addr:
                body["remote_addr"] = remote_addr
            try:
                res = await asyncio.to_thread(self._request, "POST", "/tunnels", body)
                break
            except NgrokError as exc:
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
        ep = NgrokEndpoint(tunnel_name, local_port, url.hostname, url.port)
        self.endpoints[name] = ep
        return ep

    async def close_tunnel(self, name: str) -> None:
        ep = self.endpoints.pop(name, None)
        if self._api and ep is not None:
            try:
                await asyncio.to_thread(self._request, "DELETE", f"/tunnels/{urllib.parse.quote(ep.name)}")
            except Exception:  # noqa: BLE001
                pass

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
