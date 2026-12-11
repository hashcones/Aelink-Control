"""AegisLink PC Companion Daemon: TLS 1.3 mTLS server, config sync, relay client, ADB proxy, IPC."""

from __future__ import annotations

import asyncio
import datetime
import hmac
import json
import logging
import os
import secrets
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import PROTOCOL_VERSION
from .config import ConfigValidationError, PCConfig
from .input_backend import InputBackend, InputSecurityError, create_default_input_backend
from .pki import PKIManager, cert_fingerprint_sha256
from .protocol import Frame, FrameType, MuxWriter, ProtocolError, read_frame

LOG = logging.getLogger("aegislink.daemon")


class AuditLogger:
    """Append-only JSONL security audit log for connections, scrcpy sessions, and PC actions."""

    def __init__(self, path: Path, config: PCConfig) -> None:
        self.path = path
        self.config = config
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, event: str, **fields: Any) -> None:
        if not self.config.audit_logging_enabled:
            return
        record = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "event": event,
            **fields,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, separators=(",", ":")) + "\n")


@dataclass
class ActiveStream:
    stream_id: int
    local_writer: asyncio.StreamWriter
    open_event: asyncio.Event = field(default_factory=asyncio.Event)
    open_ok: bool = False
    open_error: str | None = None


class PhoneSession:
    """Represents one authenticated Android phone connected via persistent TLS 1.3 mTLS."""

    def __init__(
        self,
        fingerprint: str,
        device_name: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        input_backend: InputBackend,
        audit: AuditLogger,
        config: PCConfig,
        state_dir: Path,
        on_config_updated: Any = None,
    ) -> None:
        self.fingerprint = fingerprint
        self.device_name = device_name
        self.reader = reader
        self.mux_writer = MuxWriter(writer)
        self.input_backend = input_backend
        self.audit = audit
        self.config = config
        self.state_dir = state_dir
        self._on_config_updated = on_config_updated
        self.connected_at = time.time()
        self.last_seen = time.time()
        self.status: dict[str, Any] = {
            "adb_port": 5555,
            "adb_ready": False,
            "locked": None,
            "screen_on": None,
            "battery": None,
        }
        self._next_stream_id = 1  # Odd stream IDs are PC-initiated
        self._streams: dict[int, ActiveStream] = {}
        self._closed = False
        self._adb_proxies: dict[int, asyncio.AbstractServer] = {}

    def summary(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "short_id": self.fingerprint[:12],
            "device_name": self.device_name,
            "connected_at": self.connected_at,
            "last_seen": self.last_seen,
            "status": self.status,
            "active_streams": len(self._streams),
            "adb_proxy_ports": sorted(self._adb_proxies.keys()),
        }

    def _allocate_stream_id(self) -> int:
        sid = self._next_stream_id
        self._next_stream_id += 2
        return sid

    async def run(self) -> None:
        """Main receive loop processing AegisMux v1 frames from the connected phone."""
        try:
            while not self._closed:
                frame = await read_frame(self.reader)
                if frame is None:
                    break
                self.last_seen = time.time()
                await self._handle_frame(frame)
        except ProtocolError as exc:
            LOG.warning("Protocol error from %s: %s", self.device_name, exc)
            self.audit.log("protocol_error", fp=self.fingerprint[:12], error=str(exc))
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass
        finally:
            await self.close()

    async def _handle_frame(self, frame: Frame) -> None:
        if frame.frame_type == FrameType.PING:
            await self.mux_writer.write_frame(Frame.pong(frame.payload))
            return

        if frame.frame_type == FrameType.PONG:
            return

        if frame.frame_type == FrameType.CTRL_JSON:
            await self._handle_ctrl(frame.json_payload())
            return

        if frame.frame_type == FrameType.STREAM_OPEN_ACK:
            stream = self._streams.get(frame.stream_id)
            if stream is not None:
                body = frame.json_payload()
                stream.open_ok = bool(body.get("ok", False))
                stream.open_error = body.get("error")
                stream.open_event.set()
            return

        if frame.frame_type == FrameType.STREAM_DATA:
            stream = self._streams.get(frame.stream_id)
            if stream is not None:
                try:
                    stream.local_writer.write(frame.payload)
                    await stream.local_writer.drain()
                except OSError:
                    await self._close_stream(frame.stream_id, notify_peer=True)
            return

        if frame.frame_type == FrameType.STREAM_CLOSE:
            await self._close_stream(frame.stream_id, notify_peer=False)
            return

    async def _handle_ctrl(self, msg: dict[str, Any]) -> None:
        msg_type = str(msg.get("type", ""))
        req_id = msg.get("id")

        if msg_type in ("hello", "status_update"):
            if "device_name" in msg and isinstance(msg["device_name"], str):
                self.device_name = msg["device_name"][:64]
            for key in ("adb_port", "adb_ready", "locked", "screen_on", "battery", "android_sdk"):
                if key in msg:
                    self.status[key] = msg[key]
            if msg_type == "hello":
                await self.mux_writer.write_frame(
                    Frame.ctrl_json(
                        {
                            "type": "hello_ack",
                            "pc_name": self.config.pc_name,
                            "protocol": PROTOCOL_VERSION,
                            "allowed_actions": sorted(self.input_backend.allowed_actions.keys()),
                            "pc_config": self.config.to_remote_view(),
                        }
                    )
                )
            return

        if msg_type == "get_pc_config":
            await self.mux_writer.write_frame(
                Frame.ctrl_json(
                    {
                        "type": "pc_config",
                        "id": req_id,
                        "ok": True,
                        "config": self.config.to_remote_view(),
                    }
                )
            )
            return

        if msg_type == "update_pc_config":
            patch = msg.get("config", {})
            try:
                self.config.apply_remote_patch(patch)
                self.config.save(self.state_dir)
                if self._on_config_updated:
                    self._on_config_updated()
                self.audit.log(
                    "pc_config_updated",
                    fp=self.fingerprint[:12],
                    keys=sorted(patch.keys()) if isinstance(patch, dict) else [],
                )
                await self.mux_writer.write_frame(
                    Frame.ctrl_json(
                        {
                            "type": "pc_config",
                            "id": req_id,
                            "ok": True,
                            "config": self.config.to_remote_view(),
                        }
                    )
                )
            except (ConfigValidationError, ValueError, TypeError) as exc:
                self.audit.log("pc_config_rejected", fp=self.fingerprint[:12], error=str(exc))
                await self.mux_writer.write_frame(
                    Frame.ctrl_json(
                        {
                            "type": "pc_config",
                            "id": req_id,
                            "ok": False,
                            "error": str(exc),
                        }
                    )
                )
            return

        # Enforce runtime PC control toggles live
        if msg_type in ("mouse_move", "mouse_click", "mouse_scroll", "key_event", "text_input", "pc_action"):
            if not self.config.input_enabled:
                self.audit.log("pc_control_paused", fp=self.fingerprint[:12], msg_type=msg_type)
                await self.mux_writer.write_frame(
                    Frame.ctrl_json(
                        {
                            "type": "action_result",
                            "id": req_id,
                            "ok": False,
                            "error": "PC remote input is currently paused in configuration",
                        }
                    )
                )
                return

        if msg_type in ("clipboard_set", "clipboard_get") and not self.config.clipboard_sync_enabled:
            self.audit.log("clipboard_disabled", fp=self.fingerprint[:12], msg_type=msg_type)
            await self.mux_writer.write_frame(
                Frame.ctrl_json(
                    {
                        "type": "action_result",
                        "id": req_id,
                        "ok": False,
                        "error": "Clipboard sync is disabled in configuration",
                    }
                )
            )
            return

        try:
            result = self.input_backend.dispatch(msg)
            self.audit.log("pc_control", fp=self.fingerprint[:12], msg_type=msg_type, ok=True)
            if req_id is not None or msg_type == "clipboard_get":
                await self.mux_writer.write_frame(
                    Frame.ctrl_json({"type": "action_result", "id": req_id, **result})
                )
        except (InputSecurityError, RuntimeError, Exception) as exc:
            self.audit.log(
                "pc_control_rejected",
                fp=self.fingerprint[:12],
                msg_type=msg_type,
                error=str(exc),
            )
            await self.mux_writer.write_frame(
                Frame.ctrl_json(
                    {"type": "action_result", "id": req_id, "ok": False, "error": str(exc)}
                )
            )

    async def start_adb_proxy(
        self, local_port: int = 0, remote_adb_port: int | None = None
    ) -> int:
        """Bind a strict 127.0.0.1 TCP listener that tunnels ADB/scrcpy over mTLS to the phone."""
        target_port = remote_adb_port or int(self.status.get("adb_port") or 5555)

        async def _on_local_adb_client(
            local_reader: asyncio.StreamReader, local_writer: asyncio.StreamWriter
        ) -> None:
            sid = self._allocate_stream_id()
            stream = ActiveStream(stream_id=sid, local_writer=local_writer)
            self._streams[sid] = stream
            try:
                await self.mux_writer.write_frame(
                    Frame.stream_open(sid, target="adb", port=target_port)
                )
                await asyncio.wait_for(stream.open_event.wait(), timeout=10.0)
                if not stream.open_ok:
                    LOG.warning("Phone rejected ADB stream %d: %s", sid, stream.open_error)
                    return

                while not self._closed:
                    chunk = await local_reader.read(32768)
                    if not chunk:
                        break
                    await self.mux_writer.write_stream_bytes(sid, chunk)
            except (asyncio.TimeoutError, OSError, ProtocolError):
                pass
            finally:
                await self._close_stream(sid, notify_peer=True)

        # CRITICAL SECURITY INVARIANT: Bind strictly to 127.0.0.1 loopback only!
        server = await asyncio.start_server(
            _on_local_adb_client, host="127.0.0.1", port=local_port
        )
        bound_port = server.sockets[0].getsockname()[1]
        self._adb_proxies[bound_port] = server
        self.audit.log(
            "adb_proxy_opened",
            fp=self.fingerprint[:12],
            local_port=bound_port,
            remote_adb_port=target_port,
        )
        return bound_port

    async def stop_adb_proxy(self, local_port: int) -> bool:
        server = self._adb_proxies.pop(local_port, None)
        if server is None:
            return False
        server.close()
        await server.wait_closed()
        self.audit.log("adb_proxy_closed", fp=self.fingerprint[:12], local_port=local_port)
        return True

    async def _close_stream(self, stream_id: int, notify_peer: bool) -> None:
        stream = self._streams.pop(stream_id, None)
        if stream is not None:
            stream.local_writer.close()
            try:
                await stream.local_writer.wait_closed()
            except OSError:
                pass
        if notify_peer and not self._closed:
            try:
                await self.mux_writer.write_frame(Frame.stream_close(stream_id))
            except OSError:
                pass

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for port in list(self._adb_proxies.keys()):
            await self.stop_adb_proxy(port)
        for sid in list(self._streams.keys()):
            await self._close_stream(sid, notify_peer=False)
        self.mux_writer.close()
        try:
            await self.mux_writer.wait_closed()
        except OSError:
            pass


class AegisLinkServer:
    """Main PC companion server handling mTLS phone sessions, optional relay client, and local IPC."""

    def __init__(
        self,
        pki: PKIManager,
        bind_host: str | None = None,
        port: int | None = None,
        ipc_port: int | None = None,
        input_backend: InputBackend | None = None,
        pc_name: str | None = None,
        config: PCConfig | None = None,
    ) -> None:
        self.pki = pki
        self.config = config or PCConfig.load(pki.state_dir)
        if pc_name:
            self.config.pc_name = pc_name
        self.bind_host = bind_host if bind_host is not None else self.config.bind_host
        self.port = port if port is not None else self.config.port
        self.ipc_port = ipc_port if ipc_port is not None else self.config.ipc_port
        self.pc_name = self.config.pc_name
        self.input_backend = input_backend or create_default_input_backend(
            dry_run=self.config.dry_run,
            allowed_actions=self.config.allowed_actions,
        )
        self.audit = AuditLogger(pki.state_dir / "audit.jsonl", self.config)
        self.sessions: dict[str, PhoneSession] = {}
        self._tls_server: asyncio.AbstractServer | None = None
        self._ipc_server: asyncio.AbstractServer | None = None
        self._relay_task: asyncio.Task[None] | None = None
        self._ipc_token = secrets.token_hex(24)
        self._ipc_meta_path = pki.state_dir / "daemon.ipc.json"
        self.bound_port: int = self.port
        self.bound_ipc_port: int = self.ipc_port
        self._ssl_ctx: ssl.SSLContext | None = None
        self._stopping = False

    async def start(self) -> None:
        self._stopping = False
        self._ssl_ctx = self.pki.create_server_ssl_context(require_client_cert=True)
        self._tls_server = await asyncio.start_server(
            self._handle_mtls_connection,
            host=self.bind_host,
            port=self.port,
            ssl=self._ssl_ctx,
            limit=131072,
        )
        self.bound_port = self._tls_server.sockets[0].getsockname()[1]

        # Local-only IPC control plane strictly on 127.0.0.1 with random secret token
        self._ipc_server = await asyncio.start_server(
            self._handle_ipc_client,
            host="127.0.0.1",
            port=self.ipc_port,
        )
        self.bound_ipc_port = self._ipc_server.sockets[0].getsockname()[1]
        self._write_ipc_meta()
        self._sync_relay_task()
        self.audit.log("daemon_started", port=self.bound_port, ipc_port=self.bound_ipc_port)

    def _on_config_updated(self) -> None:
        self.pc_name = self.config.pc_name
        self._sync_relay_task()

    def _sync_relay_task(self) -> None:
        rel = self.config.relay
        should_run = rel.enabled and bool(rel.host) and len(rel.room) >= 32 and not self._stopping
        if self._relay_task is not None:
            self._relay_task.cancel()
            self._relay_task = None
        if should_run:
            self._relay_task = asyncio.create_task(self._relay_loop())

    async def _relay_loop(self) -> None:
        """Maintains a zero-knowledge relay rendezvous; upgrades matched pipe to TLS 1.3 mTLS."""
        backoff = 1.0
        while not self._stopping and self.config.relay.enabled:
            rel = self.config.relay
            if not rel.host or len(rel.room) < 32:
                return
            writer: asyncio.StreamWriter | None = None
            try:
                reader, writer = await asyncio.open_connection(rel.host, rel.port)
                hello = json.dumps({"role": "pc", "room": rel.room}) + "\n"
                writer.write(hello.encode("utf-8"))
                await writer.drain()
                resp_line = await asyncio.wait_for(reader.readline(), timeout=125.0)
                if not resp_line:
                    raise OSError("Relay closed before pairing")
                resp = json.loads(resp_line.decode("utf-8"))
                if not resp.get("ok"):
                    raise OSError(resp.get("error", "Relay pairing failed"))

                # Upgrade the opaque relayed TCP pipe to server-side TLS 1.3 mTLS!
                assert self._ssl_ctx is not None
                await writer.drain()
                loop = asyncio.get_running_loop()
                protocol = writer._protocol  # type: ignore[attr-defined]
                new_transport = await loop.start_tls(
                    writer.transport,
                    protocol,
                    self._ssl_ctx,
                    server_side=True,
                )
                writer._transport = new_transport  # type: ignore[attr-defined]
                protocol._replace_writer(writer)
                backoff = 1.0
                await self._handle_mtls_connection(reader, writer)
                writer = None  # closed by _handle_mtls_connection
            except asyncio.CancelledError:
                if writer is not None:
                    writer.close()
                raise
            except Exception as exc:
                LOG.debug("Relay reconnect in %.1fs: %s", backoff, exc)
                if writer is not None:
                    writer.close()
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2.0, 20.0)

    def _write_ipc_meta(self) -> None:
        self._ipc_meta_path.parent.mkdir(parents=True, exist_ok=True)
        self._ipc_meta_path.write_text(
            json.dumps(
                {
                    "host": "127.0.0.1",
                    "port": self.bound_ipc_port,
                    "token": self._ipc_token,
                    "pid": os.getpid(),
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        try:
            os.chmod(self._ipc_meta_path, 0o600)
        except OSError:
            pass

    async def stop(self) -> None:
        self._stopping = True
        if self._relay_task is not None:
            self._relay_task.cancel()
            try:
                await self._relay_task
            except asyncio.CancelledError:
                pass
            self._relay_task = None
        for sess in list(self.sessions.values()):
            await sess.close()
        self.sessions.clear()
        if self._ipc_server is not None:
            self._ipc_server.close()
            await self._ipc_server.wait_closed()
            self._ipc_server = None
        if self._tls_server is not None:
            self._tls_server.close()
            await self._tls_server.wait_closed()
            self._tls_server = None
        if self._ipc_meta_path.exists():
            try:
                self._ipc_meta_path.unlink()
            except OSError:
                pass
        self.audit.log("daemon_stopped")

    async def _handle_mtls_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        ssl_obj = writer.get_extra_info("ssl_object")
        peer_addr = writer.get_extra_info("peername")
        der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
        if not der_cert:
            writer.close()
            return

        fp = cert_fingerprint_sha256(der_cert)
        if not self.pki.trusted_store.is_trusted(fp):
            LOG.warning("Rejected untrusted/revoked client cert %s from %s", fp[:12], peer_addr)
            self.audit.log("connection_rejected", fp=fp[:12], peer=str(peer_addr))
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            return

        dev_record = self.pki.trusted_store.get(fp)
        device_name = dev_record.device_name if dev_record else "Android Device"

        # Replace any stale connection for the same phone certificate cleanly
        old = self.sessions.pop(fp, None)
        if old is not None:
            await old.close()

        session = PhoneSession(
            fingerprint=fp,
            device_name=device_name,
            reader=reader,
            writer=writer,
            input_backend=self.input_backend,
            audit=self.audit,
            config=self.config,
            state_dir=self.pki.state_dir,
            on_config_updated=self._on_config_updated,
        )
        self.sessions[fp] = session
        LOG.info("Phone connected: %s (%s) from %s", device_name, fp[:12], peer_addr)
        self.audit.log("phone_connected", fp=fp[:12], device_name=device_name, peer=str(peer_addr))
        try:
            await session.run()
        finally:
            if self.sessions.get(fp) is session:
                self.sessions.pop(fp, None)
            LOG.info("Phone disconnected: %s (%s)", device_name, fp[:12])
            self.audit.log("phone_disconnected", fp=fp[:12], device_name=device_name)

    def _select_session(self, selector: str | None = None) -> PhoneSession | None:
        if not self.sessions:
            return None
        if not selector:
            return next(iter(self.sessions.values()))
        sel = selector.lower()
        for fp, sess in self.sessions.items():
            if fp.startswith(sel) or sess.device_name.lower() == sel:
                return sess
        return None

    async def _handle_ipc_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not line:
                return
            req = json.loads(line.decode("utf-8"))
            if not isinstance(req, dict) or not hmac.compare_digest(
                str(req.get("token", "")), self._ipc_token
            ):
                resp = {"ok": False, "error": "Unauthorized IPC request"}
            else:
                resp = await self._dispatch_ipc(req)
            writer.write((json.dumps(resp, separators=(",", ":")) + "\n").encode("utf-8"))
            await writer.drain()
        except Exception as exc:
            try:
                writer.write((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
                await writer.drain()
            except OSError:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    async def _dispatch_ipc(self, req: dict[str, Any]) -> dict[str, Any]:
        cmd = str(req.get("cmd", ""))
        if cmd == "status":
            return {
                "ok": True,
                "pc_name": self.config.pc_name,
                "port": self.bound_port,
                "config": self.config.to_remote_view(),
                "connected_devices": [s.summary() for s in self.sessions.values()],
            }

        if cmd == "open_adb_proxy":
            sess = self._select_session(req.get("device"))
            if sess is None:
                return {"ok": False, "error": "No matching connected phone found"}
            local_port = int(req.get("local_port", 0))
            remote_adb_port = req.get("remote_adb_port")
            bound = await sess.start_adb_proxy(
                local_port=local_port,
                remote_adb_port=int(remote_adb_port) if remote_adb_port else None,
            )
            return {
                "ok": True,
                "local_host": "127.0.0.1",
                "local_port": bound,
                "device_name": sess.device_name,
                "fingerprint": sess.fingerprint,
                "scrcpy_defaults": self.config.scrcpy_defaults.to_dict(),
            }

        if cmd == "close_adb_proxy":
            sess = self._select_session(req.get("device"))
            if sess is None:
                return {"ok": False, "error": "No matching connected phone found"}
            closed = await sess.stop_adb_proxy(int(req.get("local_port", 0)))
            return {"ok": closed}

        if cmd == "disconnect":
            fp_prefix = str(req.get("fingerprint", "")).lower()
            disconnected = []
            for fp, sess in list(self.sessions.items()):
                if fp.startswith(fp_prefix):
                    await sess.close()
                    disconnected.append(fp[:12])
            return {"ok": True, "disconnected": disconnected}

        return {"ok": False, "error": f"Unknown IPC command: {cmd}"}


async def send_ipc_request(state_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Send an authenticated local IPC command to the running AegisLink PC daemon."""
    meta_path = state_dir / "daemon.ipc.json"
    if not meta_path.exists():
        raise RuntimeError("AegisLink daemon is not running (no daemon.ipc.json found).")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    reader, writer = await asyncio.open_connection(meta["host"], int(meta["port"]))
    try:
        req = {"token": meta["token"], **payload}
        writer.write((json.dumps(req) + "\n").encode("utf-8"))
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=10.0)
        return json.loads(line.decode("utf-8"))
    finally:
        writer.close()
        await writer.wait_closed()
