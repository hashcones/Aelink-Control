"""Optional Zero-Knowledge TCP Relay Server for remote cellular/CGNAT access without a VPN.

Because both endpoints establish an end-to-end TLS 1.3 mTLS session INSIDE the relayed TCP pipe
with pinned local CA certificates, the relay sees only opaque ciphertext and cannot inspect or
impersonate either peer.

Handshake (plaintext 1-line JSON before opaque byte forwarding):
  {"role": "pc"|"phone", "room": "<32+ hex token>"}
Relay response:
  {"ok": true, "status": "paired"}
Once both 'pc' and 'phone' join the same room, raw bytes are forwarded bidirectionally until EOF.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass

LOG = logging.getLogger("aegislink.relay")


@dataclass
class _WaitingPeer:
    role: str
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    matched: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]]


class ZeroKnowledgeRelay:
    def __init__(self, host: str = "0.0.0.0", port: int = 8445) -> None:
        self.host = host
        self.port = port
        self._waiting: dict[str, _WaitingPeer] = {}
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = port

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_conn, self.host, self.port)
        self.bound_port = self._server.sockets[0].getsockname()[1]
        LOG.info("Zero-knowledge relay listening on %s:%d", self.host, self.bound_port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for peer in list(self._waiting.values()):
            peer.writer.close()
        self._waiting.clear()

    async def _handle_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            req = json.loads(line.decode("utf-8"))
            role = str(req.get("role", ""))
            room = str(req.get("room", ""))
            if role not in ("pc", "phone") or len(room) < 32 or len(room) > 128:
                writer.write(b'{"ok":false,"error":"Invalid role or room token (min 32 chars)"}\n')
                await writer.drain()
                writer.close()
                return
        except Exception:
            writer.close()
            return

        existing = self._waiting.get(room)
        if existing is not None and existing.role != role and not existing.matched.done():
            self._waiting.pop(room, None)
            writer.write(b'{"ok":true,"status":"paired"}\n')
            await writer.drain()
            existing.writer.write(b'{"ok":true,"status":"paired"}\n')
            await existing.writer.drain()
            existing.matched.set_result((reader, writer))
            await self._pipe(reader, existing.writer)
            return

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = loop.create_future()
        self._waiting[room] = _WaitingPeer(role=role, reader=reader, writer=writer, matched=fut)
        try:
            peer_reader, peer_writer = await asyncio.wait_for(fut, timeout=120.0)
            await self._pipe(reader, peer_writer)
        except asyncio.TimeoutError:
            if self._waiting.get(room) and self._waiting[room].writer is writer:
                self._waiting.pop(room, None)
            try:
                writer.write(b'{"ok":false,"error":"Timed out waiting for peer"}\n')
                await writer.drain()
            except OSError:
                pass
            writer.close()

    @staticmethod
    async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except OSError:
            pass
        finally:
            try:
                dst.close()
            except OSError:
                pass
