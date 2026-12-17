"""AegisMux v1 binary framing protocol over TLS 1.3 mTLS."""

from __future__ import annotations

import asyncio
import json
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

MAGIC_BYTE = 0xAE
VERSION_BYTE = 0x01
HEADER_STRUCT = struct.Struct("!BBBBII")
HEADER_SIZE = HEADER_STRUCT.size  # 12 bytes
MAX_PAYLOAD_SIZE = 1048576  # 1 MiB hard cap per frame
STREAM_CHUNK_SIZE = 65536  # 64 KiB chunk size for multiplexed stream data


class ProtocolError(Exception):
    """Raised when an invalid or oversized AegisMux frame is encountered."""


class FrameType(IntEnum):
    CTRL_JSON = 0x01
    STREAM_OPEN = 0x02
    STREAM_OPEN_ACK = 0x03
    STREAM_DATA = 0x04
    STREAM_CLOSE = 0x05
    PING = 0x06
    PONG = 0x07


@dataclass(frozen=True, slots=True)
class Frame:
    frame_type: FrameType
    stream_id: int
    payload: bytes = b""
    flags: int = 0

    def encode(self) -> bytes:
        if len(self.payload) > MAX_PAYLOAD_SIZE:
            raise ProtocolError(
                f"Payload size {len(self.payload)} exceeds max {MAX_PAYLOAD_SIZE}"
            )
        if not (0 <= self.stream_id <= 0xFFFFFFFF):
            raise ProtocolError(f"Invalid stream_id: {self.stream_id}")
        header = HEADER_STRUCT.pack(
            MAGIC_BYTE,
            VERSION_BYTE,
            int(self.frame_type),
            self.flags & 0xFF,
            self.stream_id,
            len(self.payload),
        )
        return header + self.payload

    def json_payload(self) -> dict[str, Any]:
        try:
            data = json.loads(self.payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError(f"Invalid JSON payload: {exc}") from exc
        if not isinstance(data, dict):
            raise ProtocolError("JSON payload must be an object")
        return data

    @classmethod
    def ctrl_json(cls, obj: dict[str, Any]) -> "Frame":
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return cls(FrameType.CTRL_JSON, 0, raw)

    @classmethod
    def stream_open(
        cls,
        stream_id: int,
        target: str = "adb",
        port: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> "Frame":
        body: dict[str, Any] = {"target": target}
        if port is not None:
            body["port"] = port
        if extra:
            body.update(extra)
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        return cls(FrameType.STREAM_OPEN, stream_id, raw)

    @classmethod
    def stream_open_ack(
        cls,
        stream_id: int,
        ok: bool,
        error: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> "Frame":
        body: dict[str, Any] = {"ok": ok}
        if error:
            body["error"] = error
        if extra:
            body.update(extra)
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        return cls(FrameType.STREAM_OPEN_ACK, stream_id, raw)

    @classmethod
    def stream_data(cls, stream_id: int, data: bytes) -> "Frame":
        return cls(FrameType.STREAM_DATA, stream_id, data)

    @classmethod
    def stream_close(cls, stream_id: int, reason: str = "") -> "Frame":
        return cls(FrameType.STREAM_CLOSE, stream_id, reason.encode("utf-8"))

    @classmethod
    def ping(cls, payload: bytes = b"") -> "Frame":
        return cls(FrameType.PING, 0, payload)

    @classmethod
    def pong(cls, payload: bytes = b"") -> "Frame":
        return cls(FrameType.PONG, 0, payload)


async def read_frame(reader: asyncio.StreamReader) -> Frame | None:
    """Read one AegisMux v1 frame from an asyncio StreamReader. Returns None on clean EOF."""
    try:
        header = await reader.readexactly(HEADER_SIZE)
    except asyncio.IncompleteReadError as exc:
        if len(exc.partial) == 0:
            return None
        raise ProtocolError("Truncated frame header") from exc

    magic, version, raw_type, flags, stream_id, length = HEADER_STRUCT.unpack(header)
    if magic != MAGIC_BYTE:
        raise ProtocolError(f"Invalid magic byte: 0x{magic:02x}")
    if version != VERSION_BYTE:
        raise ProtocolError(f"Unsupported protocol version: {version}")
    try:
        frame_type = FrameType(raw_type)
    except ValueError as exc:
        raise ProtocolError(f"Unknown frame type: 0x{raw_type:02x}") from exc
    if length > MAX_PAYLOAD_SIZE:
        raise ProtocolError(f"Frame payload {length} exceeds limit {MAX_PAYLOAD_SIZE}")

    if length > 0:
        try:
            payload = await reader.readexactly(length)
        except asyncio.IncompleteReadError as exc:
            raise ProtocolError("Truncated frame payload") from exc
    else:
        payload = b""

    return Frame(frame_type=frame_type, stream_id=stream_id, payload=payload, flags=flags)


class MuxWriter:
    """Serialized frame writer safe for concurrent tasks sharing one TLS stream."""

    def __init__(self, writer: asyncio.StreamWriter) -> None:
        self._writer = writer
        self._lock = asyncio.Lock()

    async def write_frame(self, frame: Frame) -> None:
        encoded = frame.encode()
        async with self._lock:
            self._writer.write(encoded)
            await self._writer.drain()

    async def write_stream_bytes(self, stream_id: int, data: bytes) -> None:
        """Chunk large byte buffers into STREAM_CHUNK_SIZE STREAM_DATA frames."""
        view = memoryview(data)
        offset = 0
        total = len(view)
        while offset < total:
            chunk = bytes(view[offset : offset + STREAM_CHUNK_SIZE])
            await self.write_frame(Frame.stream_data(stream_id, chunk))
            offset += len(chunk)

    def close(self) -> None:
        self._writer.close()

    async def wait_closed(self) -> None:
        await self._writer.wait_closed()
