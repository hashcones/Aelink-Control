"""Persistent, validated PC Companion configuration with safe remote updates over mTLS."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

BITRATE_RE = re.compile(r"^[1-9][0-9]{0,2}[MK]$")


class ConfigValidationError(Exception):
    """Raised when a configuration update fails bounds or security validation."""


@dataclass
class ScrcpyDefaults:
    turn_screen_off: bool = True
    stay_awake: bool = True
    max_size: int = 1280
    bit_rate: str = "4M"
    max_fps: int = 60

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "ScrcpyDefaults":
        if not isinstance(raw, dict):
            return cls()
        return cls(
            turn_screen_off=bool(raw.get("turn_screen_off", True)),
            stay_awake=bool(raw.get("stay_awake", True)),
            max_size=int(raw.get("max_size", 1280)),
            bit_rate=str(raw.get("bit_rate", "4M")),
            max_fps=int(raw.get("max_fps", 60)),
        )


@dataclass
class RelayConfig:
    enabled: bool = False
    host: str = ""
    port: int = 8445
    room: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "RelayConfig":
        if not isinstance(raw, dict):
            return cls()
        return cls(
            enabled=bool(raw.get("enabled", False)),
            host=str(raw.get("host", "")).strip(),
            port=int(raw.get("port", 8445)),
            room=str(raw.get("room", "")).strip(),
        )


@dataclass
class PCConfig:
    """PC Companion runtime configuration stored in ~/.aegislink/config.json.

    Security invariant: `allowed_actions` is NEVER modifiable via remote Android requests;
    it can only be edited locally on the PC in config.json.
    """

    pc_name: str = field(default_factory=lambda: socket.gethostname() or "AegisLink-PC")
    bind_host: str = "0.0.0.0"
    port: int = 8443
    ipc_port: int = 18443
    input_enabled: bool = True
    clipboard_sync_enabled: bool = True
    screen_share_enabled: bool = True
    file_access_enabled: bool = False
    file_access_root: str = ""
    connect_peers: list[str] = field(default_factory=list)
    dry_run: bool = False
    audit_logging_enabled: bool = True
    scrcpy_defaults: ScrcpyDefaults = field(default_factory=ScrcpyDefaults)
    relay: RelayConfig = field(default_factory=RelayConfig)
    allowed_actions: dict[str, list[str]] = field(
        default_factory=lambda: {
            "lock_demo_echo": ["echo", "AegisLink allowlisted action works"]
        }
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "pc_name": self.pc_name,
            "bind_host": self.bind_host,
            "port": self.port,
            "ipc_port": self.ipc_port,
            "input_enabled": self.input_enabled,
            "clipboard_sync_enabled": self.clipboard_sync_enabled,
            "screen_share_enabled": self.screen_share_enabled,
            "file_access_enabled": self.file_access_enabled,
            "file_access_root": self.file_access_root,
            "connect_peers": list(self.connect_peers),
            "dry_run": self.dry_run,
            "audit_logging_enabled": self.audit_logging_enabled,
            "scrcpy_defaults": self.scrcpy_defaults.to_dict(),
            "relay": self.relay.to_dict(),
            "allowed_actions": self.allowed_actions,
        }

    def to_remote_view(self) -> dict[str, Any]:
        """Safe view sent to the authenticated Android app (exposes action IDs, not raw argv)."""
        return {
            "pc_name": self.pc_name,
            "port": self.port,
            "input_enabled": self.input_enabled,
            "clipboard_sync_enabled": self.clipboard_sync_enabled,
            "screen_share_enabled": self.screen_share_enabled,
            "file_access_enabled": self.file_access_enabled,
            "file_access_root": self.file_access_root,
            "connect_peers": list(self.connect_peers),
            "dry_run": self.dry_run,
            "audit_logging_enabled": self.audit_logging_enabled,
            "scrcpy_defaults": self.scrcpy_defaults.to_dict(),
            "relay": self.relay.to_dict(),
            "allowed_actions": sorted(self.allowed_actions.keys()),
        }

    def apply_remote_patch(self, patch: dict[str, Any]) -> None:
        """Validate and apply safe configuration changes initiated from the Android app."""
        if not isinstance(patch, dict):
            raise ConfigValidationError("Config patch must be a JSON object")

        if "allowed_actions" in patch:
            raise ConfigValidationError(
                "allowed_actions is read-only from Android and must be edited locally on the PC"
            )

        if "file_access_root" in patch:
            raise ConfigValidationError(
                "file_access_root is read-only from Android and must be edited locally on the PC"
            )

        if "pc_name" in patch:
            name = str(patch["pc_name"]).strip()
            if not name or len(name) > 64:
                raise ConfigValidationError("pc_name must be 1..64 characters")
            self.pc_name = name

        if "input_enabled" in patch:
            self.input_enabled = bool(patch["input_enabled"])

        if "clipboard_sync_enabled" in patch:
            self.clipboard_sync_enabled = bool(patch["clipboard_sync_enabled"])

        if "screen_share_enabled" in patch:
            self.screen_share_enabled = bool(patch["screen_share_enabled"])

        if "file_access_enabled" in patch:
            self.file_access_enabled = bool(patch["file_access_enabled"])

        if "connect_peers" in patch:
            raw_peers = patch["connect_peers"]
            if not isinstance(raw_peers, list) or len(raw_peers) > 8:
                raise ConfigValidationError("connect_peers must be a list of up to 8 host[:port] entries")
            cleaned: list[str] = []
            for item in raw_peers:
                s = str(item).strip()
                if s and len(s) <= 260:
                    cleaned.append(s)
            self.connect_peers = cleaned

        if "dry_run" in patch:
            self.dry_run = bool(patch["dry_run"])

        if "audit_logging_enabled" in patch:
            self.audit_logging_enabled = bool(patch["audit_logging_enabled"])

        if "scrcpy_defaults" in patch:
            sc = patch["scrcpy_defaults"]
            if not isinstance(sc, dict):
                raise ConfigValidationError("scrcpy_defaults must be an object")
            if "turn_screen_off" in sc:
                self.scrcpy_defaults.turn_screen_off = bool(sc["turn_screen_off"])
            if "stay_awake" in sc:
                self.scrcpy_defaults.stay_awake = bool(sc["stay_awake"])
            if "max_size" in sc:
                ms = int(sc["max_size"])
                if ms != 0 and not (320 <= ms <= 4096):
                    raise ConfigValidationError("scrcpy max_size must be 0 (native) or 320..4096")
                self.scrcpy_defaults.max_size = ms
            if "bit_rate" in sc:
                br = str(sc["bit_rate"]).strip().upper()
                if not BITRATE_RE.match(br):
                    raise ConfigValidationError("scrcpy bit_rate must look like '2M', '4M', '8M', '500K'")
                self.scrcpy_defaults.bit_rate = br
            if "max_fps" in sc:
                fps = int(sc["max_fps"])
                if fps != 0 and not (5 <= fps <= 120):
                    raise ConfigValidationError("scrcpy max_fps must be 0 (unlimited) or 5..120")
                self.scrcpy_defaults.max_fps = fps

        if "relay" in patch:
            rel = patch["relay"]
            if not isinstance(rel, dict):
                raise ConfigValidationError("relay config must be an object")
            if "enabled" in rel:
                self.relay.enabled = bool(rel["enabled"])
            if "host" in rel:
                host = str(rel["host"]).strip()
                if len(host) > 253:
                    raise ConfigValidationError("relay host too long")
                self.relay.host = host
            if "port" in rel:
                rp = int(rel["port"])
                if not (1 <= rp <= 65535):
                    raise ConfigValidationError("relay port must be 1..65535")
                self.relay.port = rp
            if "room" in rel:
                room = str(rel["room"]).strip()
                if room and not (32 <= len(room) <= 128):
                    raise ConfigValidationError("relay room token must be 32..128 characters")
                self.relay.room = room

    @classmethod
    def load(cls, state_dir: Path) -> "PCConfig":
        path = state_dir / "config.json"
        if not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        allowed_raw = raw.get("allowed_actions", {})
        allowed = {
            str(k): [str(arg) for arg in v]
            for k, v in allowed_raw.items()
            if isinstance(v, list) and v
        }
        return cls(
            pc_name=str(raw.get("pc_name") or socket.gethostname() or "AegisLink-PC"),
            bind_host=str(raw.get("bind_host", "0.0.0.0")),
            port=int(raw.get("port", 8443)),
            ipc_port=int(raw.get("ipc_port", 18443)),
            input_enabled=bool(raw.get("input_enabled", True)),
            clipboard_sync_enabled=bool(raw.get("clipboard_sync_enabled", True)),
            screen_share_enabled=bool(raw.get("screen_share_enabled", True)),
            file_access_enabled=bool(raw.get("file_access_enabled", False)),
            file_access_root=str(raw.get("file_access_root", "")),
            connect_peers=[
                str(p).strip() for p in raw.get("connect_peers", []) if str(p).strip()
            ]
            if isinstance(raw.get("connect_peers"), list)
            else [],
            dry_run=bool(raw.get("dry_run", False)),
            audit_logging_enabled=bool(raw.get("audit_logging_enabled", True)),
            scrcpy_defaults=ScrcpyDefaults.from_dict(raw.get("scrcpy_defaults")),
            relay=RelayConfig.from_dict(raw.get("relay")),
            allowed_actions=allowed,
        )

    def save(self, state_dir: Path) -> Path:
        state_dir.mkdir(parents=True, exist_ok=True)
        path = state_dir / "config.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(path)
        return path
