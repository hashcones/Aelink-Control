"""Encrypted remote scrcpy launcher over the local AegisLink mTLS ADB proxy."""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import time
from pathlib import Path

from .daemon import send_ipc_request


def launch_remote_scrcpy(
    state_dir: Path,
    device: str | None = None,
    remote_adb_port: int | None = None,
    local_port: int = 0,
    turn_screen_off: bool | None = None,
    stay_awake: bool | None = None,
    max_size: int | None = None,
    bit_rate: str | None = None,
    max_fps: int | None = None,
    extra_scrcpy_args: list[str] | None = None,
) -> int:
    """Open an encrypted loopback ADB proxy, connect adb, launch scrcpy, and clean up on exit.

    Any unset option falls back to the synced `scrcpy_defaults` configured from the Android app
    or ~/.aegislink/config.json.
    """
    adb_bin = shutil.which("adb")
    scrcpy_bin = shutil.which("scrcpy")
    if not adb_bin:
        raise RuntimeError("'adb' not found on PATH. Install Android Platform Tools.")
    if not scrcpy_bin:
        raise RuntimeError("'scrcpy' not found on PATH. Install scrcpy (https://github.com/Genymobile/scrcpy).")

    resp = asyncio.run(
        send_ipc_request(
            state_dir,
            {
                "cmd": "open_adb_proxy",
                "device": device,
                "local_port": local_port,
                "remote_adb_port": remote_adb_port,
            },
        )
    )
    if not resp.get("ok"):
        raise RuntimeError(f"Failed to open encrypted ADB tunnel: {resp.get('error')}")

    defaults = resp.get("scrcpy_defaults", {})
    eff_turn_off = defaults.get("turn_screen_off", True) if turn_screen_off is None else turn_screen_off
    eff_stay_awake = defaults.get("stay_awake", True) if stay_awake is None else stay_awake
    eff_max_size = defaults.get("max_size", 1280) if max_size is None else max_size
    eff_bit_rate = defaults.get("bit_rate", "4M") if bit_rate is None else bit_rate
    eff_max_fps = defaults.get("max_fps", 60) if max_fps is None else max_fps

    target_addr = f"127.0.0.1:{resp['local_port']}"
    bound_port = int(resp["local_port"])
    dev_fp = resp["fingerprint"]
    print(f"[AegisLink] Encrypted ADB tunnel open -> {target_addr} ({resp['device_name']})")

    try:
        connect_proc = subprocess.run(
            [adb_bin, "connect", target_addr],
            capture_output=True,
            text=True,
            check=False,
        )
        print((connect_proc.stdout or connect_proc.stderr).strip())
        if connect_proc.returncode != 0:
            return connect_proc.returncode

        time.sleep(0.5)

        cmd = [
            scrcpy_bin,
            "-s",
            target_addr,
            "--video-bit-rate",
            str(eff_bit_rate),
            "--window-title",
            f"AegisLink (mTLS) — {resp['device_name']}",
        ]
        if int(eff_max_size) > 0:
            cmd.extend(["--max-size", str(eff_max_size)])
        if int(eff_max_fps) > 0:
            cmd.extend(["--max-fps", str(eff_max_fps)])
        if eff_turn_off:
            cmd.append("--turn-screen-off")
        if eff_stay_awake:
            cmd.append("--stay-awake")
        if extra_scrcpy_args:
            cmd.extend(extra_scrcpy_args)

        print(f"[AegisLink] Launching: {' '.join(cmd)}")
        proc = subprocess.run(cmd, check=False)
        return proc.returncode
    finally:
        subprocess.run([adb_bin, "disconnect", target_addr], capture_output=True, check=False)
        try:
            asyncio.run(
                send_ipc_request(
                    state_dir,
                    {"cmd": "close_adb_proxy", "device": dev_fp, "local_port": bound_port},
                )
            )
        except Exception:
            pass
        print("[AegisLink] Encrypted ADB tunnel closed.")
