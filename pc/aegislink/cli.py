"""Command-line interface for AegisLink PC Companion."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .daemon import AegisLinkServer, send_ipc_request
from .input_backend import create_default_input_backend
from .pairing import PairingServer
from .pki import PKIManager
from .relay import ZeroKnowledgeRelay
from .scrcpy_bridge import launch_remote_scrcpy

DEFAULT_STATE_DIR = Path.home() / ".aegislink"


def _load_allowed_actions(state_dir: Path) -> dict[str, list[str]]:
    cfg_path = state_dir / "config.json"
    if not cfg_path.exists():
        return {}
    data = json.loads(cfg_path.read_text(encoding="utf-8"))
    raw = data.get("allowed_actions", {})
    return {
        str(k): [str(arg) for arg in v]
        for k, v in raw.items()
        if isinstance(v, list) and v
    }


def _print_qr_if_available(uri: str) -> None:
    try:
        import qrcode  # type: ignore

        qr = qrcode.QRCode(border=1)
        qr.add_data(uri)
        qr.make(fit=True)
        qr.print_ascii(invert=True)
    except ImportError:
        print("(Tip: install optional 'qrcode' package with `pip install qrcode` to display an ASCII QR code)")


def cmd_init(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    info = pki.init_pki(pc_name=args.name, extra_hosts=args.san, force=args.force)
    cfg_path = pki.state_dir / "config.json"
    if not cfg_path.exists():
        cfg_path.write_text(
            json.dumps(
                {
                    "allowed_actions": {
                        "lock_demo_echo": ["echo", "AegisLink allowlisted action works"]
                    }
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    print(f"AegisLink PKI ready in {pki.state_dir}")
    print(f"  CA SHA-256:     {info['ca_fingerprint']}")
    print(f"  Server SHA-256: {info['server_fingerprint']}")
    return 0


def cmd_pair(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    if not pki.is_initialized():
        print("PKI not initialized yet — initializing automatically...")
        pki.init_pki(pc_name=args.name)

    async def _run() -> int:
        server = PairingServer(
            pki=pki,
            bind_host=args.bind,
            pair_port=args.pair_port,
            tunnel_port=args.port,
            advertise_host=args.host,
            pc_name=args.name,
            ttl_seconds=args.ttl,
        )
        session = await server.start()
        uri = session.pairing_uri()
        print("\n=== AegisLink One-Time Pairing ===")
        print(f"Expires in {args.ttl}s | Single-use token | TLS 1.3 pinned")
        _print_qr_if_available(uri)
        print(f"\nPairing URI (scan QR or paste in AegisLink Android app):\n{uri}\n")
        print("Waiting for Android device to enroll...")
        res = await server.wait_for_pairing()
        if res is None:
            print("Pairing timed out with no device enrolled.")
            return 1
        print(f"Paired successfully: {res['device_name']} ({res['fingerprint'][:16]}...)")
        return 0

    return asyncio.run(_run())


def cmd_serve(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    if not pki.is_initialized():
        print("PKI not initialized. Run `aegislink init` first.", file=sys.stderr)
        return 1

    allowed = _load_allowed_actions(pki.state_dir)
    backend = create_default_input_backend(dry_run=args.dry_run, allowed_actions=allowed)
    server = AegisLinkServer(
        pki=pki,
        bind_host=args.bind,
        port=args.port,
        ipc_port=args.ipc_port,
        input_backend=backend,
        pc_name=args.name,
    )

    async def _run() -> None:
        await server.start()
        print(
            f"[AegisLink v{__version__}] Listening for mTLS phones on {args.bind}:{server.bound_port}"
        )
        print(f"  CA SHA-256:  {pki.ca_fingerprint()[:16]}...")
        print(f"  IPC Control: 127.0.0.1:{server.bound_ipc_port}")
        print(f"  Dry-run:     {args.dry_run}")
        try:
            await asyncio.Event().wait()
        finally:
            await server.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        print("\nShutting down AegisLink daemon.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    resp = asyncio.run(send_ipc_request(Path(args.state_dir), {"cmd": "status"}))
    print(json.dumps(resp, indent=2))
    return 0 if resp.get("ok") else 1


def cmd_devices(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    devices = pki.trusted_store.list_devices()
    if not devices:
        print("No paired Android devices.")
        return 0
    for d in devices:
        state = "REVOKED" if d.revoked else "TRUSTED"
        print(f"{d.fingerprint[:16]}  [{state:7s}]  {d.device_name}  (paired {d.paired_at})")
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    dev = pki.trusted_store.revoke(args.fingerprint)
    if dev is None:
        print("No unique device matched that fingerprint prefix.", file=sys.stderr)
        return 1
    print(f"Revoked {dev.device_name} ({dev.fingerprint[:16]}...)")
    try:
        asyncio.run(
            send_ipc_request(
                Path(args.state_dir), {"cmd": "disconnect", "fingerprint": dev.fingerprint}
            )
        )
        print("Active session forcefully disconnected.")
    except Exception:
        pass
    return 0


def cmd_scrcpy(args: argparse.Namespace) -> int:
    return launch_remote_scrcpy(
        state_dir=Path(args.state_dir),
        device=args.device,
        remote_adb_port=args.adb_port,
        local_port=args.local_port,
        turn_screen_off=args.turn_screen_off,
        stay_awake=args.stay_awake,
        max_size=args.max_size,
        bit_rate=args.bit_rate,
        extra_scrcpy_args=args.scrcpy_args,
    )


def cmd_relay(args: argparse.Namespace) -> int:
    async def _run() -> None:
        relay = ZeroKnowledgeRelay(host=args.bind, port=args.port)
        await relay.start()
        print(f"[AegisLink Relay] Zero-knowledge TCP relay listening on {args.bind}:{relay.bound_port}")
        try:
            await asyncio.Event().wait()
        finally:
            await relay.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        print("\nRelay stopped.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegislink",
        description="AegisLink PC Companion — Secure Android remote control & encrypted scrcpy tunnel",
    )
    parser.add_argument(
        "--state-dir",
        default=str(DEFAULT_STATE_DIR),
        help="Directory for PKI keys, trusted devices, and audit logs (default: ~/.aegislink)",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate local ECDSA P-256 CA and server mTLS certificates")
    p_init.add_argument("--name", help="Friendly PC name")
    p_init.add_argument("--san", action="append", default=[], help="Extra SAN IP/hostname (e.g. Tailscale IP)")
    p_init.add_argument("--force", action="store_true", help="Regenerate PKI keys")
    p_init.set_defaults(func=cmd_init)

    p_pair = sub.add_parser("pair", help="Start a one-time TLS pairing session for a new Android phone")
    p_pair.add_argument("--bind", default="0.0.0.0")
    p_pair.add_argument("--host", help="Host/IP advertised to the Android app (LAN or Tailscale IP)")
    p_pair.add_argument("--port", type=int, default=8443, help="Main mTLS daemon port")
    p_pair.add_argument("--pair-port", type=int, default=8444, help="Ephemeral pairing port")
    p_pair.add_argument("--ttl", type=int, default=300, help="Pairing token TTL in seconds")
    p_pair.add_argument("--name", help="Friendly PC name")
    p_pair.set_defaults(func=cmd_pair)

    p_serve = sub.add_parser("serve", help="Run the persistent mTLS daemon")
    p_serve.add_argument("--bind", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8443)
    p_serve.add_argument("--ipc-port", type=int, default=18443)
    p_serve.add_argument("--name", help="Friendly PC name")
    p_serve.add_argument("--dry-run", action="store_true", help="Log PC control inputs without sending OS events")
    p_serve.set_defaults(func=cmd_serve)

    p_status = sub.add_parser("status", help="Show connected phones and ADB tunnel status")
    p_status.set_defaults(func=cmd_status)

    p_dev = sub.add_parser("devices", help="List paired Android devices")
    p_dev.set_defaults(func=cmd_devices)

    p_rev = sub.add_parser("revoke", help="Revoke a paired Android device by fingerprint prefix")
    p_rev.add_argument("fingerprint", help="Certificate SHA-256 prefix")
    p_rev.set_defaults(func=cmd_revoke)

    p_sc = sub.add_parser("scrcpy", help="Launch encrypted remote scrcpy session to a connected phone")
    p_sc.add_argument("--device", help="Device name or fingerprint prefix")
    p_sc.add_argument("--adb-port", type=int, help="Override remote ADB loopback port on phone")
    p_sc.add_argument("--local-port", type=int, default=0, help="Local 127.0.0.1 proxy port (0 = auto)")
    p_sc.add_argument("--turn-screen-off", action="store_true", help="Privacy mode: keep phone screen off")
    p_sc.add_argument("--stay-awake", action="store_true", help="Prevent phone sleep while connected")
    p_sc.add_argument("--max-size", type=int, default=1280)
    p_sc.add_argument("--bit-rate", default="4M")
    p_sc.add_argument("scrcpy_args", nargs="*", help="Additional arguments passed to scrcpy")
    p_sc.set_defaults(func=cmd_scrcpy)

    p_rel = sub.add_parser("relay", help="Run optional zero-knowledge TCP relay for CGNAT/cellular")
    p_rel.add_argument("--bind", default="0.0.0.0")
    p_rel.add_argument("--port", type=int, default=8445)
    p_rel.set_defaults(func=cmd_relay)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
