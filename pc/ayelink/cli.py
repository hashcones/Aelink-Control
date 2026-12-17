"""Command-line interface for Aye-Link PC Companion."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .config import PCConfig
from .daemon import AyeLinkServer, send_ipc_request
from .input_backend import create_default_input_backend
from .ngrok_tunnel import NgrokEndpoint, NgrokError, NgrokTunnelManager
from .pairing import PairingServer
from .pki import PKIError, PKIManager
from .relay import ZeroKnowledgeRelay
from .scrcpy_bridge import launch_remote_scrcpy

DEFAULT_STATE_DIR = Path.home() / ".ayelink"


def _prompt_new_passphrase() -> str | None:
    env_pw = os.environ.get("AYELINK_KEY_PASSPHRASE")
    if env_pw:
        return env_pw
    pw1 = getpass.getpass("New key passphrase (leave blank for none): ")
    if not pw1:
        return None
    pw2 = getpass.getpass("Confirm key passphrase: ")
    if pw1 != pw2:
        print("Passphrases do not match.", file=sys.stderr)
        raise SystemExit(1)
    return pw1


def _unlock_pki_if_needed(pki: PKIManager) -> bool:
    if not pki.has_encrypted_keys():
        return True
    pw = os.environ.get("AYELINK_KEY_PASSPHRASE")
    if pw is None:
        try:
            pw = getpass.getpass("Enter Aye-Link key passphrase: ")
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.", file=sys.stderr)
            return False
    if not pki.verify_passphrase(pw):
        print("Error: Incorrect passphrase — unable to decrypt PKI private keys.", file=sys.stderr)
        return False
    pki.passphrase = pw
    return True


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
    passphrase: str | None = None
    if args.encrypt_keys:
        passphrase = _prompt_new_passphrase()
    info = pki.init_pki(
        pc_name=args.name,
        extra_hosts=args.san,
        force=args.force,
        passphrase=passphrase,
    )
    cfg = PCConfig.load(pki.state_dir)
    if args.name:
        cfg.pc_name = args.name
    cfg.save(pki.state_dir)
    print(f"Aye-Link PKI & config ready in {pki.state_dir}")
    print(f"  CA SHA-256:     {info['ca_fingerprint']}")
    print(f"  Server SHA-256: {info['server_fingerprint']}")
    print(f"  Key Encryption: {'ON (passphrase-protected)' if pki.has_encrypted_keys() else 'OFF'}")
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    if not pki.is_initialized():
        print("PKI not initialized. Run `ayelink init` first.", file=sys.stderr)
        return 1
    current_pw: str | None = None
    if pki.has_encrypted_keys():
        current_pw = os.environ.get("AYELINK_KEY_PASSPHRASE")
        if current_pw is None:
            current_pw = getpass.getpass("Current key passphrase: ")
        if not pki.verify_passphrase(current_pw):
            print("Error: Incorrect current passphrase.", file=sys.stderr)
            return 1
    new_pw = None if args.remove else _prompt_new_passphrase()
    try:
        pki.set_passphrase(new_pw, current_passphrase=current_pw)
    except PKIError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if new_pw:
        print("Private keys (ca.key, pc.key) are now encrypted with your passphrase. Existing paired phones do not need to re-pair.")
    else:
        print("Passphrase removed from private keys (ca.key, pc.key).")
    return 0


def cmd_pair(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    if not pki.is_initialized():
        print("PKI not initialized yet — initializing automatically...")
        pki.init_pki(pc_name=args.name)
    if not _unlock_pki_if_needed(pki):
        return 1
    cfg = PCConfig.load(pki.state_dir)

    async def _run() -> int:
        server = PairingServer(
            pki=pki,
            bind_host=args.bind,
            pair_port=args.pair_port,
            tunnel_port=args.port or cfg.port,
            advertise_host=args.host,
            pc_name=args.name or cfg.pc_name,
            ttl_seconds=args.ttl,
        )
        session = await server.start()
        uri = session.pairing_uri()
        print("\n=== Aye-Link One-Time Pairing ===")
        print(f"Expires in {args.ttl}s | Single-use token | TLS 1.3 pinned")
        _print_qr_if_available(uri)
        print(f"\nPairing URI (scan QR or paste in Aye-Link Android app):\n{uri}\n")
        print("Waiting for Android device to enroll...")
        res = await server.wait_for_pairing()
        if res is None:
            print("Pairing timed out with no device enrolled.")
            return 1
        print(f"Paired successfully: {res['device_name']} ({res['fingerprint'][:16]}...)")
        return 0

    return asyncio.run(_run())


async def _ngrok_pairing(args, pki, cfg, ngrok: NgrokTunnelManager, main_ep: NgrokEndpoint) -> None:
    """Run a one-time pairing session reachable through a second ngrok TCP tunnel."""
    server = PairingServer(
        pki=pki,
        bind_host="127.0.0.1",  # only reachable via the ngrok tunnel
        pair_port=0,
        tunnel_port=main_ep.public_port,
        advertise_host=main_ep.public_host,
        pc_name=args.name or cfg.pc_name,
        ttl_seconds=args.ttl,
    )
    session = await server.start()
    try:
        pair_ep = await ngrok.open_tcp("ayelink-pair", server.bound_pair_port)
    except NgrokError as exc:
        print(f"[ngrok] Could not open pairing tunnel: {exc}", file=sys.stderr)
        await server.stop()
        return
    if pair_ep.public_host != main_ep.public_host:
        print(
            f"[ngrok] Warning: pairing tunnel host {pair_ep.public_host} differs from {main_ep.public_host}; "
            "the app uses one host for both, pairing may fail.",
            file=sys.stderr,
        )
    session.pair_port = pair_ep.public_port
    uri = session.pairing_uri()
    print("\n=== Aye-Link One-Time Pairing (via ngrok) ===")
    print(f"Expires in {args.ttl}s | Single-use token | TLS 1.3 pinned")
    _print_qr_if_available(uri)
    print(f"\nPairing URI (scan QR or paste in Aye-Link Android app):\n{uri}\n")
    try:
        res = await server.wait_for_pairing()
        if res is None:
            print("Pairing timed out with no device enrolled.")
        else:
            print(f"Paired successfully: {res['device_name']} ({res['fingerprint'][:16]}...)")
    finally:
        await ngrok.close_tunnel("ayelink-pair")


def cmd_serve(args: argparse.Namespace) -> int:
    pki = PKIManager(Path(args.state_dir))
    if not pki.is_initialized():
        print("PKI not initialized. Run `ayelink init` first.", file=sys.stderr)
        return 1
    if not _unlock_pki_if_needed(pki):
        return 1

    cfg = PCConfig.load(pki.state_dir)
    if args.name:
        cfg.pc_name = args.name
    if args.dry_run:
        cfg.dry_run = True
    if args.enable_files:
        cfg.file_access_enabled = True
    if args.files_root:
        cfg.file_access_root = args.files_root
    if args.connect:
        for peer in args.connect:
            p = str(peer).strip()
            if p and p not in cfg.connect_peers:
                cfg.connect_peers.append(p)
    if args.enable_files or args.files_root or args.connect:
        cfg.save(pki.state_dir)

    backend = create_default_input_backend(
        dry_run=cfg.dry_run,
        allowed_actions=cfg.allowed_actions,
    )
    server = AyeLinkServer(
        pki=pki,
        bind_host=args.bind or cfg.bind_host,
        port=args.port if args.port is not None else cfg.port,
        ipc_port=args.ipc_port if args.ipc_port is not None else cfg.ipc_port,
        input_backend=backend,
        config=cfg,
    )

    async def _run() -> None:
        await server.start()
        print(
            f"[Aye-Link v{__version__}] Listening for mTLS phones on {server.bind_host}:{server.bound_port}"
        )
        print(f"  CA SHA-256:  {pki.ca_fingerprint()[:16]}...")
        print(f"  IPC Control: 127.0.0.1:{server.bound_ipc_port}")
        print(f"  Relay Mode:  {'ON -> ' + cfg.relay.host if cfg.relay.enabled else 'OFF (Direct)'}")
        if cfg.connect_peers:
            print(f"  Outbound:    {', '.join(cfg.connect_peers)} (PC-initiated direct mTLS)")
        print(f"  Screenshare: {'ON' if cfg.screen_share_enabled else 'OFF'}")
        print(f"  File Access: {'ON (' + (cfg.file_access_root or str(Path.home())) + ')' if cfg.file_access_enabled else 'OFF'}")
        print(f"  Dry-run:     {cfg.dry_run}")

        ngrok: NgrokTunnelManager | None = None
        pair_task: asyncio.Task | None = None
        try:
            if args.ngrok:
                ngrok = NgrokTunnelManager(ngrok_bin=args.ngrok_bin)
                try:
                    await ngrok.start()
                    ep = await ngrok.open_tcp("ayelink", server.bound_port, args.ngrok_remote_addr)
                except NgrokError as exc:
                    print(f"[ngrok] {exc}", file=sys.stderr)
                    raise SystemExit(1)
                print(f"  ngrok TCP:   {ep.address}  ->  127.0.0.1:{server.bound_port}")
                print(
                    f"  On the phone: Settings > Connection & Transport > Host = {ep.public_host}, "
                    f"Port = {ep.public_port}, Relay Mode OFF, then 'Save & Reconnect Tunnel'."
                )
                if not args.ngrok_remote_addr:
                    print("  (Free ngrok addresses change on every restart; use --ngrok-remote-addr with a reserved TCP address to keep it fixed.)")
                if args.ngrok_pair:
                    pair_task = asyncio.create_task(_ngrok_pairing(args, pki, cfg, ngrok, ep))
            await asyncio.Event().wait()
        finally:
            if pair_task:
                pair_task.cancel()
            if ngrok:
                await ngrok.stop()
            await server.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        print("\nShutting down Aye-Link daemon.")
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
        max_fps=args.max_fps,
        extra_scrcpy_args=args.scrcpy_args,
    )


def cmd_relay(args: argparse.Namespace) -> int:
    async def _run() -> None:
        relay = ZeroKnowledgeRelay(host=args.bind, port=args.port)
        await relay.start()
        print(f"[Aye-Link Relay] Zero-knowledge TCP relay listening on {args.bind}:{relay.bound_port}")
        try:
            await asyncio.Event().wait()
        finally:
            await relay.stop()

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        print("\nRelay stopped.")
    return 0


def cmd_files(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    action = args.files_action
    try:
        if action == "ls":
            res = asyncio.run(
                send_ipc_request(
                    state_dir,
                    {"cmd": "phone_fs_list", "device": args.device, "path": args.path or ""},
                )
            )
            if not res.get("ok"):
                print(f"Error: {res.get('error', 'unknown')}", file=sys.stderr)
                return 1
            cur = res.get("path") or "/"
            print(f"Phone directory: {cur}")
            for entry in res.get("entries", []):
                tag = "<DIR>" if entry.get("is_dir") else f"{entry.get('size', 0):>10} B"
                print(f"  {tag:12}  {entry.get('name', '')}")
            return 0

        if action == "pull":
            remote = args.remote_path
            dest = Path(args.local_dest) if args.local_dest else Path.cwd() / Path(remote).name
            res = asyncio.run(
                send_ipc_request(
                    state_dir,
                    {
                        "cmd": "phone_file_pull",
                        "device": args.device,
                        "remote_path": remote,
                        "local_dest": str(dest.resolve()),
                    },
                    timeout=180.0,
                )
            )
            if not res.get("ok"):
                print(f"Error: {res.get('error', 'unknown')}", file=sys.stderr)
                return 1
            print(f"Pulled {res.get('bytes', 0)} bytes -> {res.get('path')}")
            return 0

        if action == "push":
            src = Path(args.local_src).expanduser().resolve()
            remote = args.remote_path or src.name
            res = asyncio.run(
                send_ipc_request(
                    state_dir,
                    {
                        "cmd": "phone_file_push",
                        "device": args.device,
                        "local_src": str(src),
                        "remote_path": remote,
                    },
                    timeout=180.0,
                )
            )
            if not res.get("ok"):
                print(f"Error: {res.get('error', 'unknown')}", file=sys.stderr)
                return 1
            print(f"Pushed {res.get('bytes', 0)} bytes -> phone:{res.get('remote_path')}")
            return 0
    except Exception as exc:
        print(f"File transfer failed: {exc}", file=sys.stderr)
        return 1
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ayelink",
        description="Aye-Link PC Companion — Secure Android remote control & encrypted scrcpy tunnel",
    )
    parser.add_argument(
        "--state-dir",
        default=str(DEFAULT_STATE_DIR),
        help="Directory for PKI keys, trusted devices, config, and audit logs (default: ~/.ayelink)",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Generate local ECDSA P-256 CA and server mTLS certificates")
    p_init.add_argument("--name", help="Friendly PC name")
    p_init.add_argument("--san", action="append", default=[], help="Extra SAN IP/hostname (e.g. Tailscale IP)")
    p_init.add_argument("--force", action="store_true", help="Regenerate PKI keys")
    p_init.add_argument(
        "--encrypt-keys",
        action="store_true",
        help="Encrypt ca.key and pc.key at rest with a passphrase (prompts or uses AYELINK_KEY_PASSPHRASE)",
    )
    p_init.set_defaults(func=cmd_init)

    p_passwd = sub.add_parser("passwd", help="Set, change, or remove the passphrase encrypting ca.key and pc.key")
    p_passwd.add_argument("--remove", action="store_true", help="Remove passphrase encryption from private keys")
    p_passwd.set_defaults(func=cmd_passwd)

    p_pair = sub.add_parser("pair", help="Start a one-time TLS pairing session for a new Android phone")
    p_pair.add_argument("--bind", default="0.0.0.0")
    p_pair.add_argument("--host", help="Host/IP advertised to the Android app (LAN or Tailscale IP)")
    p_pair.add_argument("--port", type=int, default=None, help="Main mTLS daemon port")
    p_pair.add_argument("--pair-port", type=int, default=8444, help="Ephemeral pairing port")
    p_pair.add_argument("--ttl", type=int, default=300, help="Pairing token TTL in seconds")
    p_pair.add_argument("--name", help="Friendly PC name")
    p_pair.set_defaults(func=cmd_pair)

    p_serve = sub.add_parser("serve", help="Run the persistent mTLS daemon")
    p_serve.add_argument("--bind", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--ipc-port", type=int, default=None)
    p_serve.add_argument("--name", help="Friendly PC name")
    p_serve.add_argument("--dry-run", action="store_true", help="Log PC control inputs without sending OS events")
    p_serve.add_argument("--enable-files", action="store_true", help="Enable opt-in PC file access for paired phones")
    p_serve.add_argument("--files-root", help="Restrict PC file access to this directory (default: home folder)")
    p_serve.add_argument(
        "--connect",
        action="append",
        default=[],
        help="Phone static LAN IP[:port] for PC-initiated outbound direct mTLS (e.g. 192.168.1.50:8443; works with VPN split-tunneling)",
    )
    p_serve.add_argument("--ngrok", action="store_true", help="Expose the daemon through an ngrok TCP tunnel")
    p_serve.add_argument("--ngrok-pair", action="store_true", help="With --ngrok: also start a one-time pairing session over ngrok")
    p_serve.add_argument("--ngrok-remote-addr", help="Reserved ngrok TCP address to use (e.g. 1.tcp.ngrok.io:20000)")
    p_serve.add_argument("--ngrok-bin", help="Path to the ngrok executable (default: from PATH)")
    p_serve.add_argument("--ttl", type=int, default=300, help="Pairing token TTL in seconds (with --ngrok-pair)")
    p_serve.set_defaults(func=cmd_serve)

    p_status = sub.add_parser("status", help="Show connected phones, synced config, and ADB tunnel status")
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
    p_sc.add_argument(
        "--turn-screen-off",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Privacy mode: keep phone screen off (defaults to synced app/PC config)",
    )
    p_sc.add_argument(
        "--stay-awake",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Prevent phone sleep while connected (defaults to synced app/PC config)",
    )
    p_sc.add_argument("--max-size", type=int, default=None, help="Max scrcpy video dimension (0 = native)")
    p_sc.add_argument("--bit-rate", default=None, help="scrcpy video bit-rate (e.g. 4M, 8M)")
    p_sc.add_argument("--max-fps", type=int, default=None, help="scrcpy max FPS (0 = unlimited)")
    p_sc.add_argument("scrcpy_args", nargs="*", help="Additional arguments passed to scrcpy")
    p_sc.set_defaults(func=cmd_scrcpy)

    p_files = sub.add_parser("files", help="Browse and transfer files with a connected Android phone (opt-in)")
    p_files.add_argument("--device", help="Device name or fingerprint prefix")
    fsub = p_files.add_subparsers(dest="files_action", required=True)
    p_fls = fsub.add_parser("ls", help="List files in the phone's shared folder")
    p_fls.add_argument("path", nargs="?", default="", help="Relative path inside phone shared folder")
    p_fpull = fsub.add_parser("pull", help="Download a file from the phone to this PC")
    p_fpull.add_argument("remote_path", help="Relative path on the phone")
    p_fpull.add_argument("local_dest", nargs="?", help="Local destination path (defaults to current dir)")
    p_fpush = fsub.add_parser("push", help="Upload a file from this PC to the phone's shared folder")
    p_fpush.add_argument("local_src", help="Local file path on this PC")
    p_fpush.add_argument("remote_path", nargs="?", help="Relative destination path on the phone")
    p_files.set_defaults(func=cmd_files)

    p_rel = sub.add_parser("relay", help="Run optional zero-knowledge TCP relay for CGNAT/cellular")
    p_rel.add_argument("--bind", default="0.0.0.0")
    p_rel.add_argument("--port", type=int, default=8445)
    p_rel.set_defaults(func=cmd_relay)

    p_gui = sub.add_parser("gui", help="Launch the minimalistic Aye-Link desktop GUI")
    p_gui.set_defaults(func=cmd_gui)

    return parser


def cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui

    return launch_gui(Path(args.state_dir))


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
