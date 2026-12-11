"""End-to-end automated security, protocol, pairing, PC remote, and encrypted ADB/scrcpy tunnel tests."""

from __future__ import annotations

import asyncio
import json
import ssl
import struct
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

# Allow running tests directly without pip install
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aegislink.daemon import AegisLinkServer, send_ipc_request
from aegislink.input_backend import DryRunInputBackend
from aegislink.pairing import PairingServer
from aegislink.pki import PKIManager, cert_fingerprint_sha256
from aegislink.protocol import (
    HEADER_SIZE,
    MAGIC_BYTE,
    MAX_PAYLOAD_SIZE,
    VERSION_BYTE,
    Frame,
    FrameType,
    MuxWriter,
    ProtocolError,
    read_frame,
)
from aegislink.relay import ZeroKnowledgeRelay


class TestAegisMuxProtocol(unittest.IsolatedAsyncioTestCase):
    async def test_frame_wire_layout_and_roundtrip(self) -> None:
        frame = Frame.stream_open(stream_id=7, target="adb", port=5555)
        raw = frame.encode()
        magic, ver, ftype, flags, sid, length = struct.unpack("!BBBBII", raw[:HEADER_SIZE])
        self.assertEqual(magic, MAGIC_BYTE)
        self.assertEqual(ver, VERSION_BYTE)
        self.assertEqual(ftype, int(FrameType.STREAM_OPEN))
        self.assertEqual(flags, 0)
        self.assertEqual(sid, 7)
        self.assertEqual(length, len(raw) - HEADER_SIZE)

        reader = asyncio.StreamReader()
        reader.feed_data(raw)
        reader.feed_eof()
        decoded = await read_frame(reader)
        self.assertIsNotNone(decoded)
        assert decoded is not None
        self.assertEqual(decoded.frame_type, FrameType.STREAM_OPEN)
        self.assertEqual(decoded.stream_id, 7)
        self.assertEqual(decoded.json_payload(), {"target": "adb", "port": 5555})

    async def test_rejects_bad_magic_and_oversized_frame(self) -> None:
        bad_magic = struct.pack("!BBBBII", 0xFF, 0x01, 0x06, 0, 0, 0)
        r1 = asyncio.StreamReader()
        r1.feed_data(bad_magic)
        r1.feed_eof()
        with self.assertRaises(ProtocolError):
            await read_frame(r1)

        oversized = struct.pack("!BBBBII", MAGIC_BYTE, VERSION_BYTE, 0x04, 0, 1, MAX_PAYLOAD_SIZE + 1)
        r2 = asyncio.StreamReader()
        r2.feed_data(oversized)
        r2.feed_eof()
        with self.assertRaises(ProtocolError):
            await read_frame(r2)


class TestEndToEndSecurityAndTunnel(unittest.IsolatedAsyncioTestCase):
    async def _enroll_phone(
        self, pki: PKIManager, tmp: Path, device_name: str = "Pixel 9 Pro"
    ) -> tuple[Path, Path, str]:
        pairing = PairingServer(
            pki=pki,
            bind_host="127.0.0.1",
            pair_port=0,
            tunnel_port=8443,
            advertise_host="127.0.0.1",
            pc_name="TestWorkstation",
            ttl_seconds=60,
        )
        session = await pairing.start()
        parsed = urllib.parse.urlparse(session.pairing_uri())
        q = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(parsed.scheme, "aegislink")
        self.assertEqual(parsed.netloc, "pair")
        expected_fp = q["fp"][0]
        token = q["token"][0]

        key_pem, csr_pem = pki.generate_client_key_and_csr(device_name)

        # Connect over TLS 1.3 without CA verification initially, pinning exact server SHA-256
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE

        # 1. Verify wrong token is rejected
        r_bad, w_bad = await asyncio.open_connection("127.0.0.1", session.pair_port, ssl=tls_ctx)
        w_bad.write((json.dumps({"token": "0" * 64, "device_name": "Evil", "csr_pem": csr_pem.decode()}) + "\n").encode())
        await w_bad.drain()
        bad_resp = json.loads((await r_bad.readline()).decode())
        self.assertFalse(bad_resp["ok"])
        w_bad.close()
        await w_bad.wait_closed()

        # 2. Valid one-time token enrollment with server SHA-256 fingerprint pin check
        reader, writer = await asyncio.open_connection("127.0.0.1", session.pair_port, ssl=tls_ctx)
        peer_der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        self.assertEqual(cert_fingerprint_sha256(peer_der), expected_fp)

        req = {"token": token, "device_name": device_name, "csr_pem": csr_pem.decode("ascii")}
        writer.write((json.dumps(req) + "\n").encode("utf-8"))
        await writer.drain()
        resp = json.loads((await reader.readline()).decode("utf-8"))
        writer.close()
        await writer.wait_closed()

        self.assertTrue(resp["ok"], f"Pairing failed: {resp}")
        client_cert = tmp / f"{device_name.replace(' ', '_')}.crt"
        client_key = tmp / f"{device_name.replace(' ', '_')}.key"
        client_cert.write_text(resp["client_cert_pem"], encoding="ascii")
        client_key.write_bytes(key_pem)

        # 3. Verify token replay is rejected before server stops
        r_rep, w_rep = await asyncio.open_connection("127.0.0.1", session.pair_port, ssl=tls_ctx)
        w_rep.write((json.dumps(req) + "\n").encode("utf-8"))
        await w_rep.drain()
        rep_resp = json.loads((await r_rep.readline()).decode("utf-8"))
        self.assertFalse(rep_resp["ok"])
        w_rep.close()
        await w_rep.wait_closed()

        await pairing.stop()
        return client_cert, client_key, resp["fingerprint"]

    async def test_full_mtls_remote_control_scrcpy_tunnel_and_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pki = PKIManager(tmp / "state")
            pki.init_pki(pc_name="TestWorkstation", extra_hosts=["127.0.0.1"])

            client_cert, client_key, phone_fp = await self._enroll_phone(pki, tmp)

            # Start PC companion daemon with DryRunInputBackend + one allowlisted custom action
            backend = DryRunInputBackend(allowed_actions={"ping_echo": ["echo", "hello-aegis"]})
            daemon = AegisLinkServer(
                pki=pki,
                bind_host="127.0.0.1",
                port=0,
                ipc_port=0,
                input_backend=backend,
                pc_name="TestWorkstation",
            )
            await daemon.start()

            # Start a mock local Android adbd loopback server (simulates locked phone 127.0.0.1:5555)
            async def _mock_adbd(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                try:
                    while True:
                        chunk = await r.read(65536)
                        if not chunk:
                            break
                        w.write(chunk)
                        await w.drain()
                finally:
                    w.close()

            mock_adb_server = await asyncio.start_server(_mock_adbd, "127.0.0.1", 0)
            mock_adb_port = mock_adb_server.sockets[0].getsockname()[1]

            # Connect simulated locked Android phone over TLS 1.3 mTLS
            client_ssl = pki.create_client_ssl_context(client_cert, client_key)
            p_reader, p_writer = await asyncio.open_connection(
                "127.0.0.1", daemon.bound_port, ssl=client_ssl
            )
            p_mux = MuxWriter(p_writer)

            # Phone sends hello (reporting locked=True, screen_on=False, adb_ready=True)
            await p_mux.write_frame(
                Frame.ctrl_json(
                    {
                        "type": "hello",
                        "device_name": "Pixel 9 Pro",
                        "adb_port": mock_adb_port,
                        "adb_ready": True,
                        "locked": True,
                        "screen_on": False,
                        "battery": 88,
                    }
                )
            )
            ack = await read_frame(p_reader)
            assert ack is not None
            self.assertEqual(ack.frame_type, FrameType.CTRL_JSON)
            self.assertEqual(ack.json_payload()["type"], "hello_ack")
            self.assertEqual(ack.json_payload()["allowed_actions"], ["ping_echo"])

            # --- Part A: Safe Phone -> PC Remote Control ---
            await p_mux.write_frame(Frame.ctrl_json({"type": "mouse_move", "dx": 42, "dy": -15}))
            await p_mux.write_frame(Frame.ctrl_json({"type": "mouse_click", "button": "left", "action": "click"}))
            await p_mux.write_frame(Frame.ctrl_json({"type": "key_event", "key": "volume_up", "modifiers": []}))
            await p_mux.write_frame(Frame.ctrl_json({"type": "text_input", "text": "secure!"}))
            await p_mux.write_frame(Frame.ctrl_json({"type": "clipboard_set", "text": "clip-123"}))
            await p_mux.write_frame(Frame.ctrl_json({"type": "clipboard_get", "id": "c1"}))
            clip_resp = await read_frame(p_reader)
            assert clip_resp is not None
            self.assertEqual(clip_resp.json_payload()["text"], "clip-123")

            # Allowlisted custom action succeeds
            await p_mux.write_frame(Frame.ctrl_json({"type": "pc_action", "id": "a1", "action": "custom:ping_echo"}))
            act_ok = await read_frame(p_reader)
            assert act_ok is not None
            self.assertTrue(act_ok.json_payload()["ok"])
            self.assertIn("hello-aegis", act_ok.json_payload()["result"]["stdout"])

            # Non-allowlisted action MUST be rejected
            await p_mux.write_frame(Frame.ctrl_json({"type": "pc_action", "id": "a2", "action": "custom:evil_shell"}))
            act_denied = await read_frame(p_reader)
            assert act_denied is not None
            self.assertFalse(act_denied.json_payload()["ok"])

            # Verify events recorded in DryRunInputBackend
            self.assertIn(("mouse_move", (42, -15)), backend.events)
            self.assertIn(("mouse_click", ("left", "click")), backend.events)
            self.assertIn(("text_input", "secure!"), backend.events)

            # --- Part A2: Live Bidirectional PC Config Sync & Security Guards ---
            await p_mux.write_frame(Frame.ctrl_json({"type": "get_pc_config", "id": "cfg1"}))
            cfg_resp = await read_frame(p_reader)
            assert cfg_resp is not None
            self.assertTrue(cfg_resp.json_payload()["ok"])
            self.assertEqual(cfg_resp.json_payload()["config"]["pc_name"], "TestWorkstation")

            # Android updates safe PC runtime settings (scrcpy defaults + pause input + disable clipboard)
            await p_mux.write_frame(
                Frame.ctrl_json(
                    {
                        "type": "update_pc_config",
                        "id": "cfg2",
                        "config": {
                            "pc_name": "Studio-PC",
                            "input_enabled": False,
                            "clipboard_sync_enabled": False,
                            "scrcpy_defaults": {
                                "turn_screen_off": True,
                                "max_size": 1080,
                                "bit_rate": "8M",
                                "max_fps": 90,
                            },
                        },
                    }
                )
            )
            upd_resp = await read_frame(p_reader)
            assert upd_resp is not None
            self.assertTrue(upd_resp.json_payload()["ok"])
            self.assertEqual(upd_resp.json_payload()["config"]["scrcpy_defaults"]["bit_rate"], "8M")

            # Verify live enforcement: mouse_move & clipboard_get rejected while paused/disabled
            await p_mux.write_frame(Frame.ctrl_json({"type": "mouse_move", "id": "m_paused", "dx": 5, "dy": 5}))
            paused_resp = await read_frame(p_reader)
            assert paused_resp is not None
            self.assertFalse(paused_resp.json_payload()["ok"])

            await p_mux.write_frame(Frame.ctrl_json({"type": "clipboard_get", "id": "c_dis"}))
            cdis_resp = await read_frame(p_reader)
            assert cdis_resp is not None
            self.assertFalse(cdis_resp.json_payload()["ok"])

            # Security invariant: Android MUST NEVER be allowed to modify allowed_actions remotely
            await p_mux.write_frame(
                Frame.ctrl_json(
                    {
                        "type": "update_pc_config",
                        "id": "cfg_evil",
                        "config": {"allowed_actions": {"pwn": ["sh", "-c", "id"]}},
                    }
                )
            )
            evil_resp = await read_frame(p_reader)
            assert evil_resp is not None
            self.assertFalse(evil_resp.json_payload()["ok"])

            # Re-enable input & clipboard
            await p_mux.write_frame(
                Frame.ctrl_json(
                    {
                        "type": "update_pc_config",
                        "id": "cfg3",
                        "config": {"input_enabled": True, "clipboard_sync_enabled": True},
                    }
                )
            )
            reenable_resp = await read_frame(p_reader)
            assert reenable_resp is not None
            self.assertTrue(reenable_resp.json_payload()["ok"])

            # --- Part B: Encrypted Remote scrcpy / ADB Loopback Tunnel While Phone Is Locked ---
            # Run a background phone-side tunnel loop to handle STREAM_OPEN("adb") strictly to 127.0.0.1
            phone_streams: dict[int, asyncio.StreamWriter] = {}

            async def _phone_loop() -> None:
                while True:
                    f = await read_frame(p_reader)
                    if f is None:
                        break
                    if f.frame_type == FrameType.STREAM_OPEN:
                        req = f.json_payload()
                        self.assertEqual(req["target"], "adb")
                        adb_r, adb_w = await asyncio.open_connection("127.0.0.1", int(req["port"]))
                        phone_streams[f.stream_id] = adb_w
                        await p_mux.write_frame(Frame.stream_open_ack(f.stream_id, ok=True))

                        async def _pump_adb(sid: int, ar: asyncio.StreamReader) -> None:
                            try:
                                while True:
                                    buf = await ar.read(32768)
                                    if not buf:
                                        break
                                    await p_mux.write_stream_bytes(sid, buf)
                            finally:
                                await p_mux.write_frame(Frame.stream_close(sid))

                        asyncio.create_task(_pump_adb(f.stream_id, adb_r))
                    elif f.frame_type == FrameType.STREAM_DATA:
                        w = phone_streams.get(f.stream_id)
                        if w:
                            w.write(f.payload)
                            await w.drain()
                    elif f.frame_type == FrameType.STREAM_CLOSE:
                        w = phone_streams.pop(f.stream_id, None)
                        if w:
                            w.close()

            phone_task = asyncio.create_task(_phone_loop())

            # PC opens local loopback ADB proxy via authenticated IPC
            ipc_resp = await send_ipc_request(pki.state_dir, {"cmd": "open_adb_proxy"})
            self.assertTrue(ipc_resp["ok"])
            self.assertEqual(ipc_resp["local_host"], "127.0.0.1")
            self.assertEqual(ipc_resp["scrcpy_defaults"]["max_size"], 1080)
            self.assertEqual(ipc_resp["scrcpy_defaults"]["bit_rate"], "8M")
            proxy_port = ipc_resp["local_port"]

            # Simulate PC adb/scrcpy sending 128 KiB binary stream through the encrypted mTLS tunnel!
            sc_r, sc_w = await asyncio.open_connection("127.0.0.1", proxy_port)
            payload = bytes(range(256)) * 512  # 131,072 bytes (> 2x MAX_PAYLOAD_SIZE)
            sc_w.write(payload)
            await sc_w.drain()
            echoed = await asyncio.wait_for(sc_r.readexactly(len(payload)), timeout=5.0)
            self.assertEqual(echoed, payload)
            sc_w.close()
            await sc_w.wait_closed()

            # Verify status IPC shows locked phone telemetry
            status_resp = await send_ipc_request(pki.state_dir, {"cmd": "status"})
            self.assertTrue(status_resp["ok"])
            self.assertEqual(len(status_resp["connected_devices"]), 1)
            self.assertTrue(status_resp["connected_devices"][0]["status"]["locked"])

            # --- Part C: Unauthorized IPC & Device Revocation ---
            meta = json.loads((pki.state_dir / "daemon.ipc.json").read_text())
            bad_r, bad_w = await asyncio.open_connection("127.0.0.1", meta["port"])
            bad_w.write(b'{"token":"wrong","cmd":"status"}\n')
            await bad_w.drain()
            unauth = json.loads((await bad_r.readline()).decode())
            self.assertFalse(unauth["ok"])
            bad_w.close()
            await bad_w.wait_closed()

            # Disconnect & revoke the phone certificate, then prove reconnection is rejected
            phone_task.cancel()
            p_mux.close()
            await p_mux.wait_closed()
            self.assertIsNotNone(pki.trusted_store.revoke(phone_fp[:12]))

            rev_r, rev_w = await asyncio.open_connection(
                "127.0.0.1", daemon.bound_port, ssl=client_ssl
            )
            # Server immediately closes connection because cert fingerprint is revoked
            eof_frame = await asyncio.wait_for(read_frame(rev_r), timeout=3.0)
            self.assertIsNone(eof_frame)
            rev_w.close()
            await rev_w.wait_closed()

            # Verify audit log recorded key security events
            audit_lines = (pki.state_dir / "audit.jsonl").read_text().splitlines()
            events = [json.loads(line)["event"] for line in audit_lines]
            self.assertIn("phone_connected", events)
            self.assertIn("adb_proxy_opened", events)
            self.assertIn("pc_control_rejected", events)
            self.assertIn("connection_rejected", events)

            mock_adb_server.close()
            await mock_adb_server.wait_closed()
            await daemon.stop()


class TestZeroKnowledgeRelay(unittest.IsolatedAsyncioTestCase):
    async def test_relay_pairs_two_peers_and_forwards_opaque_bytes(self) -> None:
        relay = ZeroKnowledgeRelay(host="127.0.0.1", port=0)
        await relay.start()
        try:
            room = "a" * 40
            r1, w1 = await asyncio.open_connection("127.0.0.1", relay.bound_port)
            r2, w2 = await asyncio.open_connection("127.0.0.1", relay.bound_port)

            w1.write((json.dumps({"role": "pc", "room": room}) + "\n").encode())
            await w1.drain()
            w2.write((json.dumps({"role": "phone", "room": room}) + "\n").encode())
            await w2.drain()

            resp1 = json.loads((await r1.readline()).decode())
            resp2 = json.loads((await r2.readline()).decode())
            self.assertTrue(resp1["ok"])
            self.assertTrue(resp2["ok"])

            w1.write(b"opaque-tls13-ciphertext")
            await w1.drain()
            got = await asyncio.wait_for(r2.readexactly(23), timeout=3.0)
            self.assertEqual(got, b"opaque-tls13-ciphertext")

            w1.close()
            w2.close()
            await w1.wait_closed()
            await w2.wait_closed()
        finally:
            await relay.stop()

    async def test_end_to_end_mtls_over_zero_knowledge_relay(self) -> None:
        from aegislink.config import PCConfig, RelayConfig

        relay = ZeroKnowledgeRelay(host="127.0.0.1", port=0)
        await relay.start()
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pki = PKIManager(tmp / "state")
            pki.init_pki(pc_name="RelayPC", extra_hosts=["127.0.0.1"])
            key_pem, csr_pem = pki.generate_client_key_and_csr("RelayPhone")
            cert_pem, _ = pki.sign_client_csr(csr_pem, "RelayPhone")
            c_cert = tmp / "phone.crt"
            c_key = tmp / "phone.key"
            c_cert.write_bytes(cert_pem)
            c_key.write_bytes(key_pem)

            room = "b" * 48
            cfg = PCConfig(
                pc_name="RelayPC",
                relay=RelayConfig(enabled=True, host="127.0.0.1", port=relay.bound_port, room=room),
            )
            daemon = AegisLinkServer(
                pki=pki,
                bind_host="127.0.0.1",
                port=0,
                ipc_port=0,
                input_backend=DryRunInputBackend(),
                config=cfg,
            )
            await daemon.start()
            try:
                # Phone connects to relay, pairs room, and upgrades pipe to TLS 1.3 mTLS
                r, w = await asyncio.open_connection("127.0.0.1", relay.bound_port)
                w.write((json.dumps({"role": "phone", "room": room}) + "\n").encode())
                await w.drain()
                paired = json.loads((await asyncio.wait_for(r.readline(), timeout=5.0)).decode())
                self.assertTrue(paired["ok"])

                client_ssl = pki.create_client_ssl_context(c_cert, c_key)
                await w.start_tls(client_ssl)

                mux = MuxWriter(w)
                await mux.write_frame(Frame.ctrl_json({"type": "hello", "device_name": "RelayPhone"}))
                ack = await asyncio.wait_for(read_frame(r), timeout=5.0)
                assert ack is not None
                self.assertEqual(ack.json_payload()["type"], "hello_ack")
                self.assertEqual(ack.json_payload()["pc_name"], "RelayPC")

                mux.close()
                await mux.wait_closed()
            finally:
                await daemon.stop()
                await relay.stop()


if __name__ == "__main__":
    unittest.main()
