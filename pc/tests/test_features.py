"""Unit and integration tests for screenshare, Windows shortcut keys, and bidirectional file access."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aegislink.config import ConfigValidationError, PCConfig
from aegislink.daemon import AegisLinkServer
from aegislink.file_transfer import FileAccessError, list_directory, resolve_safe_path
from aegislink.input_backend import DryRunInputBackend
from aegislink.pki import PKIManager
from aegislink.protocol import Frame, FrameType, MuxWriter, read_frame
from aegislink.screen_share import SCREEN_FRAME_HEADER, CapturedFrame


class TestFileTransferSecurity(unittest.TestCase):
    def test_sandbox_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "shared"
            root.mkdir()
            (root / "hello.txt").write_text("hi", encoding="utf-8")

            listing = list_directory(root, "")
            self.assertEqual([e["name"] for e in listing["entries"]], ["hello.txt"])

            with self.assertRaises(FileAccessError):
                resolve_safe_path(root, "../outside.txt")

            with self.assertRaises(FileAccessError):
                resolve_safe_path(root, "sub/../../outside.txt")

    def test_remote_cannot_override_file_access_root(self) -> None:
        cfg = PCConfig()
        with self.assertRaises(ConfigValidationError):
            cfg.apply_remote_patch({"file_access_root": "/"})
        cfg.apply_remote_patch({"file_access_enabled": True, "screen_share_enabled": False})
        self.assertTrue(cfg.file_access_enabled)
        self.assertFalse(cfg.screen_share_enabled)

    def test_passphrase_encrypted_keys_openssl_and_cryptography(self) -> None:
        from aegislink import pki as pki_mod

        modes = [False]
        if pki_mod._has_cryptography():
            modes.append(True)
        for use_crypto_only in modes:
            with tempfile.TemporaryDirectory() as tmp:
                mgr = PKIManager(Path(tmp))
                patcher = (
                    mock.patch.object(pki_mod, "_find_openssl", return_value=None)
                    if use_crypto_only
                    else mock.MagicMock()
                )
                with patcher:
                    info = mgr.init_pki(pc_name="VaultPC")
                    self.assertFalse(mgr.has_encrypted_keys())

                    # Encrypt existing keys in place without changing cert fingerprints
                    mgr.set_passphrase("s3cr3t-pass!")
                    self.assertTrue(mgr.has_encrypted_keys())
                    self.assertEqual(mgr.ca_fingerprint(), info["ca_fingerprint"])
                    self.assertEqual(mgr.server_fingerprint(), info["server_fingerprint"])
                    self.assertFalse(mgr.verify_passphrase("wrong-pass"))
                    self.assertTrue(mgr.verify_passphrase("s3cr3t-pass!"))

                    # Sign a client CSR and build server SSLContext using encrypted keys
                    _, csr_pem = mgr.generate_client_key_and_csr("Pixel")
                    cert_pem, fp = mgr.sign_client_csr(csr_pem, "Pixel")
                    self.assertEqual(len(fp), 64)
                    self.assertIn(b"BEGIN CERTIFICATE", cert_pem)
                    mgr.create_server_ssl_context(require_client_cert=True)

                    # Rotate passphrase, then remove it
                    mgr.set_passphrase("new-pass!", current_passphrase="s3cr3t-pass!")
                    self.assertTrue(mgr.verify_passphrase("new-pass!"))
                    mgr.set_passphrase(None, current_passphrase="new-pass!")
                    self.assertFalse(mgr.has_encrypted_keys())


class TestScreenshareShortcutsAndFilesOverMtls(unittest.IsolatedAsyncioTestCase):
    async def test_screenshare_shortcuts_and_file_transfer_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            share_root = Path(tmp) / "pc_files"
            share_root.mkdir()
            (share_root / "note.txt").write_bytes(b"hello from pc over mtls!")

            pki = PKIManager(state_dir)
            pki.init_pki(pc_name="WinPC")
            ckey_pem, ccsr_pem = pki.generate_client_key_and_csr("AndroidTest")
            ccert_pem, _ = pki.sign_client_csr(ccsr_pem, "AndroidTest")
            ckey = Path(tmp) / "client.key"
            ccert = Path(tmp) / "client.crt"
            ckey.write_bytes(ckey_pem)
            ccert.write_bytes(ccert_pem)

            cfg = PCConfig(
                pc_name="WinPC",
                file_access_enabled=False,  # starts OFF
                file_access_root=str(share_root),
                screen_share_enabled=True,
            )
            backend = DryRunInputBackend()
            server = AegisLinkServer(
                pki=pki,
                bind_host="127.0.0.1",
                port=0,
                ipc_port=0,
                input_backend=backend,
                config=cfg,
            )
            await server.start()
            try:
                ssl_ctx = pki.create_client_ssl_context(ccert, ckey)
                reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port, ssl=ssl_ctx)
                mux = MuxWriter(writer)

                # 1. HELLO
                await mux.write_frame(Frame.ctrl_json({"type": "hello", "device_name": "Pixel"}))
                ack = await read_frame(reader)
                assert ack is not None
                self.assertEqual(ack.json_payload()["type"], "hello_ack")

                # 2. Windows shortcut keys + mouse_move_abs
                await mux.write_frame(Frame.ctrl_json({"type": "key_event", "id": "k1", "key": "meta", "modifiers": []}))
                r1 = await read_frame(reader)
                assert r1 is not None and r1.json_payload()["ok"] is True

                await mux.write_frame(
                    Frame.ctrl_json({"type": "key_event", "id": "k2", "key": "f4", "modifiers": ["alt"]})
                )
                r2 = await read_frame(reader)
                assert r2 is not None and r2.json_payload()["ok"] is True

                await mux.write_frame(
                    Frame.ctrl_json({"type": "mouse_move_abs", "id": "m1", "x": 0.5, "y": 0.25})
                )
                r3 = await read_frame(reader)
                assert r3 is not None and r3.json_payload()["ok"] is True

                self.assertIn(("key_event", ("meta", ())), backend.events)
                self.assertIn(("key_event", ("f4", ("alt",))), backend.events)
                self.assertIn(("mouse_move_abs", (0.5, 0.25)), backend.events)

                # 3. File access rejected while disabled
                await mux.write_frame(Frame.ctrl_json({"type": "fs_list", "id": "f1", "path": ""}))
                f_denied = await read_frame(reader)
                assert f_denied is not None
                self.assertFalse(f_denied.json_payload()["ok"])

                # 4. Enable file access via synced PC config
                await mux.write_frame(
                    Frame.ctrl_json({"type": "update_pc_config", "id": "c1", "config": {"file_access_enabled": True}})
                )
                c_ack = await read_frame(reader)
                assert c_ack is not None and c_ack.json_payload()["ok"] is True

                # 5. List PC files
                await mux.write_frame(Frame.ctrl_json({"type": "fs_list", "id": "f2", "path": ""}))
                f_list = await read_frame(reader)
                assert f_list is not None
                body = f_list.json_payload()
                self.assertTrue(body["ok"])
                self.assertEqual([e["name"] for e in body["entries"]], ["note.txt"])

                # 6. Download PC file via STREAM_OPEN(file_get)
                await mux.write_frame(Frame.stream_open(2, target="file_get", extra={"path": "note.txt"}))
                open_ack = await read_frame(reader)
                assert open_ack is not None and open_ack.frame_type == FrameType.STREAM_OPEN_ACK
                self.assertTrue(open_ack.json_payload()["ok"])
                chunks = bytearray()
                while True:
                    fr = await read_frame(reader)
                    assert fr is not None
                    if fr.frame_type == FrameType.STREAM_DATA and fr.stream_id == 2:
                        chunks.extend(fr.payload)
                    elif fr.frame_type == FrameType.STREAM_CLOSE and fr.stream_id == 2:
                        break
                self.assertEqual(bytes(chunks), b"hello from pc over mtls!")

                # 7. Upload file from phone to PC via STREAM_OPEN(file_put)
                payload = b"uploaded from android!"
                await mux.write_frame(
                    Frame.stream_open(4, target="file_put", extra={"path": "sub/up.bin", "size": len(payload)})
                )
                put_ack = await read_frame(reader)
                assert put_ack is not None and put_ack.json_payload()["ok"] is True
                await mux.write_stream_bytes(4, payload)
                await mux.write_frame(Frame.stream_close(4, "eof"))
                # Wait briefly for PC to finalize rename
                await asyncio.sleep(0.05)
                self.assertEqual((share_root / "sub" / "up.bin").read_bytes(), payload)

                # 8. Screenshare stream with mocked capturer
                fake_jpeg = b"\xff\xd8\xff\xe0FAKEJPEG\xff\xd9"
                fake_frame = CapturedFrame(fake_jpeg, 640, 360, 0, 0, 1920, 1080)
                with mock.patch("aegislink.daemon.ScreenCapturer.capture_once", return_value=fake_frame):
                    await mux.write_frame(
                        Frame.stream_open(6, target="screen", extra={"fps": 10, "max_width": 640, "quality": 60})
                    )
                    s_ack = await read_frame(reader)
                    assert s_ack is not None and s_ack.frame_type == FrameType.STREAM_OPEN_ACK
                    self.assertTrue(s_ack.json_payload()["ok"])
                    s_data = await read_frame(reader)
                    assert s_data is not None and s_data.frame_type == FrameType.STREAM_DATA
                    length, w, h = SCREEN_FRAME_HEADER.unpack(s_data.payload[: SCREEN_FRAME_HEADER.size])
                    self.assertEqual((length, w, h), (len(fake_jpeg), 640, 360))
                    self.assertEqual(s_data.payload[SCREEN_FRAME_HEADER.size :], fake_jpeg)
                    await mux.write_frame(Frame.stream_close(6, "done"))

                mux.close()
                try:
                    await mux.wait_closed()
                except OSError:
                    pass
            finally:
                await server.stop()

    async def test_pc_initiated_outbound_direct_mtls(self) -> None:
        """Verify PC-initiated outbound connect_peers upgrades to TLS 1.3 mTLS with a listening phone."""
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            pki = PKIManager(state_dir)
            pki.init_pki(pc_name="WinPC-VPN")
            ckey_pem, ccsr_pem = pki.generate_client_key_and_csr("PhoneListener")
            ccert_pem, _ = pki.sign_client_csr(ccsr_pem, "PhoneListener")
            ckey = Path(tmp) / "client.key"
            ccert = Path(tmp) / "client.crt"
            ckey.write_bytes(ckey_pem)
            ccert.write_bytes(ccert_pem)

            import socket as std_socket

            client_ssl = pki.create_client_ssl_context(ccert, ckey)
            ack_payload: dict = {}

            srv_sock = std_socket.socket(std_socket.AF_INET, std_socket.SOCK_STREAM)
            srv_sock.setsockopt(std_socket.SOL_SOCKET, std_socket.SO_REUSEADDR, 1)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            srv_sock.settimeout(5.0)
            phone_port = srv_sock.getsockname()[1]

            def _run_fake_phone() -> None:
                from aegislink.protocol import HEADER_SIZE, HEADER_STRUCT

                def _recv_exact(s: std_socket.socket, n: int) -> bytes:
                    buf = bytearray()
                    while len(buf) < n:
                        chunk = s.recv(n - len(buf))
                        if not chunk:
                            raise EOFError("unexpected EOF")
                        buf.extend(chunk)
                    return bytes(buf)

                def _read_sync_frame(s: std_socket.socket) -> Frame:
                    hdr = _recv_exact(s, HEADER_SIZE)
                    _, _, raw_type, flags, sid, length = HEADER_STRUCT.unpack(hdr)
                    payload = _recv_exact(s, length) if length else b""
                    return Frame(FrameType(raw_type), sid, payload, flags)

                conn, _ = srv_sock.accept()
                try:
                    with client_ssl.wrap_socket(conn, server_side=False) as tls_conn:
                        tls_conn.settimeout(5.0)
                        tls_conn.sendall(
                            Frame.ctrl_json({"type": "hello", "device_name": "PhoneListener"}).encode()
                        )
                        ack = _read_sync_frame(tls_conn)
                        ack_payload.update(ack.json_payload())
                        tls_conn.sendall(
                            Frame.ctrl_json(
                                {"type": "key_event", "id": "ok1", "key": "meta", "modifiers": []}
                            ).encode()
                        )
                        res = _read_sync_frame(tls_conn)
                        assert res.json_payload()["ok"] is True
                finally:
                    srv_sock.close()

            phone_task = asyncio.create_task(asyncio.to_thread(_run_fake_phone))

            backend = DryRunInputBackend()
            cfg = PCConfig(
                pc_name="WinPC-VPN",
                connect_peers=[f"127.0.0.1:{phone_port}"],
            )
            server = AegisLinkServer(
                pki=pki,
                bind_host="127.0.0.1",
                port=0,
                ipc_port=0,
                input_backend=backend,
                config=cfg,
            )
            await server.start()
            try:
                await asyncio.wait_for(phone_task, timeout=6.0)
                self.assertEqual(ack_payload.get("type"), "hello_ack")
                self.assertEqual(ack_payload.get("pc_name"), "WinPC-VPN")
                self.assertIn(("key_event", ("meta", ())), backend.events)
            finally:
                await server.stop()
                srv_sock.close()


if __name__ == "__main__":
    unittest.main()
