# AegisMux v1 — Protocol & Security Specification

`AegisMux v1` is the binary multiplexed framing protocol used between the **AegisLink Android App** and the **AegisLink PC Companion** over a single **TLS 1.3 + Mutual TLS (mTLS)** connection.

## 1. Transport & Identity Model

- **Transport**: TCP wrapped in **TLS 1.3** (`TLSv1.3` minimum enforced on both sides).
- **Authentication**: Mutual TLS (mTLS) using a locally generated ECDSA P-256 Certificate Authority (`ca.crt`) created on the PC.
  - Both PC and Android pin `ca.crt` (never trusting public system CAs for tunnel connections).
  - The PC additionally verifies the Android client certificate's SHA-256 fingerprint against `trusted_devices.json` (allowing instant per-device revocation).
- **Pairing (Bootstrap)**:
  - PC opens a short-lived TLS pairing endpoint (5-minute TTL) and displays a QR payload:
    ```
    aegislink://pair?host=<ip_or_dns>&port=8443&pair_port=8444&ca=<ca_sha256_hex>&token=<64_hex_token>&name=<pc_name>
    ```
  - Phone connects to `pair_port` via TLS, verifies the server cert's SHA-256 against `ca` (TOFU certificate pinning), generates a local ECDSA keypair, and submits `{ "token", "device_name", "csr_pem" }`.
  - PC verifies `token` in constant time, invalidates the token immediately, signs the CSR with `ca.key`, records the new certificate's SHA-256 fingerprint in `trusted_devices.json`, and returns `{ "client_cert_pem", "ca_cert_pem" }`.
- **Connection Direction (Locked-Phone Reliability)**:
  - The Android app's **Foreground Service** initiates and maintains an outbound persistent mTLS connection to the PC (directly on LAN, over WireGuard/Tailscale, or via the optional zero-knowledge TCP relay).
  - Keeping the connection outbound allows the phone to remain reachable behind NAT/CGNAT and stay connected reliably while the screen is off and the device is locked.

## 2. Binary Frame Format

Every frame consists of a fixed **12-byte big-endian header** followed by `length` payload bytes:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Magic 0xAE  |  Version 0x01 |  Frame Type   |     Flags     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Stream ID                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Payload Length                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Payload (0..65536 B)                     |
+---------------------------------------------------------------+
```

- `magic` (`uint8`): `0xAE`
- `version` (`uint8`): `0x01`
- `frame_type` (`uint8`):
  - `0x01` `CTRL_JSON`: UTF-8 JSON control message (always `stream_id = 0`).
  - `0x02` `STREAM_OPEN`: Open a tunneled TCP stream (`stream_id > 0`). Payload is JSON: `{"target": "adb", "port": 5555}`.
  - `0x03` `STREAM_OPEN_ACK`: Response to `STREAM_OPEN`. Payload is JSON: `{"ok": true}` or `{"ok": false, "error": "..."}`.
  - `0x04` `STREAM_DATA`: Raw TCP bytes for `stream_id`.
  - `0x05` `STREAM_CLOSE`: Half/full close for `stream_id`. Optional UTF-8 reason payload.
  - `0x06` `PING`: Keepalive probe (`stream_id = 0`, optional timestamp payload).
  - `0x07` `PONG`: Keepalive response (`stream_id = 0`, echoes payload).
- `flags` (`uint8`): Reserved (`0x00`).
- `stream_id` (`uint32`): `0` for control/keepalive; positive integer for multiplexed byte streams.
  - PC-initiated streams use odd IDs (`1, 3, 5, ...`); Phone-initiated streams use even IDs (`2, 4, 6, ...`).
- `length` (`uint32`): Payload length in bytes. Maximum permitted payload length is **65,536 bytes (64 KiB)** to prevent memory-exhaustion DoS.

## 3. Control Messages (`CTRL_JSON`, `stream_id = 0`)

All control payloads are JSON objects with `"type"` and optional `"id"` (for request/response correlation):

### Phone → PC (Remote Control & Telemetry)
- `hello`: `{"type": "hello", "device_name": "...", "android_sdk": 34, "adb_port": 5555, "adb_ready": true, "locked": true}`
- `status_update`: `{"type": "status_update", "battery": 84, "locked": true, "screen_on": false, "adb_port": 5555, "adb_ready": true}`
- `mouse_move`: `{"type": "mouse_move", "dx": 12, "dy": -5}`
- `mouse_click`: `{"type": "mouse_click", "button": "left"|"right"|"middle", "action": "click"|"down"|"up"|"double"}`
- `mouse_scroll`: `{"type": "mouse_scroll", "dx": 0, "dy": -3}`
- `key_event`: `{"type": "key_event", "key": "enter"|"escape"|"tab"|"backspace"|"up"|"down"|"left"|"right"|"space"|"volume_up"|"volume_down"|"volume_mute"|"media_play_pause"|"media_next"|"media_prev", "modifiers": ["ctrl","shift","alt","meta"]}`
- `text_input`: `{"type": "text_input", "text": "hello"}` (length capped at 1024 chars per message)
- `pc_action`: `{"type": "pc_action", "action": "lock_screen"|"sleep"|"custom:<allowlisted_id>"}`
- `clipboard_set`: `{"type": "clipboard_set", "text": "..."}`
- `clipboard_get`: `{"type": "clipboard_get", "id": "req-1"}`
- `get_pc_config`: `{"type": "get_pc_config", "id": "cfg-1"}`
- `update_pc_config`: `{"type": "update_pc_config", "id": "cfg-2", "config": {"pc_name": "...", "input_enabled": true, "clipboard_sync_enabled": true, "dry_run": false, "audit_logging_enabled": true, "scrcpy_defaults": {"turn_screen_off": true, "stay_awake": true, "max_size": 1280, "bit_rate": "4M", "max_fps": 60}, "relay": {"enabled": false, "host": "", "port": 8445, "room": ""}}}`
  - **Security invariant**: `allowed_actions` is strictly read-only from Android and rejected if present in `update_pc_config`.

### PC → Phone
- `hello_ack`: `{"type": "hello_ack", "pc_name": "...", "allowed_actions": ["lock_screen", ...], "pc_config": {...}, "protocol": "aegismux-v1"}`
- `pc_config`: `{"type": "pc_config", "id": "cfg-1", "ok": true, "config": {...}}`
- `action_result`: `{"type": "action_result", "id": "req-1", "ok": true, "data": ...}`
- `request_status`: `{"type": "request_status"}`
- `wake_hint`: `{"type": "wake_hint"}` (optional notification/wake hint before launching `scrcpy`)

## 4. Loopback-Only `scrcpy` / ADB Forwarding Security Invariant

When the Android service receives `STREAM_OPEN`:
1. Only `"target": "adb"` is permitted.
2. The destination IP is **hardcoded to `127.0.0.1` (loopback)** — the PC can NEVER direct the phone to connect to arbitrary IPs or internal network hosts (prevents SSRF / lateral movement).
3. The destination port is validated against the locally configured or NSD-discovered ADB port (`1024 <= port <= 65535`) and requires the user's explicit "Allow Remote scrcpy" toggle to be enabled on the phone.
4. On the PC side, the local ADB proxy binds strictly to `127.0.0.1` (never `0.0.0.0`), so no other machine on the PC's network can hijack the forwarded `scrcpy` session.
