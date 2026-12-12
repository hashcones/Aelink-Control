# AegisLink — Secure Android ↔ PC Remote Control & Encrypted Remote `scrcpy`

**AegisLink** is a zero-trust, self-hosted bridge between your **Android phone** and your **PC** (Windows, Linux, macOS):

1. **Phone → PC Remote Control**: Touchpad, mouse clicks/scroll, keyboard text & shortcuts, media keys, one-tap Lock PC, clipboard sync, and strictly PC-allowlisted custom actions (**never arbitrary shell execution**).
2. **PC → Locked Phone Encrypted `scrcpy`**: Start a remote `scrcpy` session to your Android phone **even when the screen is off and the device is locked**, tunneled end-to-end over **TLS 1.3 + Mutual TLS (mTLS)** strictly to loopback (`127.0.0.1`) so unencrypted ADB is never exposed on Wi-Fi or the internet.

---

## Security Architecture

```
┌─────────────────────────────────┐               TLS 1.3 + mTLS               ┌──────────────────────────────────┐
│     Android App (Kotlin)        │   (Pinned local ECDSA P-256 CA + Certs)    │      PC Companion (Python)       │
│                                 │  ════════════════════════════════════════▶ │                                  │
│  • AegisTunnelService (FGS)     │   Single TCP port (8443) — AegisMux v1     │  • AegisLinkServer (mTLS daemon) │
│    - Survives Doze & Lock       │     Ch 0: JSON-RPC PC Remote Control       │  • TrustedDeviceStore + Audit    │
│    - Kill Switch notification   │     Ch 1..N: Encrypted ADB Byte Streams    │  • Strict Allowlisted Input      │
│  • EncryptedSharedPreferences   │                                            │  • Local-only ADB Proxy          │
│    (allowBackup=false)          │                                            │    127.0.0.1:<port> ──▶ scrcpy   │
│  • Hardcoded 127.0.0.1 ADB only │                                            │                                  │
└─────────────────────────────────┘                                            └──────────────────────────────────┘
```

Key security invariants:
- **TLS 1.3 + Mutual TLS (mTLS)** with locally generated ECDSA P-256 CA and pinned server/client SHA-256 fingerprints — no passwords, no public CAs, no third-party cloud.
- **One-time QR/URI pairing**: 256-bit single-use token with 5-minute TTL, constant-time validation, TOFU SHA-256 pinning, and immediate shutdown after enrollment.
- **Instant device revocation**: `aegislink revoke <fp>` blocks the device certificate and kills any active session immediately.
- **Loopback-only `scrcpy` forwarding**: Android strictly refuses any target other than `"adb"` on `127.0.0.1` (preventing SSRF), gated by an explicit on-phone toggle; PC binds its local ADB proxy strictly to `127.0.0.1`.
- **No arbitrary remote shell**: Custom PC actions must be pre-declared in `~/.aegislink/config.json` as explicit argv arrays (`shell=False`).
- **Audit trail**: Every connection, rejection, `scrcpy` proxy open/close, and PC control event is appended to `~/.aegislink/audit.jsonl`.

---

## Project Layout

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — `AegisMux v1` 12-byte binary frame format & security specification.
- [`pc/`](pc/) — Cross-platform Python 3.11+ PC companion daemon, PKI, pairing server, cross-platform input backends, `scrcpy` bridge, optional zero-knowledge relay, executable packagers (`build_exe.py`, `aegislink.spec`, `scripts/`), and tests.
- [`android/`](android/) — Native Android Kotlin + Jetpack Compose app (minSdk 29 / Android 10+, targetSdk 35) with full Settings UI for all Android & synced PC options.
- [`.github/workflows/build-executables.yml`](.github/workflows/build-executables.yml) — Automated CI builds for standalone Windows (`.exe`), Linux, and macOS executables.

---

## Compiling & Running the PC Companion as an Executable

You have **three** ready-to-use executable options:

### Option A — Ready-Made Portable Single-File Executable (Already Built!)
Built directly in [`pc/dist/`](pc/dist/) (28 KB, zero pip dependencies, requires Python 3.11+):
- **Linux / macOS**: `./pc/dist/aegislink --help`
- **Windows / All OS**: `python pc/dist/aegislink.pyz --help`
- Rebuild anytime: `python3 pc/build_exe.py`

### Option B — Standalone Native Executable (Zero Python Required on Target PC)
Uses PyInstaller ([`pc/aegislink.spec`](pc/aegislink.spec)) to bundle Python + AegisLink into one native binary:
- **Windows (`pc\dist\aegislink.exe`)**:
  ```powershell
  .\pc\scripts\build_windows.ps1
  ```
- **Linux / macOS (`pc/dist/aegislink`)**:
  ```bash
  ./pc/scripts/build_unix.sh
  ```

### Option C — Automatic Cross-Platform GitHub Builds (Windows `.exe`, Linux, macOS)
[`.github/workflows/build-executables.yml`](.github/workflows/build-executables.yml) automatically runs all tests and compiles downloadable standalone binaries (`aegislink-windows-x64.exe`, `aegislink-linux-x64`, `aegislink-macos-arm64`) on every push.

---

## Configuration Options (All Accessible in the Android App)

Open the **Settings** and **scrcpy** tabs in the Android app to configure everything live:
- **Connection & Transport**: PC Host/IP, Port, Direct vs. Zero-Knowledge Relay mode (Relay Host/Port/Room + 48-char random token generator + one-tap sync to PC), Heartbeat interval (5–120s), Reconnect backoff, Partial WakeLock, High-Perf Wi-Fi Lock.
- **Touchpad & Remote Input**: Touchpad sensitivity (`0.5x–3.5x`), scroll speed (`1–10`), invert scroll direction, haptic feedback.
- **Locked-Phone `scrcpy` & ADB**: Master `Allow Remote scrcpy` toggle, ADB loopback port, Wireless Debugging mDNS auto-detect & auto-fallback, optional rooted `adbd` auto-start, battery optimization exemption, plus PC-synced `scrcpy` defaults (Privacy Mode `--turn-screen-off`, `--stay-awake`, resolution, bitrate, max FPS).
- **Live PC Companion Controls (mTLS-synced)**: PC display name, pause/enable PC remote input, clipboard sync toggle, audit logging toggle, dry-run toggle, and a read-only view of PC-allowlisted custom actions (`allowed_actions` can only be edited locally on the PC in `~/.aegislink/config.json` for security).
- **App Security & Boot**: Direct Boot auto-start after reboot, BiometricPrompt lock gate, and one-tap key wipe/unpair.

---

## Quick Start

### 1. PC Setup (Windows / Linux / macOS)

Requirements: **Python 3.11+**, **OpenSSL CLI** (`openssl`), and for remote screen mirroring: **ADB** (`adb`) + **[scrcpy](https://github.com/Genymobile/scrcpy)**.

```bash
cd pc
# Optional: install editable CLI (or run directly via PYTHONPATH=. python3 -m aegislink)
pip install -e .
# Optional extras for ASCII QR codes in terminal:
pip install qrcode
```

Initialize your local ECDSA P-256 Certificate Authority & server certificate (add your Tailscale/WireGuard IP with `--san` if connecting outside LAN):

```bash
aegislink init --name MyPC --san 100.x.y.z
```

Start a one-time pairing session:

```bash
aegislink pair --host <YOUR_LAN_OR_TAILSCALE_IP>
```

Keep the persistent mTLS daemon running:

```bash
aegislink serve
```

### 2. Android App Setup

1. Open [`android/`](android/) in **Android Studio** (or build via Gradle) and install the APK onto your phone.
2. Open **AegisLink** on your phone → **Pairing** tab → paste (or tap) the `aegislink://pair?...` URI printed by `aegislink pair` → tap **Pair with PC**.
3. Open the **scrcpy** tab:
   - Tap **Exempt from Battery Optimization** so Android doesn't put the Foreground Service to sleep when locked.
   - Enable local ADB loopback (choose one):
     - **Most reliable across screen lock (non-rooted)**: Plug into USB once and run:
       ```bash
       adb tcpip 5555
       ```
       Unplug USB — `adbd` stays listening on `127.0.0.1:5555` even when the phone is locked (until reboot).
     - **No USB (Android 11+ Wireless Debugging)**: Enable **Wireless Debugging** in Developer Options and tap **Auto-Detect Android 11+ Wireless Debugging Port** in the app.
   - Ensure **Allow Remote scrcpy While Locked** is switched ON.

### 3. Launch Encrypted Remote `scrcpy` (Even While Phone Is Locked)

From your PC while the phone is locked:

```bash
# Check connected phone telemetry (lock state, battery, ADB readiness)
aegislink status

# Launch encrypted remote scrcpy (privacy mode keeps the physical phone screen off)
aegislink scrcpy --turn-screen-off --stay-awake
```

To manage or revoke paired devices at any time:

```bash
aegislink devices
aegislink revoke <fingerprint_prefix>
```

> **Note on Android OS Security & `FLAG_SECURE`**: `scrcpy` connects over your authorized ADB session while the phone is locked, letting you wake the lock screen and enter your own PIN/unlock or interact privately with `--turn-screen-off`. Apps that set Android's `FLAG_SECURE` (banking apps, password managers, DRM video) are protected by Android OS and may appear blank — AegisLink intentionally never attempts to bypass OS security boundaries.

---

## Remote Access Over Cellular / Internet

- **Recommended**: Install **Tailscale** or **WireGuard** on both your PC and phone, pass your PC's Tailscale/WireGuard IP to `aegislink init --san <ip>` and `aegislink pair --host <ip>`, and AegisLink runs end-to-end mTLS inside your private mesh with zero open router ports.
- **Optional Zero-Knowledge Relay**: If you want to self-host a relay on a VPS without a VPN, run `aegislink relay --port 8445`. The relay only forwards opaque TLS 1.3 mTLS ciphertext and cannot inspect or impersonate either device.

---

## Running Automated Tests

```bash
python3 -m unittest discover -s pc/tests -v
```

---

## Connecting Over the Internet with an ngrok Tunnel

If the phone can't reach the PC directly (CGNAT, mobile data, firewall, different network), the PC can expose its mTLS daemon through an **ngrok TCP tunnel**. ngrok only forwards encrypted bytes: TLS 1.3 + mTLS still terminate on your PC and the app pins the certificate fingerprints, so ngrok can't read or change your traffic.

1. Install the [ngrok agent](https://ngrok.com/download) and add your token: `ngrok config add-authtoken <TOKEN>` (or set `NGROK_AUTHTOKEN`). ngrok only allows TCP tunnels on verified accounts.
2. **Pair for the first time over ngrok** (this starts the daemon, the tunnel and a one-time pairing QR/URI):
   ```bash
   aegislink serve --ngrok --ngrok-pair
   ```
   Scan the QR code or paste the URI in the Android app. Leave the command running.
3. **Every time after that**:
   ```bash
   aegislink serve --ngrok
   ```
   The command prints `ngrok TCP: X.tcp.ngrok.io:NNNNN`. On free plans this address **changes on every restart**, so enter the new host and port in the app under *Settings → Connection & Transport*, turn Relay Mode off, and tap **Save & Reconnect Tunnel**. You don't need to pair again.
4. To keep the address the same, reserve a TCP address in the ngrok dashboard and pass it in: `aegislink serve --ngrok --ngrok-remote-addr 1.tcp.ngrok.io:20000`.

Options: `--ngrok-bin <path>` (if ngrok isn't on PATH), `--ttl <seconds>` (how long the pairing token lasts with `--ngrok-pair`).
