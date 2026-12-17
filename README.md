# Aye-Link — Secure Android ↔ PC Remote Control & Encrypted Remote `scrcpy`

**Aye-Link** is a zero-trust, self-hosted bridge between your **Android phone** and your **PC** (Windows, Linux, macOS):

1. **Phone → PC Remote Control**: Touchpad, mouse clicks/scroll, keyboard text & shortcuts, media keys, one-tap Lock PC, clipboard sync, and strictly PC-allowlisted custom actions (**never arbitrary shell execution**).
2. **PC → Locked Phone Encrypted `scrcpy`**: Start a remote `scrcpy` session to your Android phone **even when the screen is off and the device is locked**, tunneled end-to-end over **TLS 1.3 + Mutual TLS (mTLS)** strictly to loopback (`127.0.0.1`) so unencrypted ADB is never exposed on Wi-Fi or the internet.

---

## Security Architecture

```
┌─────────────────────────────────┐               TLS 1.3 + mTLS               ┌──────────────────────────────────┐
│     Android App (Kotlin)        │   (Pinned local ECDSA P-256 CA + Certs)    │      PC Companion (Python)       │
│                                 │  ════════════════════════════════════════▶ │                                  │
│  • AegisTunnelService (FGS)     │   Single TCP port (8443) — AegisMux v1     │  • AyeLinkServer (mTLS daemon) │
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
- **Instant device revocation**: `ayelink revoke <fp>` blocks the device certificate and kills any active session immediately.
- **Loopback-only `scrcpy` forwarding**: Android strictly refuses any target other than `"adb"` on `127.0.0.1` (preventing SSRF), gated by an explicit on-phone toggle; PC binds its local ADB proxy strictly to `127.0.0.1`.
- **No arbitrary remote shell**: Custom PC actions must be pre-declared in `~/.ayelink/config.json` as explicit argv arrays (`shell=False`).
- **Audit trail**: Every connection, rejection, `scrcpy` proxy open/close, and PC control event is appended to `~/.ayelink/audit.jsonl`.

---

## Project Layout

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — `AegisMux v1` 12-byte binary frame format & security specification.
- [`pc/`](pc/) — Cross-platform Python 3.11+ PC companion daemon, PKI, pairing server, cross-platform input backends, `scrcpy` bridge, optional zero-knowledge relay, executable packagers (`build_exe.py`, `ayelink.spec`, `scripts/`), and tests.
- [`android/`](android/) — Native Android Kotlin + Jetpack Compose app (minSdk 29 / Android 10+, targetSdk 35) with full Settings UI for all Android & synced PC options.
- [`.github/workflows/build-executables.yml`](.github/workflows/build-executables.yml) — Automated CI builds for standalone Windows (`.exe`), Linux, and macOS executables.

---

## Compiling & Running the PC Companion as an Executable

You have **three** ready-to-use executable options:

### Option A — Ready-Made Portable Single-File Executable (Already Built!)
Built directly in [`pc/dist/`](pc/dist/) (28 KB, zero pip dependencies, requires Python 3.11+):
- **Linux / macOS**: `./pc/dist/ayelink --help`
- **Windows / All OS**: `python pc/dist/ayelink.pyz --help`
- Rebuild anytime: `python3 pc/build_exe.py`

### Option B — Standalone Native Executable (Zero Python Required on Target PC)
Uses PyInstaller ([`pc/ayelink.spec`](pc/ayelink.spec)) to bundle Python + Aye-Link into one native binary:
- **Windows (`pc\dist\ayelink.exe`)**:
  ```powershell
  .\pc\scripts\build_windows.ps1
  ```
- **Linux / macOS (`pc/dist/ayelink`)**:
  ```bash
  ./pc/scripts/build_unix.sh
  ```

### Option C — Automatic Cross-Platform GitHub Builds (Windows `.exe`, Linux, macOS)
[`.github/workflows/build-executables.yml`](.github/workflows/build-executables.yml) automatically runs all tests and compiles downloadable standalone binaries (`ayelink-windows-x64.exe`, `ayelink-linux-x64`, `ayelink-macos-arm64`) on every push.

---

## Configuration Options (All Accessible in the Android App)

Open the **Settings** and **scrcpy** tabs in the Android app to configure everything live:
- **Connection & Transport**: PC Host/IP, Port, Direct vs. Zero-Knowledge Relay mode (Relay Host/Port/Room + 48-char random token generator + one-tap sync to PC), Heartbeat interval (5–120s), Reconnect backoff, Partial WakeLock, High-Perf Wi-Fi Lock.
- **Touchpad & Remote Input**: Touchpad sensitivity (`0.5x–3.5x`), scroll speed (`1–10`), invert scroll direction, haptic feedback.
- **Locked-Phone `scrcpy` & ADB**: Master `Allow Remote scrcpy` toggle, ADB loopback port, Wireless Debugging mDNS auto-detect & auto-fallback, optional rooted `adbd` auto-start, battery optimization exemption, plus PC-synced `scrcpy` defaults (Privacy Mode `--turn-screen-off`, `--stay-awake`, resolution, bitrate, max FPS).
- **Live PC Companion Controls (mTLS-synced)**: PC display name, pause/enable PC remote input, clipboard sync toggle, audit logging toggle, dry-run toggle, and a read-only view of PC-allowlisted custom actions (`allowed_actions` can only be edited locally on the PC in `~/.ayelink/config.json` for security).
- **App Security & Boot**: Direct Boot auto-start after reboot, BiometricPrompt lock gate, and one-tap key wipe/unpair.

---

## Quick Start

### 1. PC Setup (Windows / Linux / macOS)

Requirements: **Python 3.11+**, **OpenSSL CLI** (`openssl`), and for remote screen mirroring: **ADB** (`adb`) + **[scrcpy](https://github.com/Genymobile/scrcpy)**.

```bash
cd pc
# Optional: install editable CLI (or run directly via PYTHONPATH=. python3 -m ayelink)
pip install -e .
# Optional extras for ASCII QR codes in terminal:
pip install qrcode
```

Initialize your local ECDSA P-256 Certificate Authority & server certificate (add your Tailscale/WireGuard IP with `--san` if connecting outside LAN):

```bash
ayelink init --name MyPC --san 100.x.y.z
```

Start a one-time pairing session:

```bash
ayelink pair --host <YOUR_LAN_OR_TAILSCALE_IP>
```

Keep the persistent mTLS daemon running:

```bash
ayelink serve
```

### 2. Android App Setup

1. Open [`android/`](android/) in **Android Studio** (or build via Gradle) and install the APK onto your phone.
2. Open **Aye-Link** on your phone → **Pairing** tab → paste (or tap) the `ayelink://pair?...` URI printed by `ayelink pair` → tap **Pair with PC**.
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
ayelink status

# Launch encrypted remote scrcpy (privacy mode keeps the physical phone screen off)
ayelink scrcpy --turn-screen-off --stay-awake
```

To manage or revoke paired devices at any time:

```bash
ayelink devices
ayelink revoke <fingerprint_prefix>
```

> **Note on Android OS Security & `FLAG_SECURE`**: `scrcpy` connects over your authorized ADB session while the phone is locked, letting you wake the lock screen and enter your own PIN/unlock or interact privately with `--turn-screen-off`. Apps that set Android's `FLAG_SECURE` (banking apps, password managers, DRM video) are protected by Android OS and may appear blank — Aye-Link intentionally never attempts to bypass OS security boundaries.

---

## Remote Access Over Cellular / Internet

- **Recommended**: Install **Tailscale** or **WireGuard** on both your PC and phone, pass your PC's Tailscale/WireGuard IP to `ayelink init --san <ip>` and `ayelink pair --host <ip>`, and Aye-Link runs end-to-end mTLS inside your private mesh with zero open router ports.
- **Optional Zero-Knowledge Relay**: If you want to self-host a relay on a VPS without a VPN, run `ayelink relay --port 8445`. The relay only forwards opaque TLS 1.3 mTLS ciphertext and cannot inspect or impersonate either device.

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
   ayelink serve --ngrok --ngrok-pair
   ```
   Scan the QR code or paste the URI in the Android app. Leave the command running.
3. **Every time after that**:
   ```bash
   ayelink serve --ngrok
   ```
   The command prints `ngrok TCP: X.tcp.ngrok.io:NNNNN`. On free plans this address **changes on every restart**, so enter the new host and port in the app under *Settings → Connection & Transport*, turn Relay Mode off, and tap **Save & Reconnect Tunnel**. You don't need to pair again.
4. To keep the address the same, reserve a TCP address in the ngrok dashboard and pass it in: `ayelink serve --ngrok --ngrok-remote-addr 1.tcp.ngrok.io:20000`.

Options: `--ngrok-bin <path>` (if ngrok isn't on PATH), `--ttl <seconds>` (how long the pairing token lasts with `--ngrok-pair`).
