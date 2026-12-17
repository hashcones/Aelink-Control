"""Minimalistic Outback Sunset desktop GUI for Aye-Link PC Companion."""

from __future__ import annotations

import asyncio
import logging
import os
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog
from typing import Any

from . import __version__
from .config import PCConfig
from .daemon import AyeLinkServer
from .input_backend import create_default_input_backend
from .ngrok_tunnel import NgrokError, NgrokTunnelManager
from .pairing import PairingServer
from .pki import PKIManager
from .scrcpy_bridge import launch_remote_scrcpy

# Outback Sunset palette (matches Android Aye-Link theme)
BG_NAVY = "#0E1621"
SURFACE_CARD = "#182332"
SURFACE_ELEVATED = "#223042"
ACCENT_OCHRE = "#E07A33"
ACCENT_OCHRE_HOVER = "#F2A65A"
ACCENT_TEAL = "#4A8FB0"
TEXT_CREAM = "#F6EDD9"
TEXT_MUTED = "#C9BEA8"
BORDER_SUBTLE = "#273649"
STATUS_ERROR = "#C9462C"
STATUS_STOPPED = "#64748B"


def _asset_path(filename: str) -> Path:
    """Resolve bundled asset path for both source runs and PyInstaller builds."""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        candidate = Path(base) / "ayelink" / "assets" / filename
        if candidate.exists():
            return candidate
    return Path(__file__).resolve().parent / "assets" / filename


def _apply_windows_dark_titlebar(window: tk.Tk | tk.Toplevel) -> None:
    """Enable native dark titlebar on Windows 10/11 when available."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        # DWMWA_USE_IMMERSIVE_DARK_MODE = 20
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, 20, ctypes.byref(ctypes.c_int(1)), ctypes.sizeof(ctypes.c_int)
        )
    except Exception:
        pass


class _QueueLogHandler(logging.Handler):
    def __init__(self, log_queue: queue.Queue[str]) -> None:
        super().__init__()
        self._queue = log_queue

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            self._queue.put_nowait(msg)
        except Exception:
            pass


class AyeLinkGui:
    """Sleek, minimalistic Outback Sunset desktop companion for Aye-Link."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.pki = PKIManager(state_dir)
        self.cfg = PCConfig.load(state_dir)

        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._server: AyeLinkServer | None = None
        self._ngrok: NgrokTunnelManager | None = None
        self._ngrok_endpoint: str | None = None
        self._running = False
        self._log_queue: queue.Queue[str] = queue.Queue()
        self._log_visible = False
        self._icon_photo: Any = None
        self._badge_photo: Any = None

        self.root = tk.Tk()
        self.root.title("Aye-Link")
        self.root.geometry("430x560")
        self.root.minsize(390, 480)
        self.root.configure(bg=BG_NAVY)
        _apply_windows_dark_titlebar(self.root)

        self._load_icons()
        self._build_ui()
        self._attach_log_handler()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(250, self._poll_ui)

    def _load_icons(self) -> None:
        icon_file = _asset_path("ayelink_icon.png")
        if not icon_file.exists():
            return
        try:
            from PIL import Image, ImageDraw, ImageTk

            img = Image.open(icon_file).convert("RGBA")
            self._icon_photo = ImageTk.PhotoImage(img.resize((64, 64), Image.Resampling.LANCZOS))
            self.root.iconphoto(True, self._icon_photo)

            # Rounded 40x40 badge for the header
            badge = img.resize((40, 40), Image.Resampling.LANCZOS)
            mask = Image.new("L", (160, 160), 0)
            draw = ImageDraw.Draw(mask)
            draw.rounded_rectangle((0, 0, 159, 159), radius=36, fill=255)
            mask = mask.resize((40, 40), Image.Resampling.LANCZOS)
            rounded = Image.new("RGBA", (40, 40), (0, 0, 0, 0))
            rounded.paste(badge, (0, 0), mask)
            self._badge_photo = ImageTk.PhotoImage(rounded)
        except Exception:
            pass

    def _build_ui(self) -> None:
        container = tk.Frame(self.root, bg=BG_NAVY, padx=20, pady=18)
        container.pack(fill="both", expand=True)

        # --- Header ---
        header = tk.Frame(container, bg=BG_NAVY)
        header.pack(fill="x", pady=(0, 16))

        if self._badge_photo is not None:
            tk.Label(header, image=self._badge_photo, bg=BG_NAVY).pack(side="left", padx=(0, 12))

        title_col = tk.Frame(header, bg=BG_NAVY)
        title_col.pack(side="left", fill="x", expand=True)
        tk.Label(
            title_col,
            text="AYE-LINK",
            fg=TEXT_CREAM,
            bg=BG_NAVY,
            font=("Segoe UI", 15, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            title_col,
            text=f"v{__version__}  •  Private PC Link",
            fg=TEXT_MUTED,
            bg=BG_NAVY,
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x")

        # Status pill
        self.status_pill = tk.Label(
            header,
            text="●  Offline",
            fg=STATUS_STOPPED,
            bg=SURFACE_CARD,
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=5,
        )
        self.status_pill.pack(side="right")

        # --- Connection Card ---
        conn_card = tk.Frame(
            container,
            bg=SURFACE_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=16,
            pady=16,
        )
        conn_card.pack(fill="x", pady=(0, 12))

        self.start_btn = tk.Button(
            conn_card,
            text="Start Aye-Link",
            command=self._toggle_server,
            bg=ACCENT_OCHRE,
            fg="#1A0D04",
            activebackground=ACCENT_OCHRE_HOVER,
            activeforeground="#1A0D04",
            relief="flat",
            font=("Segoe UI", 11, "bold"),
            pady=10,
            cursor="hand2",
        )
        self.start_btn.pack(fill="x")

        # Endpoint / status subtitle
        self.endpoint_lbl = tk.Label(
            conn_card,
            text=f"Port {self.cfg.port}  •  mTLS 1.3",
            fg=TEXT_MUTED,
            bg=SURFACE_CARD,
            font=("Segoe UI", 9),
            anchor="w",
        )
        self.endpoint_lbl.pack(fill="x", pady=(10, 10))

        # Direct phone IP (optional, for VPN split-tunneling)
        ip_row = tk.Frame(conn_card, bg=SURFACE_CARD)
        ip_row.pack(fill="x", pady=(0, 10))
        tk.Label(
            ip_row,
            text="Direct Phone IP",
            fg=TEXT_MUTED,
            bg=SURFACE_CARD,
            font=("Segoe UI", 9),
        ).pack(side="left")

        self.connect_ip_var = tk.StringVar(
            value=self.cfg.connect_peers[0] if getattr(self.cfg, "connect_peers", None) else ""
        )
        self.ip_entry = tk.Entry(
            ip_row,
            textvariable=self.connect_ip_var,
            bg=SURFACE_ELEVATED,
            fg=TEXT_CREAM,
            insertbackground=TEXT_CREAM,
            relief="flat",
            font=("Consolas", 9),
            width=20,
        )
        self.ip_entry.pack(side="right", ipady=4, padx=(8, 0))

        # Compact toggles row
        toggles = tk.Frame(conn_card, bg=SURFACE_CARD)
        toggles.pack(fill="x")

        self.ngrok_var = tk.BooleanVar(value=False)
        self.files_var = tk.BooleanVar(value=bool(self.cfg.file_access_enabled))

        tk.Checkbutton(
            toggles,
            text="ngrok Tunnel",
            variable=self.ngrok_var,
            bg=SURFACE_CARD,
            fg=TEXT_CREAM,
            selectcolor=SURFACE_ELEVATED,
            activebackground=SURFACE_CARD,
            activeforeground=TEXT_CREAM,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="left")

        tk.Checkbutton(
            toggles,
            text="Share Files",
            variable=self.files_var,
            bg=SURFACE_CARD,
            fg=TEXT_CREAM,
            selectcolor=SURFACE_ELEVATED,
            activebackground=SURFACE_CARD,
            activeforeground=TEXT_CREAM,
            font=("Segoe UI", 9),
            cursor="hand2",
        ).pack(side="left", padx=(16, 0))

        # --- Devices & Quick Actions Card ---
        dev_card = tk.Frame(
            container,
            bg=SURFACE_CARD,
            highlightbackground=BORDER_SUBTLE,
            highlightthickness=1,
            padx=16,
            pady=14,
        )
        dev_card.pack(fill="x", pady=(0, 12))

        dev_hdr = tk.Frame(dev_card, bg=SURFACE_CARD)
        dev_hdr.pack(fill="x", pady=(0, 8))
        tk.Label(
            dev_hdr,
            text="CONNECTED DEVICES",
            fg=TEXT_MUTED,
            bg=SURFACE_CARD,
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left")

        self.devices_frame = tk.Frame(dev_card, bg=SURFACE_CARD)
        self.devices_frame.pack(fill="x")
        self._render_devices([])

        # Action buttons row
        actions = tk.Frame(container, bg=BG_NAVY)
        actions.pack(fill="x", pady=(0, 10))

        self.pair_btn = tk.Button(
            actions,
            text="Pair Phone (QR)",
            command=self._open_pair_dialog,
            bg=SURFACE_ELEVATED,
            fg=TEXT_CREAM,
            activebackground=ACCENT_TEAL,
            activeforeground="#071A24",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            pady=8,
            cursor="hand2",
        )
        self.pair_btn.pack(side="left", fill="x", expand=True, padx=(0, 6))

        self.scrcpy_btn = tk.Button(
            actions,
            text="Open scrcpy",
            command=self._launch_scrcpy,
            bg=SURFACE_ELEVATED,
            fg=TEXT_CREAM,
            activebackground=ACCENT_TEAL,
            activeforeground="#071A24",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            pady=8,
            cursor="hand2",
        )
        self.scrcpy_btn.pack(side="right", fill="x", expand=True, padx=(6, 0))

        # --- Collapsible Log Toggle ---
        self.log_toggle_btn = tk.Button(
            container,
            text="Show Activity Log ▾",
            command=self._toggle_log,
            bg=BG_NAVY,
            fg=TEXT_MUTED,
            activebackground=BG_NAVY,
            activeforeground=TEXT_CREAM,
            relief="flat",
            font=("Segoe UI", 8),
            anchor="w",
            cursor="hand2",
        )
        self.log_toggle_btn.pack(fill="x")

        self.log_text = tk.Text(
            container,
            bg=SURFACE_CARD,
            fg=TEXT_MUTED,
            relief="flat",
            font=("Consolas", 8),
            height=7,
            state="disabled",
            wrap="word",
            padx=10,
            pady=8,
        )

    def _attach_log_handler(self) -> None:
        handler = _QueueLogHandler(self._log_queue)
        handler.setFormatter(logging.Formatter("%(asctime)s  %(message)s", datefmt="%H:%M:%S"))
        logging.getLogger("ayelink").addHandler(handler)
        logging.getLogger("ayelink").setLevel(logging.INFO)

    def _toggle_log(self) -> None:
        self._log_visible = not self._log_visible
        if self._log_visible:
            self.log_toggle_btn.configure(text="Hide Activity Log ▴")
            self.log_text.pack(fill="both", expand=True, pady=(6, 0))
            self.root.geometry("430x690")
        else:
            self.log_toggle_btn.configure(text="Show Activity Log ▾")
            self.log_text.pack_forget()
            self.root.geometry("430x560")

    def _ensure_pki_ready(self) -> bool:
        if not self.pki.is_initialized():
            self.pki.init_pki(pc_name=self.cfg.pc_name)
        if self.pki.has_encrypted_keys() and not self.pki.passphrase:
            env_pw = os.environ.get("AYELINK_KEY_PASSPHRASE")
            if env_pw and self.pki.verify_passphrase(env_pw):
                self.pki.passphrase = env_pw
                return True
            pw = simpledialog.askstring(
                "Unlock Aye-Link",
                "Enter your Aye-Link key passphrase:",
                show="*",
                parent=self.root,
            )
            if not pw:
                return False
            if not self.pki.verify_passphrase(pw):
                messagebox.showerror("Aye-Link", "Incorrect passphrase.", parent=self.root)
                return False
            self.pki.passphrase = pw
        return True

    def _toggle_server(self) -> None:
        if self._running:
            self._stop_server()
        else:
            self._start_server()

    def _start_server(self) -> None:
        if not self._ensure_pki_ready():
            return

        self.cfg.file_access_enabled = bool(self.files_var.get())
        ip_val = self.connect_ip_var.get().strip()
        connect_peers = [ip_val] if ip_val else []
        use_ngrok = bool(self.ngrok_var.get())

        self._running = True
        self.start_btn.configure(text="Stop Aye-Link", bg=STATUS_ERROR, fg=TEXT_CREAM)
        self.status_pill.configure(text="●  Starting…", fg=ACCENT_OCHRE_HOVER)

        def _worker() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                loop.run_until_complete(self._run_daemon_async(connect_peers, use_ngrok))
            except Exception as exc:
                self._log_queue.put_nowait(f"Error: {exc}")
            finally:
                self._running = False
                self._server = None
                self._ngrok = None
                self._ngrok_endpoint = None
                loop.close()
                self._loop = None

        self._thread = threading.Thread(target=_worker, daemon=True)
        self._thread.start()

    async def _run_daemon_async(self, connect_peers: list[str], use_ngrok: bool) -> None:
        self._server = AyeLinkServer(
            pki=self.pki,
            config=self.cfg,
            input_backend=create_default_input_backend(dry_run=False),
            connect_peers=connect_peers,
        )
        await self._server.start()

        if use_ngrok:
            try:
                self._ngrok = NgrokTunnelManager()
                ep = await asyncio.to_thread(self._ngrok.start_tcp_tunnel, self.cfg.port)
                self._ngrok_endpoint = f"{ep.public_host}:{ep.public_port}"
                self._log_queue.put_nowait(f"ngrok tunnel active: {self._ngrok_endpoint}")
            except NgrokError as exc:
                self._log_queue.put_nowait(f"ngrok error: {exc}")

        try:
            while self._running:
                await asyncio.sleep(0.3)
        finally:
            if self._ngrok:
                await asyncio.to_thread(self._ngrok.stop)
            if self._server:
                await self._server.stop()

    def _stop_server(self) -> None:
        self._running = False
        self.start_btn.configure(text="Start Aye-Link", bg=ACCENT_OCHRE, fg="#1A0D04")
        self.status_pill.configure(text="●  Offline", fg=STATUS_STOPPED)
        self.endpoint_lbl.configure(text=f"Port {self.cfg.port}  •  mTLS 1.3")
        self._render_devices([])

    def _render_devices(self, devices: list[dict[str, Any]]) -> None:
        for child in self.devices_frame.winfo_children():
            child.destroy()

        if not devices:
            tk.Label(
                self.devices_frame,
                text="No phone connected yet",
                fg=TEXT_MUTED,
                bg=SURFACE_CARD,
                font=("Segoe UI", 9),
                anchor="w",
            ).pack(fill="x", pady=4)
            return

        for dev in devices:
            row = tk.Frame(self.devices_frame, bg=SURFACE_ELEVATED, padx=10, pady=8)
            row.pack(fill="x", pady=3)
            tk.Label(row, text="●", fg=ACCENT_TEAL, bg=SURFACE_ELEVATED, font=("Segoe UI", 9)).pack(side="left")
            tk.Label(
                row,
                text=f"  {dev.get('device_name', 'Android')}",
                fg=TEXT_CREAM,
                bg=SURFACE_ELEVATED,
                font=("Segoe UI", 9, "bold"),
            ).pack(side="left")
            fp = str(dev.get("fingerprint", ""))[:10]
            tk.Label(
                row,
                text=fp,
                fg=TEXT_MUTED,
                bg=SURFACE_ELEVATED,
                font=("Consolas", 8),
            ).pack(side="right")

    def _open_pair_dialog(self) -> None:
        if not self._ensure_pki_ready():
            return

        dlg = tk.Toplevel(self.root)
        dlg.title("Pair Android Phone")
        dlg.geometry("360x440")
        dlg.configure(bg=BG_NAVY)
        dlg.transient(self.root)
        _apply_windows_dark_titlebar(dlg)

        tk.Label(
            dlg,
            text="Scan with Aye-Link Android",
            fg=TEXT_CREAM,
            bg=BG_NAVY,
            font=("Segoe UI", 12, "bold"),
        ).pack(pady=(16, 4))

        status_lbl = tk.Label(
            dlg,
            text="Starting one-time TLS pairing session…",
            fg=TEXT_MUTED,
            bg=BG_NAVY,
            font=("Segoe UI", 9),
        )
        status_lbl.pack(pady=(0, 12))

        qr_label = tk.Label(dlg, bg=BG_NAVY)
        qr_label.pack(pady=6)

        uri_holder: dict[str, str] = {"uri": ""}

        def _copy_uri() -> None:
            if uri_holder["uri"]:
                dlg.clipboard_clear()
                dlg.clipboard_append(uri_holder["uri"])
                status_lbl.configure(text="Pairing URI copied to clipboard!", fg=ACCENT_TEAL)

        copy_btn = tk.Button(
            dlg,
            text="Copy Pairing URI",
            command=_copy_uri,
            bg=SURFACE_ELEVATED,
            fg=TEXT_CREAM,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=16,
            pady=7,
            state="disabled",
            cursor="hand2",
        )
        copy_btn.pack(pady=(12, 0))

        def _pair_worker() -> None:
            async def _run() -> None:
                server = PairingServer(
                    pki=self.pki,
                    bind_host="0.0.0.0",
                    pair_port=8444,
                    tunnel_port=self.cfg.port,
                    pc_name=self.cfg.pc_name,
                    ttl_seconds=300,
                )
                session = await server.start()
                uri = session.pairing_uri()
                uri_holder["uri"] = uri

                def _show_qr() -> None:
                    if not dlg.winfo_exists():
                        return
                    try:
                        import qrcode  # type: ignore
                        from PIL import ImageTk

                        qr = qrcode.QRCode(border=2, box_size=6)
                        qr.add_data(uri)
                        qr.make(fit=True)
                        img = qr.make_image(fill_color="#0E1621", back_color="#F6EDD9").convert("RGB")
                        img = img.resize((220, 220))
                        photo = ImageTk.PhotoImage(img)
                        qr_label.configure(image=photo)
                        qr_label.image = photo  # type: ignore[attr-defined]
                    except Exception:
                        qr_label.configure(text="QR preview unavailable — copy URI below", fg=TEXT_MUTED)
                    status_lbl.configure(text="Waiting for phone to enroll (5 min TTL)…", fg=TEXT_MUTED)
                    copy_btn.configure(state="normal")

                self.root.after(0, _show_qr)
                res = await server.wait_for_pairing()

                def _done() -> None:
                    if not dlg.winfo_exists():
                        return
                    if res:
                        messagebox.showinfo(
                            "Aye-Link",
                            f"Paired with {res.get('device_name', 'Android')}!",
                            parent=dlg,
                        )
                        dlg.destroy()
                    else:
                        status_lbl.configure(text="Pairing timed out.", fg=STATUS_ERROR)

                self.root.after(0, _done)

            try:
                asyncio.run(_run())
            except Exception as exc:
                self.root.after(
                    0,
                    lambda: status_lbl.configure(text=f"Pairing error: {exc}", fg=STATUS_ERROR)
                    if dlg.winfo_exists()
                    else None,
                )

        threading.Thread(target=_pair_worker, daemon=True).start()

    def _launch_scrcpy(self) -> None:
        if not self._running:
            messagebox.showinfo("Aye-Link", "Start Aye-Link first to launch scrcpy.", parent=self.root)
            return

        def _worker() -> None:
            try:
                asyncio.run(launch_remote_scrcpy(ipc_port=self.cfg.ipc_port))
            except Exception as exc:
                self._log_queue.put_nowait(f"scrcpy error: {exc}")

        threading.Thread(target=_worker, daemon=True).start()

    def _poll_ui(self) -> None:
        # Drain log messages
        while True:
            try:
                line = self._log_queue.get_nowait()
            except queue.Empty:
                break
            self.log_text.configure(state="normal")
            self.log_text.insert("end", line + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")

        # Refresh live connection status
        if self._running and self._server is not None:
            peers = list(getattr(self._server, "_peers", {}).values())
            dev_list = [
                {"device_name": getattr(p, "device_name", "Android"), "fingerprint": getattr(p, "fingerprint", "")}
                for p in peers
            ]
            if dev_list:
                self.status_pill.configure(text=f"●  Connected ({len(dev_list)})", fg=ACCENT_TEAL)
            else:
                self.status_pill.configure(text="●  Listening", fg=ACCENT_OCHRE_HOVER)

            if self._ngrok_endpoint:
                self.endpoint_lbl.configure(text=f"ngrok: {self._ngrok_endpoint}  •  mTLS 1.3")
            else:
                self.endpoint_lbl.configure(text=f"Listening on :{self.cfg.port}  •  mTLS 1.3")
            self._render_devices(dev_list)
        elif not self._running:
            self.start_btn.configure(text="Start Aye-Link", bg=ACCENT_OCHRE, fg="#1A0D04")
            self.status_pill.configure(text="●  Offline", fg=STATUS_STOPPED)

        self.root.after(500, self._poll_ui)

    def _on_close(self) -> None:
        self._running = False
        self.root.destroy()

    def run(self) -> int:
        self.root.mainloop()
        return 0


def launch_gui(state_dir: Path) -> int:
    """Launch the Aye-Link desktop GUI."""
    app = AyeLinkGui(state_dir=state_dir)
    return app.run()
