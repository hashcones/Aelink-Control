"""PC-to-Android screen capture and JPEG frame encoding for AegisLink."""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass
from typing import Any

# Each video packet on the AegisMux screen stream starts with an 8-byte header:
#   uint32 payload_len (big-endian) | uint16 width | uint16 height
# followed immediately by `payload_len` bytes of JPEG image data.
SCREEN_FRAME_HEADER = struct.Struct("!IHH")


class ScreenCaptureError(RuntimeError):
    """Raised when screen capture is unavailable or fails."""


@dataclass(frozen=True)
class CapturedFrame:
    jpeg_bytes: bytes
    width: int
    height: int
    monitor_left: int = 0
    monitor_top: int = 0
    monitor_width: int = 0
    monitor_height: int = 0

    def pack(self) -> bytes:
        return SCREEN_FRAME_HEADER.pack(len(self.jpeg_bytes), self.width, self.height) + self.jpeg_bytes


def list_monitors() -> list[dict[str, Any]]:
    """Return available displays (index 0 = primary/default)."""
    try:
        import mss  # type: ignore

        with mss.mss() as sct:
            # sct.monitors[0] is all-monitors virtual bounding box; 1..N are physical displays
            mons = sct.monitors[1:] if len(sct.monitors) > 1 else sct.monitors
            return [
                {
                    "index": idx,
                    "left": int(m["left"]),
                    "top": int(m["top"]),
                    "width": int(m["width"]),
                    "height": int(m["height"]),
                }
                for idx, m in enumerate(mons)
            ]
    except Exception:
        return [{"index": 0, "left": 0, "top": 0, "width": 0, "height": 0}]


class ScreenCapturer:
    """Fast, thread-safe screen capturer using mss + Pillow (with ImageGrab fallback)."""

    def __init__(self, monitor: int = 0, max_width: int = 0, quality: int = 75) -> None:
        self.monitor = max(0, int(monitor))
        mw = int(max_width)
        # 0 means native resolution (no downscaling); otherwise 320..3840
        self.max_width = 0 if mw <= 0 else max(320, min(3840, mw))
        self.quality = max(20, min(95, int(quality)))
        self._last_bounds: tuple[int, int, int, int] = (0, 0, 0, 0)
        self._sct_local = None

    @property
    def last_bounds(self) -> tuple[int, int, int, int]:
        """Return (left, top, width, height) of the most recently captured monitor."""
        return self._last_bounds

    def close(self) -> None:
        pass

    def capture_once(self) -> CapturedFrame:
        img, bounds = self._grab_pil_image()
        self._last_bounds = bounds
        w, h = img.size
        if self.max_width > 0 and w > self.max_width:
            scale = self.max_width / float(w)
            new_w = self.max_width
            new_h = max(1, int(round(h * scale)))
            img = img.resize((new_w, new_h))
            w, h = new_w, new_h

        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=self.quality, subsampling=1, optimize=False)
        return CapturedFrame(
            jpeg_bytes=buf.getvalue(),
            width=w,
            height=h,
            monitor_left=bounds[0],
            monitor_top=bounds[1],
            monitor_width=bounds[2],
            monitor_height=bounds[3],
        )

    def _grab_pil_image(self) -> tuple[Any, tuple[int, int, int, int]]:
        try:
            from PIL import Image  # type: ignore
        except ImportError as exc:
            raise ScreenCaptureError(
                "Pillow is required for PC screensharing. Install with: pip install Pillow mss"
            ) from exc

        # Fast path: mss (DXGI/GDI on Windows, X11 on Linux, CoreGraphics on macOS)
        # Reuse a per-thread mss() instance so we don't reinitialize display handles every frame.
        try:
            import threading
            import mss  # type: ignore

            if self._sct_local is None:
                self._sct_local = threading.local()
            sct = getattr(self._sct_local, "sct", None)
            if sct is None:
                sct = mss.mss()
                self._sct_local.sct = sct
            physical = sct.monitors[1:] if len(sct.monitors) > 1 else sct.monitors
            mon = physical[self.monitor] if self.monitor < len(physical) else physical[0]
            shot = sct.grab(mon)
            img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
            bounds = (int(mon["left"]), int(mon["top"]), int(mon["width"]), int(mon["height"]))
            return img, bounds
        except ImportError:
            pass
        except Exception as exc:
            mss_err = exc
        else:
            mss_err = None

        # Fallback: Pillow ImageGrab (works natively on Windows & macOS)
        try:
            from PIL import ImageGrab  # type: ignore

            img = ImageGrab.grab().convert("RGB")
            w, h = img.size
            return img, (0, 0, w, h)
        except Exception as exc:
            detail = f"mss: {mss_err}; ImageGrab: {exc}" if mss_err else str(exc)
            raise ScreenCaptureError(f"Screen capture failed ({detail})") from exc
