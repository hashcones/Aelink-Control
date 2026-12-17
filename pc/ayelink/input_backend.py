"""Cross-platform, strictly validated PC remote control backend (no arbitrary shell execution)."""

from __future__ import annotations

import abc
import ctypes
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any

ALLOWED_KEYS = frozenset(
    {
        "enter",
        "escape",
        "tab",
        "backspace",
        "delete",
        "insert",
        "space",
        "up",
        "down",
        "left",
        "right",
        "home",
        "end",
        "page_up",
        "page_down",
        "meta",
        "print_screen",
        "f1",
        "f2",
        "f3",
        "f4",
        "f5",
        "f6",
        "f7",
        "f8",
        "f9",
        "f10",
        "f11",
        "f12",
        "volume_up",
        "volume_down",
        "volume_mute",
        "media_play_pause",
        "media_next",
        "media_prev",
    }
)
ALLOWED_MODIFIERS = frozenset({"ctrl", "shift", "alt", "meta"})
ALLOWED_BUTTONS = frozenset({"left", "right", "middle"})
ALLOWED_BUTTON_ACTIONS = frozenset({"click", "down", "up", "double"})
MAX_TEXT_LENGTH = 1024
MAX_DELTA = 4000


class InputSecurityError(Exception):
    """Raised when a remote control payload violates validation or allowlist policy."""


class InputBackend(abc.ABC):
    """Safe interface for executing validated remote control requests on the PC."""

    def __init__(self, allowed_actions: dict[str, list[str]] | None = None) -> None:
        # Maps action_id -> explicit argv list (executed with shell=False ONLY)
        self.allowed_actions: dict[str, list[str]] = allowed_actions or {}

    @abc.abstractmethod
    def move_mouse(self, dx: int, dy: int) -> None: ...

    def move_mouse_abs(
        self, x_norm: float, y_norm: float, bounds: tuple[int, int, int, int] | None = None
    ) -> None:
        """Move cursor to normalized (0..1, 0..1) coordinates within screen or monitor bounds."""
        pass

    @abc.abstractmethod
    def click_mouse(self, button: str, action: str) -> None: ...

    @abc.abstractmethod
    def scroll_mouse(self, dx: int, dy: int) -> None: ...

    @abc.abstractmethod
    def press_key(self, key: str, modifiers: list[str]) -> None: ...

    @abc.abstractmethod
    def type_text(self, text: str) -> None: ...

    @abc.abstractmethod
    def lock_screen(self) -> None: ...

    @abc.abstractmethod
    def sleep_pc(self) -> None: ...

    @abc.abstractmethod
    def set_clipboard(self, text: str) -> None: ...

    @abc.abstractmethod
    def get_clipboard(self) -> str: ...

    def run_custom_action(self, action_id: str) -> dict[str, Any]:
        argv = self.allowed_actions.get(action_id)
        if not argv or not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise InputSecurityError(f"Action '{action_id}' is not in PC allowlist")
        proc = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=15)
        return {"returncode": proc.returncode, "stdout": proc.stdout[:512]}

    def dispatch(
        self,
        msg: dict[str, Any],
        screen_bounds: tuple[int, int, int, int] | None = None,
    ) -> dict[str, Any]:
        """Validate and execute a single CTRL_JSON remote control command."""
        msg_type = str(msg.get("type", ""))
        if msg_type == "mouse_move":
            dx = _clamp_int(msg.get("dx", 0), -MAX_DELTA, MAX_DELTA)
            dy = _clamp_int(msg.get("dy", 0), -MAX_DELTA, MAX_DELTA)
            self.move_mouse(dx, dy)
            return {"ok": True}

        if msg_type == "mouse_move_abs":
            try:
                xn = max(0.0, min(1.0, float(msg.get("x", 0.0))))
                yn = max(0.0, min(1.0, float(msg.get("y", 0.0))))
            except (TypeError, ValueError) as exc:
                raise InputSecurityError("Invalid mouse_move_abs coordinates") from exc
            self.move_mouse_abs(xn, yn, bounds=screen_bounds)
            return {"ok": True}

        if msg_type == "mouse_click":
            button = str(msg.get("button", "left")).lower()
            action = str(msg.get("action", "click")).lower()
            if button not in ALLOWED_BUTTONS:
                raise InputSecurityError(f"Invalid mouse button: {button}")
            if action not in ALLOWED_BUTTON_ACTIONS:
                raise InputSecurityError(f"Invalid mouse action: {action}")
            self.click_mouse(button, action)
            return {"ok": True}

        if msg_type == "mouse_scroll":
            dx = _clamp_int(msg.get("dx", 0), -50, 50)
            dy = _clamp_int(msg.get("dy", 0), -50, 50)
            self.scroll_mouse(dx, dy)
            return {"ok": True}

        if msg_type == "key_event":
            key = str(msg.get("key", "")).lower()
            if key not in ALLOWED_KEYS and not (len(key) == 1 and key.isprintable()):
                raise InputSecurityError(f"Key not allowed: {key!r}")
            raw_mods = msg.get("modifiers", [])
            if not isinstance(raw_mods, list):
                raise InputSecurityError("modifiers must be a list")
            mods = [str(m).lower() for m in raw_mods]
            if any(m not in ALLOWED_MODIFIERS for m in mods):
                raise InputSecurityError(f"Invalid modifier in {mods}")
            self.press_key(key, mods)
            return {"ok": True}

        if msg_type == "text_input":
            text = msg.get("text", "")
            if not isinstance(text, str) or len(text) > MAX_TEXT_LENGTH:
                raise InputSecurityError("Invalid or oversized text_input payload")
            self.type_text(text)
            return {"ok": True}

        if msg_type == "clipboard_set":
            text = msg.get("text", "")
            if not isinstance(text, str) or len(text) > 65536:
                raise InputSecurityError("Invalid or oversized clipboard payload")
            self.set_clipboard(text)
            return {"ok": True}

        if msg_type == "clipboard_get":
            return {"ok": True, "text": self.get_clipboard()}

        if msg_type == "pc_action":
            action = str(msg.get("action", ""))
            if action == "lock_screen":
                self.lock_screen()
                return {"ok": True}
            if action == "sleep":
                self.sleep_pc()
                return {"ok": True}
            if action.startswith("custom:"):
                action_id = action.removeprefix("custom:")
                res = self.run_custom_action(action_id)
                return {"ok": True, "result": res}
            raise InputSecurityError(f"Disallowed pc_action: {action!r}")

        raise InputSecurityError(f"Unsupported control message type: {msg_type!r}")


def _clamp_int(val: Any, lo: int, hi: int) -> int:
    try:
        n = int(val)
    except (TypeError, ValueError) as exc:
        raise InputSecurityError(f"Expected integer, got {val!r}") from exc
    return max(lo, min(hi, n))


@dataclass
class DryRunInputBackend(InputBackend):
    """Records all control events in memory without touching OS input devices (for testing/dry-run)."""

    events: list[tuple[str, Any]] = field(default_factory=list)
    clipboard: str = ""
    allowed_actions: dict[str, list[str]] = field(default_factory=dict)

    def move_mouse(self, dx: int, dy: int) -> None:
        self.events.append(("mouse_move", (dx, dy)))

    def move_mouse_abs(
        self, x_norm: float, y_norm: float, bounds: tuple[int, int, int, int] | None = None
    ) -> None:
        self.events.append(("mouse_move_abs", (round(x_norm, 4), round(y_norm, 4))))

    def click_mouse(self, button: str, action: str) -> None:
        self.events.append(("mouse_click", (button, action)))

    def scroll_mouse(self, dx: int, dy: int) -> None:
        self.events.append(("mouse_scroll", (dx, dy)))

    def press_key(self, key: str, modifiers: list[str]) -> None:
        self.events.append(("key_event", (key, tuple(modifiers))))

    def type_text(self, text: str) -> None:
        self.events.append(("text_input", text))

    def lock_screen(self) -> None:
        self.events.append(("lock_screen", None))

    def sleep_pc(self) -> None:
        self.events.append(("sleep_pc", None))

    def set_clipboard(self, text: str) -> None:
        self.clipboard = text
        self.events.append(("clipboard_set", text))

    def get_clipboard(self) -> str:
        self.events.append(("clipboard_get", None))
        return self.clipboard


class LinuxInputBackend(InputBackend):
    """Linux input backend using xdotool/ydotool, loginctl, and wl-copy/xclip."""

    _XDO_KEY_MAP = {
        "enter": "Return",
        "escape": "Escape",
        "tab": "Tab",
        "backspace": "BackSpace",
        "delete": "Delete",
        "insert": "Insert",
        "space": "space",
        "up": "Up",
        "down": "Down",
        "left": "Left",
        "right": "Right",
        "home": "Home",
        "end": "End",
        "page_up": "Prior",
        "page_down": "Next",
        "meta": "Super_L",
        "print_screen": "Print",
        **{f"f{i}": f"F{i}" for i in range(1, 13)},
        "volume_up": "XF86AudioRaiseVolume",
        "volume_down": "XF86AudioLowerVolume",
        "volume_mute": "XF86AudioMute",
        "media_play_pause": "XF86AudioPlay",
        "media_next": "XF86AudioNext",
        "media_prev": "XF86AudioPrev",
    }
    _BUTTON_MAP = {"left": "1", "middle": "2", "right": "3"}

    def _xdo(self, *args: str) -> None:
        tool = shutil.which("xdotool")
        if not tool:
            raise RuntimeError("xdotool not found. Install xdotool (or run with --dry-run).")
        subprocess.run([tool, *args], check=False, shell=False)

    def move_mouse(self, dx: int, dy: int) -> None:
        self._xdo("mousemove_relative", "--", str(dx), str(dy))

    def move_mouse_abs(
        self, x_norm: float, y_norm: float, bounds: tuple[int, int, int, int] | None = None
    ) -> None:
        if bounds and bounds[2] > 0 and bounds[3] > 0:
            px = int(round(bounds[0] + x_norm * bounds[2]))
            py = int(round(bounds[1] + y_norm * bounds[3]))
            self._xdo("mousemove", "--sync", str(px), str(py))

    def click_mouse(self, button: str, action: str) -> None:
        btn = self._BUTTON_MAP[button]
        if action == "click":
            self._xdo("click", btn)
        elif action == "double":
            self._xdo("click", "--repeat", "2", btn)
        elif action == "down":
            self._xdo("mousedown", btn)
        elif action == "up":
            self._xdo("mouseup", btn)

    def scroll_mouse(self, dx: int, dy: int) -> None:
        if dy != 0:
            btn = "4" if dy > 0 else "5"
            self._xdo("click", "--repeat", str(abs(dy)), btn)
        if dx != 0:
            btn = "6" if dx < 0 else "7"
            self._xdo("click", "--repeat", str(abs(dx)), btn)

    def press_key(self, key: str, modifiers: list[str]) -> None:
        mapped = self._XDO_KEY_MAP.get(key, key)
        mod_map = {"ctrl": "ctrl", "shift": "shift", "alt": "alt", "meta": "super"}
        combo = "+".join([*(mod_map[m] for m in modifiers), mapped])
        self._xdo("key", "--clearmodifiers", combo)

    def type_text(self, text: str) -> None:
        self._xdo("type", "--clearmodifiers", "--delay", "2", "--", text)

    def lock_screen(self) -> None:
        if shutil.which("loginctl"):
            subprocess.run(["loginctl", "lock-session"], check=False, shell=False)
        elif shutil.which("xdg-screensaver"):
            subprocess.run(["xdg-screensaver", "lock"], check=False, shell=False)

    def sleep_pc(self) -> None:
        if shutil.which("systemctl"):
            subprocess.run(["systemctl", "suspend"], check=False, shell=False)

    def set_clipboard(self, text: str) -> None:
        if shutil.which("wl-copy"):
            subprocess.run(["wl-copy"], input=text, text=True, check=False, shell=False)
        elif shutil.which("xclip"):
            subprocess.run(["xclip", "-selection", "clipboard"], input=text, text=True, check=False, shell=False)

    def get_clipboard(self) -> str:
        if shutil.which("wl-paste"):
            res = subprocess.run(["wl-paste", "-n"], capture_output=True, text=True, check=False, shell=False)
            return res.stdout
        if shutil.which("xclip"):
            res = subprocess.run(["xclip", "-selection", "clipboard", "-o"], capture_output=True, text=True, check=False, shell=False)
            return res.stdout
        return ""


class WindowsInputBackend(InputBackend):
    """Zero-dependency Windows input backend using Win32 user32 APIs via ctypes."""

    _VK_MAP = {
        "enter": 0x0D,
        "escape": 0x1B,
        "tab": 0x09,
        "backspace": 0x08,
        "delete": 0x2E,
        "insert": 0x2D,
        "space": 0x20,
        "up": 0x26,
        "down": 0x28,
        "left": 0x25,
        "right": 0x27,
        "home": 0x24,
        "end": 0x23,
        "page_up": 0x21,
        "page_down": 0x22,
        "print_screen": 0x2C,
        **{f"f{i}": 0x6F + i for i in range(1, 13)},
        "volume_mute": 0xAD,
        "volume_down": 0xAE,
        "volume_up": 0xAF,
        "media_next": 0xB0,
        "media_prev": 0xB1,
        "media_play_pause": 0xB3,
        "ctrl": 0x11,
        "shift": 0x10,
        "alt": 0x12,
        "meta": 0x5B,
    }

    def move_mouse(self, dx: int, dy: int) -> None:
        ctypes.windll.user32.mouse_event(0x0001, dx, dy, 0, 0)  # type: ignore[attr-defined]

    def move_mouse_abs(
        self, x_norm: float, y_norm: float, bounds: tuple[int, int, int, int] | None = None
    ) -> None:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        if bounds and bounds[2] > 0 and bounds[3] > 0:
            left, top, width, height = bounds
        else:
            left, top = 0, 0
            width = int(user32.GetSystemMetrics(0)) or 1920
            height = int(user32.GetSystemMetrics(1)) or 1080
        px = int(round(left + x_norm * max(1, width - 1)))
        py = int(round(top + y_norm * max(1, height - 1)))
        user32.SetCursorPos(px, py)

    def click_mouse(self, button: str, action: str) -> None:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        down_flag, up_flag = {
            "left": (0x0002, 0x0004),
            "right": (0x0008, 0x0010),
            "middle": (0x0020, 0x0040),
        }[button]
        if action == "click":
            user32.mouse_event(down_flag, 0, 0, 0, 0)
            user32.mouse_event(up_flag, 0, 0, 0, 0)
        elif action == "double":
            for _ in range(2):
                user32.mouse_event(down_flag, 0, 0, 0, 0)
                user32.mouse_event(up_flag, 0, 0, 0, 0)
        elif action == "down":
            user32.mouse_event(down_flag, 0, 0, 0, 0)
        elif action == "up":
            user32.mouse_event(up_flag, 0, 0, 0, 0)

    def scroll_mouse(self, dx: int, dy: int) -> None:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        if dy != 0:
            user32.mouse_event(0x0800, 0, 0, dy * 120, 0)
        if dx != 0:
            user32.mouse_event(0x1000, 0, 0, dx * 120, 0)

    def press_key(self, key: str, modifiers: list[str]) -> None:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        vk = self._VK_MAP.get(key)
        if vk is None and len(key) == 1:
            vk = user32.VkKeyScanW(ord(key)) & 0xFF
        if vk is None:
            return
        mod_vks = [self._VK_MAP[m] for m in modifiers if m in self._VK_MAP]
        for mvk in mod_vks:
            user32.keybd_event(mvk, 0, 0, 0)
        user32.keybd_event(vk, 0, 0, 0)
        user32.keybd_event(vk, 0, 0x0002, 0)
        for mvk in reversed(mod_vks):
            user32.keybd_event(mvk, 0, 0x0002, 0)

    def type_text(self, text: str) -> None:
        for ch in text:
            self.press_key(ch, [])

    def lock_screen(self) -> None:
        ctypes.windll.user32.LockWorkStation()  # type: ignore[attr-defined]

    def sleep_pc(self) -> None:
        ctypes.windll.powrprof.SetSuspendState(False, True, False)  # type: ignore[attr-defined]

    def set_clipboard(self, text: str) -> None:
        subprocess.run(["clip"], input=text, text=True, check=False, shell=False)

    def get_clipboard(self) -> str:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-Clipboard"],
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )
        return res.stdout.rstrip("\r\n")


class MacOSInputBackend(InputBackend):
    """macOS input backend using pbcopy/pbpaste, pmset, and osascript/cliclick."""

    def move_mouse(self, dx: int, dy: int) -> None:
        if shutil.which("cliclick"):
            subprocess.run(["cliclick", f"m:{dx:+d},{dy:+d}"], check=False, shell=False)

    def click_mouse(self, button: str, action: str) -> None:
        if shutil.which("cliclick"):
            cmd = {"left": "c:.", "right": "rc:.", "middle": "c:."}[button]
            if action == "double":
                cmd = "dc:."
            subprocess.run(["cliclick", cmd], check=False, shell=False)

    def scroll_mouse(self, dx: int, dy: int) -> None:
        # Basic fallback when cliclick/pynput is absent
        pass

    def press_key(self, key: str, modifiers: list[str]) -> None:
        key_codes = {
            "enter": 36,
            "escape": 53,
            "tab": 48,
            "backspace": 51,
            "space": 49,
            "up": 126,
            "down": 125,
            "left": 123,
            "right": 124,
        }
        if key in key_codes:
            subprocess.run(
                ["osascript", "-e", f'tell application "System Events" to key code {key_codes[key]}'],
                check=False,
                shell=False,
            )

    def type_text(self, text: str) -> None:
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        subprocess.run(
            ["osascript", "-e", f'tell application "System Events" to keystroke "{escaped}"'],
            check=False,
            shell=False,
        )

    def lock_screen(self) -> None:
        subprocess.run(["pmset", "displaysleepnow"], check=False, shell=False)

    def sleep_pc(self) -> None:
        subprocess.run(["pmset", "sleepnow"], check=False, shell=False)

    def set_clipboard(self, text: str) -> None:
        subprocess.run(["pbcopy"], input=text, text=True, check=False, shell=False)

    def get_clipboard(self) -> str:
        res = subprocess.run(["pbpaste"], capture_output=True, text=True, check=False, shell=False)
        return res.stdout


def create_default_input_backend(
    dry_run: bool = False, allowed_actions: dict[str, list[str]] | None = None
) -> InputBackend:
    if dry_run:
        return DryRunInputBackend(allowed_actions=allowed_actions or {})
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return WindowsInputBackend(allowed_actions=allowed_actions)
    if sys_name == "darwin":
        return MacOSInputBackend(allowed_actions=allowed_actions)
    return LinuxInputBackend(allowed_actions=allowed_actions)
