"""Sandboxed, opt-in file access helpers for Aye-Link PC Companion."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

MAX_LIST_ENTRIES = 1000
MAX_FILE_TRANSFER_BYTES = 512 * 1024 * 1024  # 512 MiB per transfer


class FileAccessError(Exception):
    """Raised when a file access request violates sandboxing, policy, or OS constraints."""


def default_file_root() -> str:
    """Return the default shared folder path (C:\\Aye-Link\\ on Windows, ~/Aye-Link on Unix)."""
    import sys

    if sys.platform == "win32":
        return r"C:\Aye-Link\\"
    return str(Path.home() / "Aye-Link")


def get_file_root(configured_root: str) -> Path:
    """Resolve the configured file-sharing root directory (defaults to C:\\Aye-Link\\ on Windows)."""
    raw = configured_root.strip()
    root = Path(raw).expanduser() if raw else Path(default_file_root()).expanduser()
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return root.resolve()


def resolve_safe_path(root: Path, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `root`, preventing directory traversal & symlink escapes."""
    root_resolved = root.resolve()
    cleaned = rel_path.replace("\\", "/").lstrip("/")
    if not cleaned or cleaned == ".":
        return root_resolved
    candidate = (root_resolved / cleaned).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise FileAccessError("Path escapes configured file access root") from exc
    return candidate


def list_directory(root: Path, rel_path: str = "") -> dict[str, Any]:
    """List directory entries safely under `root`."""
    target = resolve_safe_path(root, rel_path)
    if not target.exists():
        raise FileAccessError(f"Directory not found: {rel_path or '/'}")
    if not target.is_dir():
        raise FileAccessError(f"Not a directory: {rel_path}")

    entries: list[dict[str, Any]] = []
    try:
        with os.scandir(target) as it:
            for entry in it:
                if len(entries) >= MAX_LIST_ENTRIES:
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                    is_dir = entry.is_dir(follow_symlinks=False)
                    entries.append(
                        {
                            "name": entry.name,
                            "is_dir": is_dir,
                            "size": 0 if is_dir else int(st.st_size),
                            "mtime": int(st.st_mtime),
                        }
                    )
                except OSError:
                    continue
    except PermissionError as exc:
        raise FileAccessError(f"Permission denied: {rel_path or '/'}") from exc

    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    rel_display = "" if target == root.resolve() else target.relative_to(root.resolve()).as_posix()
    return {
        "root": str(root.resolve()),
        "path": rel_display,
        "entries": entries,
    }
