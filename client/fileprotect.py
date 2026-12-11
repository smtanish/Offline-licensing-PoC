"""Make the installed license file read-only, and immutable on Linux when running as root."""
import os
import platform
import shutil
import stat
import subprocess
from pathlib import Path

from client.paths import is_linux_root


def _chattr(flag: str, path: Path) -> bool:
    if not (is_linux_root() and shutil.which("chattr")):
        return False
    return subprocess.run(["chattr", flag, str(path)], capture_output=True).returncode == 0


def make_writable(path: Path) -> None:
    _chattr("-i", path)
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


def make_readonly(path: Path) -> bool:
    """Returns True if the Linux immutable attribute was also set."""
    os.chmod(path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
    return _chattr("+i", path)


def has_immutable_attr(path: Path) -> bool | None:
    """None = cannot tell on this platform."""
    if platform.system() != "Linux" or not shutil.which("lsattr"):
        return None
    out = subprocess.run(["lsattr", "-d", str(path)], capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return "i" in out.stdout.split()[0]


def is_writable_mode(path: Path) -> bool:
    return bool(os.stat(path).st_mode & 0o222)
