"""Machine fingerprint: identifiers that are stable for one machine, hashed before use."""
import functools
import hashlib
import platform
import subprocess
import uuid
from pathlib import Path

from common.constants import FINGERPRINT_SALT
from common.license_format import LicenseError

INVALID_UUIDS = {"00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff",
                 "03000200-0400-0500-0006-000700080009"}   # common placeholder values


def _read(path: str) -> str | None:
    try:
        value = Path(path).read_text().strip()
        return value or None
    except OSError:
        return None


def _run(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def _mac_from_python() -> str | None:
    node = uuid.getnode()
    if (node >> 40) & 1:       # Python found no real network card and made up a random value
        return None
    return f"{node:012x}"


def _linux_mac() -> str | None:
    for iface in sorted(Path("/sys/class/net").glob("*")):
        if iface.name == "lo" or not (iface / "device").exists():   # skip virtual interfaces
            continue
        mac = _read(str(iface / "address"))
        if mac and mac != "00:00:00:00:00:00":
            return mac.replace(":", "")
    return None


def _windows_machine_guid() -> str | None:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return str(winreg.QueryValueEx(key, "MachineGuid")[0])
    except OSError:
        return None


@functools.lru_cache(maxsize=1)
def raw_components() -> dict[str, str]:
    """Raw identifiers of this machine. Never leaves the machine; only hashes do."""
    system = platform.system()
    parts: dict[str, str | None] = {}
    if system == "Linux":
        parts["machine_id"] = _read("/etc/machine-id") or _read("/var/lib/dbus/machine-id")
        parts["product_uuid"] = _read("/sys/class/dmi/id/product_uuid")   # readable by root only
        parts["mac"] = _linux_mac()
    elif system == "Windows":
        parts["machine_id"] = _windows_machine_guid()
        parts["product_uuid"] = _run(["powershell", "-NoProfile", "-Command",
                                      "(Get-CimInstance Win32_ComputerSystemProduct).UUID"])
        parts["mac"] = _mac_from_python()
    elif system == "Darwin":
        out = _run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]) or ""
        for line in out.splitlines():
            if "IOPlatformUUID" in line:
                parts["machine_id"] = line.split("=")[-1].strip().strip('"')
        parts["mac"] = _mac_from_python()
    parts["hostname"] = platform.node() or None
    clean = {k: v.strip().lower() for k, v in parts.items() if v}
    if clean.get("product_uuid") in INVALID_UUIDS:
        clean.pop("product_uuid")
    return clean


def anchor_preference() -> tuple[str, ...]:
    # On a Linux VM the hypervisor-assigned product UUID changes when a VM is cloned, so it is
    # the strongest anchor. It needs root to read; machine_id is the fallback.
    if platform.system() == "Linux":
        return ("product_uuid", "machine_id")
    return ("machine_id", "product_uuid")


def choose_anchor(raw: dict[str, str]) -> str:
    for name in anchor_preference():
        if name in raw:
            return name
    raise LicenseError("no stable machine identifier found (machine-id / product UUID)")


def hash_component(name: str, value: str) -> str:
    return hashlib.sha256(f"{FINGERPRINT_SALT}|{name}|{value}".encode()).hexdigest()


def component_hashes(raw: dict[str, str]) -> dict[str, str]:
    return {name: hash_component(name, value) for name, value in raw.items()}
