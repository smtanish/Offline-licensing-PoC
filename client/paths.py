"""Where the client keeps its license and protection state."""
import os
import platform
from dataclasses import dataclass, field
from pathlib import Path

CLIENT_DIR = Path(__file__).resolve().parent


def is_linux_root() -> bool:
    return platform.system() == "Linux" and hasattr(os, "geteuid") and os.geteuid() == 0


@dataclass(frozen=True)
class ClientPaths:
    home: Path                      # license, state, audit log, machine key
    backup_dir: Path                # second copy of the state, kept somewhere else
    assets_dir: Path = field(default=CLIENT_DIR / "assets")

    @property
    def license(self) -> Path:
        return self.home / "license.lic"

    @property
    def state(self) -> Path:
        return self.home / "state.json"

    @property
    def backup(self) -> Path:
        return self.backup_dir / ".innefu-hwm"

    @property
    def audit(self) -> Path:
        return self.home / "audit.log"

    @property
    def machine_key(self) -> Path:
        return self.home / "machine.key"


def default_paths() -> ClientPaths:
    home = os.environ.get("INNEFU_LICENSE_HOME")
    backup = os.environ.get("INNEFU_LICENSE_BACKUP")
    if home and backup:
        return ClientPaths(Path(home), Path(backup))
    if is_linux_root():
        d_home, d_backup = Path("/var/lib/innefu-license"), Path("/var/cache/innefu")
    elif platform.system() == "Windows":
        local = Path(os.environ.get("LOCALAPPDATA", Path.home()))
        roaming = Path(os.environ.get("APPDATA", Path.home()))
        d_home, d_backup = local / "InnefuLicense", roaming / "Innefu" / "cache"
    else:
        d_home, d_backup = Path.home() / ".innefu-license", Path.home() / ".cache" / "innefu"
    return ClientPaths(Path(home) if home else d_home, Path(backup) if backup else d_backup)
