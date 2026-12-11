import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from client.fileprotect import make_writable          # noqa: E402
from client.guard import LicenseGuard                 # noqa: E402
from client.paths import ClientPaths                  # noqa: E402
from office.build_client import encrypt_assets        # noqa: E402
from office.issuer import issue_license               # noqa: E402
from office.keystore import init_office, load_office  # noqa: E402
from office.registry import Registry                  # noqa: E402

MACHINE_A = {"machine_id": "machine-a", "product_uuid": "uuid-a", "mac": "0a0000000001",
             "hostname": "server-a"}
MACHINE_B = {"machine_id": "machine-b", "product_uuid": "uuid-b", "mac": "0b0000000002",
             "hostname": "server-b"}
# Start from the real current time: the client also reads real file timestamps, so a fixed
# date in the past would (correctly) look like a clock that was moved backwards.
START = datetime.now(timezone.utc).replace(microsecond=0)


class Env:
    """One office + one client machine, with a controllable clock and identity."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        init_office(tmp / "office", "test-kid", ["ocr", "gis", "export"], b"test-passphrase",
                    trusted_keys_path=tmp / "trusted_keys.py")
        self.office = load_office(tmp / "office", b"test-passphrase")
        self.registry = Registry(tmp / "office" / "registry.db")
        self.public_keys = {"test-kid": self.office.signing_key.public_key()}
        self.assets = tmp / "assets"
        encrypt_assets(self.office, out_dir=self.assets)
        self.now = START
        self.machine = dict(MACHINE_A)

    def guard(self, home: str = "home") -> LicenseGuard:
        paths = ClientPaths(self.tmp / home, self.tmp / f"{home}-backup", self.assets)
        return LicenseGuard(paths=paths, public_keys=self.public_keys,
                            raw_components_fn=lambda: self.machine, now_fn=lambda: self.now)

    def issue(self, guard: LicenseGuard, features=("ocr",), days=90, grace=15,
              name="license.lic", allow_long=False) -> Path:
        req = guard.create_request()
        _, token = issue_license(self.office, self.registry, req, "Demo Corp", list(features),
                                 days, grace, now=self.now, allow_long=allow_long)
        path = self.tmp / name
        path.write_text(token)
        return path


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    for lic in tmp_path.rglob("license.lic"):        # undo chattr +i so pytest can clean up
        make_writable(lic)
