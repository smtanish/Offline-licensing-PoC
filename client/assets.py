"""Encrypted service data, read one chunk at a time.

The data file holds a plain header and then separately encrypted chunks. Only the chunk being
processed is decrypted, so a memory dump at any moment shows a fragment, not the whole data set.
Each chunk is bound to its service, data period and position, so chunks cannot be swapped,
reordered or dropped.
"""
import json
from collections.abc import Iterator
from pathlib import Path

from common.constants import ASSET_FORMAT
from common.crypto_utils import DecryptionError, aead_decrypt, b64d
from common.license_format import LicenseError


def asset_aad(feature: str, epoch: str, index: int, total: int) -> bytes:
    return f"asset|{feature}|{epoch}|{index}/{total}".encode()


class ServiceData:
    def __init__(self, feature: str, epoch: str, path: Path, content_key: bytes):
        self.feature, self.epoch, self.path = feature, epoch, path
        self._key = content_key
        if not path.exists():
            raise LicenseError(f"service data for '{feature}' is missing from this client build")
        lines = path.read_text().splitlines()
        try:
            header = json.loads(lines[0])
        except (ValueError, IndexError):
            raise LicenseError(f"service data for '{feature}' is damaged")
        if header.get("format") != ASSET_FORMAT or header.get("feature") != feature:
            raise LicenseError(f"service data for '{feature}' is not in the expected format")
        if header.get("epoch") != epoch:
            raise LicenseError(f"service data for '{feature}' is from period {header.get('epoch')}, "
                               f"but this license covers period {epoch}: install the matching "
                               "renewal or data update")
        self.total = header["chunks"]
        self._chunks = lines[1:]
        if len(self._chunks) != self.total:
            raise LicenseError(f"service data for '{feature}' was truncated or extended")

    def _decrypt(self, index: int):
        try:
            raw = aead_decrypt(self._key, b64d(self._chunks[index]),
                               aad=asset_aad(self.feature, self.epoch, index, self.total))
        except (DecryptionError, ValueError):
            raise LicenseError(f"service data for '{self.feature}' cannot be decrypted "
                               "with this license on this machine")
        return json.loads(raw)

    def meta(self) -> dict:
        return self._decrypt(0)

    def records(self) -> Iterator[list]:
        """Yields one decrypted chunk at a time; nothing is kept after the caller moves on."""
        for i in range(1, self.total):
            yield self._decrypt(i)
