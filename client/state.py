"""Tamper-evident local state: a time high-water mark kept in two places, and a chained audit log.

Each record carries an HMAC keyed from this machine's anchor identifier, so a hand-edited value is
detected. (Root can still read the anchor and recompute an HMAC: this raises the effort, it is not
a guarantee. See docs/SECURITY.md.)
"""
import hashlib
import hmac
import json
from datetime import datetime, timezone

from client.paths import ClientPaths
from common.crypto_utils import hkdf
from common.license_format import LicenseError

GENESIS = "genesis"


class StateStore:
    def __init__(self, paths: ClientPaths, anchor_raw: str):
        self.paths = paths
        self.key = hkdf(anchor_raw.encode(), salt=b"innefu-state", info=b"v1")

    def _mac(self, text: str) -> str:
        return hmac.new(self.key, text.encode(), hashlib.sha256).hexdigest()

    # ---- state + backup copy ---------------------------------------------------------------
    def _read(self, path, label: str) -> dict | None:
        if not path.exists():
            return None
        try:
            wrapper = json.loads(path.read_text())
            body, mac = wrapper["body"], wrapper["mac"]
        except (ValueError, KeyError, TypeError):
            raise LicenseError(f"{label} is corrupted")
        if not hmac.compare_digest(mac, self._mac(body)):
            raise LicenseError(f"{label} was edited by hand")
        return json.loads(body)

    def _write(self, path, data: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        body = json.dumps(data, sort_keys=True)
        path.write_text(json.dumps({"body": body, "mac": self._mac(body)}))

    def load_state(self) -> dict | None:
        return self._read(self.paths.state, "license state file")

    def load_backup(self) -> dict | None:
        return self._read(self.paths.backup, "backup license state")

    def save(self, data: dict) -> None:
        data = dict(data, audit_head=self.audit_verify()[1])
        self._write(self.paths.state, data)
        self._write(self.paths.backup, data)

    # ---- audit log: each line chains to the previous one -------------------------------------
    def audit_entries(self) -> list[dict]:
        if not self.paths.audit.exists():
            return []
        return [json.loads(line) for line in self.paths.audit.read_text().splitlines() if line]

    def audit_verify(self) -> tuple[datetime | None, str, set[str]]:
        """Returns (time of last entry, MAC of last entry, all MACs). Raises if the chain is broken."""
        prev, last_ts, seen = GENESIS, None, {GENESIS}
        try:
            for e in self.audit_entries():
                body = json.dumps({k: e[k] for k in ("ts", "event", "detail", "prev")}, sort_keys=True)
                if e["prev"] != prev or not hmac.compare_digest(e["mac"], self._mac(body)):
                    raise LicenseError("audit log was edited")
                prev, last_ts = e["mac"], datetime.fromisoformat(e["ts"])
                seen.add(prev)
        except (ValueError, KeyError, TypeError):
            raise LicenseError("audit log is corrupted")
        return last_ts, prev, seen

    def audit_has(self, event: str) -> bool:
        try:
            return any(e.get("event") == event for e in self.audit_entries())
        except ValueError:
            return True

    def audit_append(self, event: str, detail: str, now: datetime | None = None) -> None:
        _, prev, _ = self.audit_verify()
        entry = {"ts": (now or datetime.now(timezone.utc)).isoformat(), "event": event,
                 "detail": detail, "prev": prev}
        entry["mac"] = self._mac(json.dumps(entry, sort_keys=True))
        self.paths.home.mkdir(parents=True, exist_ok=True)
        with self.paths.audit.open("a") as f:
            f.write(json.dumps(entry) + "\n")
        for path, label in ((self.paths.state, "state"), (self.paths.backup, "backup")):
            try:
                data = self._read(path, label)
            except LicenseError:
                continue                         # damaged copy: leave it as evidence
            if data is not None:                 # keep the stored head in step with the log
                data["audit_head"] = entry["mac"]
                self._write(path, data)

    def newest_file_time(self) -> datetime | None:
        """Files written in the past carry real past timestamps: a clock set earlier shows up."""
        times = [p.stat().st_mtime for p in (self.paths.license, self.paths.state,
                                            self.paths.audit, self.paths.backup) if p.exists()]
        return datetime.fromtimestamp(max(times), timezone.utc) if times else None
