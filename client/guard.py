"""The license guard: every offline check, in one place.

Order of checks (any failure blocks the service):
  0. code integrity     the client code matches the office-signed manifest (optional flag)
  1. signature          the license was issued by the office and not edited
  2. product            it is for this product
  3. machine binding    the anchor identifier matches, and enough identifiers match in total
  4. install record     the file on disk is the one installed, still read-only
  5. local state        state, backup copy and audit log are intact
  6. clock              not earlier than the issue date or than the latest time seen before
  7. sequence           not older than a license already installed here
  8. expiry             within the validity period (or the grace period)
  9. service            the service is licensed AND its data, for the license's data period,
                        can be decrypted with the key sealed inside the license
Deeper inside the service code, client/engine.py runs a second, independent check.
"""
import platform
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client import machine_key
from client.assets import ServiceData
from client.fileprotect import has_immutable_attr, is_writable_mode, make_readonly, make_writable
from client.fingerprint import choose_anchor, component_hashes, raw_components
from client.integrity import verify_integrity
from client.paths import ClientPaths, default_paths
from client.state import StateStore
from common.constants import PRODUCT
from common.crypto_utils import DecryptionError, b64e, open_sealed, sha256_hex, x25519_public_raw
from common.license_format import ActivationRequest, License, LicenseError, verify_license

CLOCK_TOLERANCE = timedelta(minutes=10)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def load_trusted_keys() -> dict[str, Ed25519PublicKey]:
    try:
        from client.trusted_keys import OFFICE_PUBLIC_KEYS
    except ImportError:
        raise LicenseError("this client has no trusted office key: run `python -m office.cli init`")
    return {kid: Ed25519PublicKey.from_public_bytes(bytes.fromhex(h))
            for kid, h in OFFICE_PUBLIC_KEYS.items()}


@dataclass
class Status:
    license: License
    state: str                    # "active" or "grace"
    days_left: int
    immutable_attr: bool | None   # Linux immutable flag on the license file (None = n/a)


class LicenseGuard:
    def __init__(self, paths: ClientPaths | None = None,
                 public_keys: dict[str, Ed25519PublicKey] | None = None,
                 raw_components_fn: Callable[[], dict[str, str]] = raw_components,
                 now_fn: Callable[[], datetime] = utcnow,
                 verify_code: bool = False, product: str = PRODUCT):
        self.paths = paths or default_paths()
        self._keys = public_keys
        self.raw_fn, self.now_fn = raw_components_fn, now_fn
        self.verify_code, self.product = verify_code, product
        self.license: License | None = None
        self._anchor_raw: str | None = None
        self._store: StateStore | None = None
        self._lock = threading.RLock()

    @property
    def keys(self) -> dict[str, Ed25519PublicKey]:
        if self._keys is None:
            self._keys = load_trusted_keys()
        return self._keys

    # ---- activation ---------------------------------------------------------------------------
    def create_request(self) -> ActivationRequest:
        raw = self.raw_fn()
        anchor = choose_anchor(raw)
        key = machine_key.create_or_load(self.paths, raw[anchor])
        return ActivationRequest(
            request_id=uuid.uuid4().hex, product=self.product, created_at=self.now_fn(),
            hostname_hint=platform.node(), anchor=anchor, components=component_hashes(raw),
            machine_public_key=b64e(x25519_public_raw(key)))

    # ---- internals ----------------------------------------------------------------------------
    def _open(self, token: str):
        lic = verify_license(token, self.keys)                                   # 1
        if lic.product != self.product:                                          # 2
            raise LicenseError(f"license is for product {lic.product!r}")
        raw = self.raw_fn()
        b, hashes = lic.binding, component_hashes(raw)                           # 3
        anchor_raw = raw.get(b.anchor)
        if anchor_raw is None:
            raise LicenseError(f"machine identifier '{b.anchor}' is unavailable here; "
                               "run as the same user (e.g. root) that created the request")
        if hashes.get(b.anchor) != b.components.get(b.anchor):
            raise LicenseError("license belongs to a different machine (primary identifier differs)")
        matched = sum(hashes.get(k) == v for k, v in b.components.items())
        if matched < b.threshold:
            raise LicenseError(f"license belongs to a different machine ({matched} of "
                               f"{len(b.components)} identifiers match, {b.threshold} needed)")
        return lic, raw, anchor_raw, StateStore(self.paths, anchor_raw)

    def _prior(self, store: StateStore, state: dict | None, backup: dict | None):
        times, seqs = [], [0]
        for d in (state, backup):
            if d:
                times.append(datetime.fromisoformat(d["last_seen"]))
                seqs.append(d["max_seq"])
        audit_ts, _, seen = store.audit_verify()                                 # 5
        for d in (state, backup):     # the log may grow, but the entry we recorded must still exist
            if d and d.get("audit_head") and d["audit_head"] not in seen:
                raise LicenseError("audit log was truncated, replaced or deleted")
        for t in (audit_ts, store.newest_file_time()):
            if t:
                times.append(t)
        return (max(times) if times else None), max(seqs)

    def _evaluate(self, lic: License, prior_time, max_seq: int) -> datetime:
        now = self.now_fn()                                                      # 6
        if now < lic.not_before - CLOCK_TOLERANCE:
            raise LicenseError("system clock is earlier than the license issue date: "
                               "the clock was moved back")
        if prior_time and now < prior_time - CLOCK_TOLERANCE:
            raise LicenseError(f"system clock moved backwards (this machine already ran at "
                               f"{prior_time:%Y-%m-%d %H:%M} UTC)")
        if lic.seq < max_seq:                                                    # 7
            raise LicenseError(f"an older license (seq {lic.seq}) cannot replace the "
                               f"installed one (seq {max_seq})")
        if now > lic.expires_at + timedelta(days=lic.grace_days):                # 8
            raise LicenseError(f"license expired on {lic.expires_at:%d %b %Y} and the "
                               f"{lic.grace_days}-day grace period is over")
        return now

    def _blocked(self, store: StateStore | None, reason: str) -> None:
        if store is None:
            return
        try:
            store.audit_append("blocked", reason, now=self.now_fn())
        except LicenseError:
            pass                                    # the log itself is damaged; nothing to add

    def _status(self, lic: License, now: datetime) -> Status:
        return Status(license=lic, state="grace" if now > lic.expires_at else "active",
                      days_left=(lic.expires_at - now).days,
                      immutable_attr=has_immutable_attr(self.paths.license))

    # ---- install --------------------------------------------------------------------------------
    def install(self, src: Path) -> Status:
        with self._lock:
            token = src.read_text().strip()
            lic, _, anchor_raw, store = self._open(token)
            try:
                state, backup = store.load_state(), store.load_backup()
                if state is None and backup is None and store.audit_has("installed"):
                    raise LicenseError("license state was deleted on this machine; "
                                       "contact the office")
                prior, max_seq = self._prior(store, state, backup)
                now = self._evaluate(lic, prior, max_seq)
                mkey = machine_key.load(self.paths, anchor_raw)
                for feature, sealed in lic.asset_keys.items():   # proves it was made for this key
                    open_sealed(mkey, sealed, f"{lic.license_id}|{feature}".encode())
                open_sealed(mkey, lic.watermark_key, f"{lic.license_id}|watermark".encode())
            except DecryptionError:
                reason = "license was issued for a different activation request on this machine"
                self._blocked(store, reason)
                raise LicenseError(reason)
            except LicenseError as e:
                self._blocked(store, str(e))
                raise

            self.paths.home.mkdir(parents=True, exist_ok=True)
            if self.paths.license.exists():
                make_writable(self.paths.license)
            self.paths.license.write_text(token + "\n")
            make_readonly(self.paths.license)
            store.save({"last_seen": max(now, prior or now).isoformat(),
                        "max_seq": max(max_seq, lic.seq),
                        "installed_sha256": sha256_hex(token.encode()),
                        "license_id": lic.license_id})
            store.audit_append("installed", f"{lic.license_id} seq {lic.seq}", now=now)
            self.license, self._anchor_raw, self._store = lic, anchor_raw, store
            return self._status(lic, now)

    # ---- check ----------------------------------------------------------------------------------
    def check(self) -> Status:
        with self._lock:
            if self.verify_code:
                verify_integrity(self.keys)                                      # 0
            if not self.paths.license.exists():
                raise LicenseError("no license installed (run: python -m client.cli install <file>)")
            token = self.paths.license.read_text().strip()
            lic, _, anchor_raw, store = self._open(token)
            try:
                state, backup = store.load_state(), store.load_backup()          # 4, 5
                if state is None:
                    raise LicenseError("license state is missing: it was deleted, or the license "
                                       "was copied in without the install command")
                if backup is None:
                    raise LicenseError("backup license state is missing (deleted?)")
                if sha256_hex(token.encode()) != state["installed_sha256"]:
                    raise LicenseError("license file was replaced outside the install command")
                if is_writable_mode(self.paths.license):
                    raise LicenseError("license file is no longer read-only: its protection "
                                       "was removed")
                prior, max_seq = self._prior(store, state, backup)
                now = self._evaluate(lic, prior, max_seq)
            except LicenseError as e:
                self._blocked(store, str(e))
                raise
            store.save(dict(state, last_seen=max(now, prior or now).isoformat(),
                            max_seq=max(max_seq, lic.seq)))
            self.license, self._anchor_raw, self._store = lic, anchor_raw, store
            return self._status(lic, now)

    # ---- services -------------------------------------------------------------------------------
    def _open_key(self, sealed: dict, label: str) -> bytes:
        lic = self.license
        if lic is None or self._anchor_raw is None:
            raise LicenseError("call check() first")
        try:
            mkey = machine_key.load(self.paths, self._anchor_raw)
            return open_sealed(mkey, sealed, f"{lic.license_id}|{label}".encode())
        except DecryptionError:
            raise LicenseError(f"the {label} key in this license cannot be opened on this machine")

    def open_service(self, feature: str) -> ServiceData:
        """Service data for this license's period. Works only if the license holds its sealed key."""
        if self.license is None:
            raise LicenseError("call check() first")
        sealed = self.license.asset_keys.get(feature)
        if sealed is None:
            raise LicenseError(f"no key for service '{feature}' in this license")
        return ServiceData(feature, self.license.data_epoch,
                           self.paths.assets_dir / f"{feature}.enc", self._open_key(sealed, feature))

    def watermark_key(self) -> bytes:
        if self.license is None:
            raise LicenseError("call check() first")
        return self._open_key(self.license.watermark_key, "watermark")

    def report_tamper(self, reason: str) -> None:
        """Called by the deeper checks when the main gate passed but should not have."""
        self._blocked_event("tamper_suspected", reason)

    def _blocked_event(self, event: str, reason: str) -> None:
        if self._store is None:
            return
        try:
            self._store.audit_append(event, reason, now=self.now_fn())
        except LicenseError:
            pass

    def require(self, feature: str) -> ServiceData:
        """Gate for a service: full license check, feature check, then open its data."""
        with self._lock:
            status = self.check()                                                # 0-8
            if feature not in status.license.features:                          # 9
                reason = f"service '{feature}' is not included in this license"
                self._blocked(self._store, reason)
                raise LicenseError(reason)
            data = self.open_service(feature)
            self._store.audit_append("service", feature, now=self.now_fn())
            return data
