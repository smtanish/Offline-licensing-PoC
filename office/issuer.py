"""Turn an activation request into a signed, machine-bound, short-lived license."""
import secrets
from datetime import datetime, timedelta, timezone

from common.constants import DEFAULT_GRACE_DAYS, DEFAULT_LICENSE_DAYS, MAX_LICENSE_DAYS, PRODUCT
from common.crypto_utils import b64d, hkdf, seal_to_public_key
from common.license_format import ActivationRequest, License, MachineBinding, sign_license
from office.keystore import Office
from office.registry import Registry


def watermark_key_for(office: Office, license_id: str) -> bytes:
    """Each license gets its own output-stamping key; the office can always re-derive it."""
    return hkdf(office.watermark_master, salt=license_id.encode(), info=b"innefu-watermark-v1")


def issue_license(office: Office, registry: Registry, request: ActivationRequest, customer: str,
                  features: list[str], days: int = DEFAULT_LICENSE_DAYS,
                  grace_days: int = DEFAULT_GRACE_DAYS, threshold: int | None = None,
                  now: datetime | None = None, allow_long: bool = False) -> tuple[License, str]:
    if request.product != PRODUCT:
        raise ValueError(f"request is for product {request.product!r}, not {PRODUCT!r}")
    unknown = sorted(set(features) - set(office.content_keys))
    if unknown:
        raise ValueError(f"unknown feature(s) {unknown}; office knows {office.features}")
    if request.anchor not in request.components:
        raise ValueError("request is missing its anchor identifier")
    if days > MAX_LICENSE_DAYS and not allow_long:
        raise ValueError(f"{days} days exceeds the {MAX_LICENSE_DAYS}-day policy; "
                         "short licenses limit what a bypass can gain (use --allow-long to override)")

    now = now or datetime.now(timezone.utc)
    license_id = f"LIC-{now:%Y%m%d}-{secrets.token_hex(3).upper()}"
    n = len(request.components)
    machine_pub = b64d(request.machine_public_key)
    # Each service's key for the CURRENT data period is sealed to this machine's key.
    asset_keys = {f: seal_to_public_key(machine_pub, office.content_keys[f],
                                        context=f"{license_id}|{f}".encode())
                  for f in sorted(set(features))}
    watermark = seal_to_public_key(machine_pub, watermark_key_for(office, license_id),
                                   context=f"{license_id}|watermark".encode())
    lic = License(
        license_id=license_id,
        seq=registry.next_seq(request.components[request.anchor]),
        customer=customer, product=PRODUCT, features=sorted(set(features)),
        issued_at=now, not_before=now, expires_at=now + timedelta(days=days),
        grace_days=grace_days, kid=office.kid,
        binding=MachineBinding(anchor=request.anchor, components=request.components,
                               threshold=threshold or max(1, n - 1),
                               machine_public_key=request.machine_public_key),
        data_epoch=office.epoch, asset_keys=asset_keys, watermark_key=watermark)
    token = sign_license(lic, office.signing_key)
    registry.record(lic, token, request.request_id)
    return lic, token
