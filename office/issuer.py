"""Turn an activation request into a signed, machine-bound license key."""
import secrets
from datetime import datetime, timedelta, timezone

from common.constants import PRODUCT
from common.crypto_utils import b64d, seal_to_public_key
from common.license_format import ActivationRequest, License, MachineBinding, sign_license
from office.keystore import Office
from office.registry import Registry


def issue_license(office: Office, registry: Registry, request: ActivationRequest, customer: str,
                  features: list[str], days: int, grace_days: int = 15,
                  threshold: int | None = None, now: datetime | None = None) -> tuple[License, str]:
    if request.product != PRODUCT:
        raise ValueError(f"request is for product {request.product!r}, not {PRODUCT!r}")
    unknown = sorted(set(features) - set(office.content_keys))
    if unknown:
        raise ValueError(f"unknown feature(s) {unknown}; office knows {office.features}")
    if request.anchor not in request.components:
        raise ValueError("request is missing its anchor identifier")

    now = now or datetime.now(timezone.utc)
    license_id = f"LIC-{now:%Y%m%d}-{secrets.token_hex(3).upper()}"
    n = len(request.components)
    machine_pub = b64d(request.machine_public_key)
    # Each service's content key is sealed to this machine's key: only this machine can open it.
    asset_keys = {f: seal_to_public_key(machine_pub, office.content_keys[f],
                                        context=f"{license_id}|{f}".encode())
                  for f in sorted(set(features))}
    lic = License(
        license_id=license_id,
        seq=registry.next_seq(request.components[request.anchor]),
        customer=customer, product=PRODUCT, features=sorted(set(features)),
        issued_at=now, not_before=now, expires_at=now + timedelta(days=days),
        grace_days=grace_days, kid=office.kid,
        binding=MachineBinding(anchor=request.anchor, components=request.components,
                               threshold=threshold or max(1, n - 1),
                               machine_public_key=request.machine_public_key),
        asset_keys=asset_keys)
    token = sign_license(lic, office.signing_key)
    registry.record(lic, token, request.request_id)
    return lic, token
