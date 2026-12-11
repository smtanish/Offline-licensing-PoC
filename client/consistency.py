"""An independent second opinion on the license, called from deep inside the service code.

It re-reads and re-verifies the license by a separate code path. If the main guard has been
patched to wave everything through, this check still notices, and the service quietly degrades
instead of failing at one obvious place. See client/engine.py.
"""
from datetime import timedelta

from common.license_format import LicenseError, verify_license


def confirm(guard, feature: str) -> str | None:
    """None if all is well, otherwise the reason (never raises)."""
    try:
        token = guard.paths.license.read_text()
        lic = verify_license(token, guard.keys)
        now = guard.now_fn()
        if lic.product != guard.product:
            return "product mismatch"
        if feature not in lic.features:
            return f"'{feature}' not licensed"
        if now < lic.not_before - timedelta(minutes=10):
            return "clock earlier than issue date"
        if now > lic.expires_at + timedelta(days=lic.grace_days):
            return "license expired"
    except (OSError, LicenseError) as e:
        return f"license unreadable: {e}"
    return None
