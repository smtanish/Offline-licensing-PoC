"""Decorator to protect any Python function with the license.

    @licensed("ocr")
    def read_document(text, service=None): ...    # `service` = the decrypted-on-demand data
"""
import functools

from client.guard import LicenseGuard

_guard: LicenseGuard | None = None


def get_guard() -> LicenseGuard:
    global _guard
    if _guard is None:
        _guard = LicenseGuard(verify_code=True)
    return _guard


def licensed(feature: str):
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            service = get_guard().require(feature)       # raises LicenseError if not allowed
            return fn(*args, service=service, **kwargs)
        return wrapper
    return decorator
