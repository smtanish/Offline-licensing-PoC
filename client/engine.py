"""Stand-in for real processing. It only works on decrypted service data, chunk by chunk.

It also carries two spread-out, delayed checks:
  * a second opinion on the license (client/consistency.py) on every call;
  * a code-integrity spot check on the first call and every few calls after, in signed or
    compiled builds.
If either fails although the main guard passed, the guard was bypassed: the result is quietly
degraded (no matches) and a `tamper_suspected` event is logged, instead of an obvious error.
"""
from client.assets import ServiceData
from client.consistency import confirm
from client.integrity import verify_integrity
from common.license_format import LicenseError

SPOT_CHECK_EVERY = 3
_calls = 0


def _is_compiled() -> bool:
    return not __file__.endswith(".py")


def _second_opinion(guard, feature: str) -> str | None:
    global _calls
    _calls += 1
    reason = confirm(guard, feature)
    if reason is None and _calls % SPOT_CHECK_EVERY == 1 and (guard.verify_code or _is_compiled()):
        try:
            from client.guard import load_trusted_keys
            verify_integrity(load_trusted_keys())
        except LicenseError as e:
            reason = f"integrity spot check failed: {e}"
    return reason


def analyse(service: ServiceData, text: str, guard=None) -> tuple[dict, str]:
    words = text.lower()
    meta = service.meta()
    matched, total = [], 0
    for chunk in service.records():          # one decrypted chunk in memory at a time
        total += len(chunk)
        matched += [k for k in chunk if k in words]
        del chunk
    result = {"service": service.feature, "engine": meta["engine"], "data_epoch": service.epoch,
              "matched_keywords": matched, "score": round(len(matched) / max(total, 1), 2)}
    if guard is not None:
        reason = _second_opinion(guard, service.feature)
        if reason:
            guard.report_tamper(reason)
            result.update(matched_keywords=[], score=0.0)     # degrade quietly
    report = (f"{meta['engine']} matched {len(result['matched_keywords'])} of {total} "
              "indicators in the submitted text.")
    return result, report
