"""Office-side checks on material that comes back from customers.

* trace_output: who produced a result file or a pasted report, and was it altered?
* review_audit: is a customer's audit report consistent, continuous and free of red flags?
"""
import json
from datetime import datetime, timedelta, timezone

from common import watermark
from office.issuer import watermark_key_for
from office.keystore import Office
from office.registry import Registry

CLOCK_TOLERANCE = timedelta(minutes=10)


def trace_output(office: Office, registry: Registry, text: str) -> list[str]:
    lines: list[str] = []
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    if isinstance(body, dict) and "output_mac" in body:
        lid = body.get("license_tag", "")
        rec = registry.find(lid)
        genuine = watermark.verify(body, watermark_key_for(office, lid))
        who = f"{rec.customer} (seq {rec.seq})" if rec else "UNKNOWN license"
        lines.append(f"Visible stamp: license {lid} -> {who}")
        lines.append("Output MAC: VALID, produced by that license and unaltered" if genuine
                     else "Output MAC: INVALID, the result was edited or the stamp was forged")
        text = body.get("report", "")
    for lid in watermark.reveal(text):
        rec = registry.find(lid)
        lines.append(f"Hidden mark in text: license {lid} -> "
                     f"{rec.customer if rec else 'UNKNOWN license'}")
    return lines or ["No watermark found."]


def review_audit(registry: Registry, report: dict, now: datetime | None = None) -> list[str]:
    """Returns findings; an empty list means nothing suspicious."""
    findings: list[str] = []
    entries = report.get("entries", [])
    prev, last_ts = "genesis", None
    for i, e in enumerate(entries):
        if e.get("prev") != prev:
            findings.append(f"chain broken at entry {i}: entries were removed or reordered")
        ts = datetime.fromisoformat(e["ts"])
        if last_ts and ts < last_ts - CLOCK_TOLERANCE:
            findings.append(f"clock went backwards at entry {i} ({e['ts'][:19]}): rollback attempt")
        last_ts = ts if last_ts is None else max(last_ts, ts)
        prev = e.get("mac", "")
    if report.get("head") != prev:
        findings.append("report head does not match its last entry")
    blocked = [e for e in entries if e.get("event") == "blocked"]
    tamper = [e for e in entries if e.get("event") == "tamper_suspected"]
    if blocked:
        findings.append(f"{len(blocked)} blocked attempt(s), e.g. '{blocked[0]['detail']}'")
    if tamper:
        findings.append(f"{len(tamper)} tamper-suspected event(s): checks were bypassed in code")
    machine = report.get("machine", "")
    earlier = registry.last_review_head(machine)
    macs = {e.get("mac") for e in entries}
    if earlier and earlier not in macs:
        findings.append("log does not continue from the last reviewed report: it was reset or "
                        "replaced since the previous renewal")
    registry.record_review(report.get("license_id", "?"), machine, prev, len(entries), findings,
                           now or datetime.now(timezone.utc))
    return findings
