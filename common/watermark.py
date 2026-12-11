"""Output watermarking: every service result carries the license that produced it.

Two marks:
  * visible: `license_tag` + `output_mac` (HMAC with a per-license key only the office can
    re-derive), so the office can prove which license produced a result and that it is unaltered;
  * hidden: the license ID encoded in zero-width characters inside the report text, which survives
    copy-and-paste into other documents.
"""
import hashlib
import hmac
import json

ZERO, ONE, MARK = "​", "‌", "⁠"     # zero-width space / non-joiner / word joiner


def hide(tag: str) -> str:
    bits = "".join(f"{b:08b}" for b in tag.encode())
    return MARK + "".join(ONE if c == "1" else ZERO for c in bits) + MARK


def reveal(text: str) -> list[str]:
    """All hidden tags found in a piece of text."""
    found, parts = [], text.split(MARK)
    for segment in parts[1::2]:
        bits = "".join("1" if ch == ONE else "0" for ch in segment if ch in (ZERO, ONE))
        if bits and len(bits) % 8 == 0:
            try:
                found.append(bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)).decode())
            except UnicodeDecodeError:
                pass
    return found


def _mac(key: bytes, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False).encode()
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def stamp(result: dict, report: str, license_id: str, key: bytes) -> dict:
    first, _, rest = report.partition(" ")
    body = dict(result, license_tag=license_id, report=f"{first} {hide(license_id)}{rest}")
    body["output_mac"] = _mac(key, body)
    return body


def verify(body: dict, key: bytes) -> bool:
    claimed = body.get("output_mac", "")
    unsigned = {k: v for k, v in body.items() if k != "output_mac"}
    return hmac.compare_digest(claimed, _mac(key, unsigned))
