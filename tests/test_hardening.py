"""Tests for the second round of hardening: periods, watermarks, chunks, deeper checks, audits."""
import json
from datetime import timedelta

import pytest

from client.engine import analyse
from client.guard import LicenseGuard
from common import watermark
from common.license_format import LicenseError
from office.build_client import encrypt_assets
from office.forensics import review_audit, trace_output
from office.keystore import rotate_epoch


def installed(env, **kw):
    g = env.guard()
    g.install(env.issue(g, **kw))
    return g


# ---- short licenses ------------------------------------------------------------------------------
def test_long_licenses_need_explicit_override(env):
    g = env.guard()
    with pytest.raises(ValueError, match="exceeds the 92-day policy"):
        env.issue(g, days=365)
    env.issue(g, days=365, allow_long=True)


# ---- new keys every period -----------------------------------------------------------------------
def test_old_license_cannot_open_next_periods_data(env):
    g = installed(env, features=("ocr",))
    assert g.require("ocr").epoch == "E1"
    rotate_epoch(env.office, b"test-passphrase")            # office starts period E2
    (env.tmp / "src").mkdir()
    (env.tmp / "src" / "ocr.json").write_text(json.dumps(
        {"engine": "OCR text analyser v2", "keywords": ["passport", "visa", "invoice"]}))
    for f in ("gis", "export"):
        (env.tmp / "src" / f"{f}.json").write_text(json.dumps({"engine": f, "keywords": ["x"]}))
    encrypt_assets(env.office, src_dir=env.tmp / "src", out_dir=env.assets)   # update shipped
    with pytest.raises(LicenseError, match="from period E2, but this license covers period E1"):
        g.require("ocr")
    env.now += timedelta(days=1)
    g.install(env.issue(g, features=("ocr",), name="renewal.lic"))           # renewal for E2
    result, _ = analyse(g.require("ocr"), "visa application", g)
    assert result["engine"] == "OCR text analyser v2" and result["matched_keywords"] == ["visa"]


# ---- chunked service data ------------------------------------------------------------------------
def test_reordered_or_truncated_chunks_are_rejected(env):
    g = installed(env, features=("ocr",))
    path = env.assets / "ocr.enc"
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[1], lines[3], lines[2]]) + "\n")
    with pytest.raises(LicenseError, match="cannot be decrypted"):
        list(g.require("ocr").records())
    path.write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(LicenseError, match="truncated"):
        g.require("ocr")


def test_records_are_decrypted_one_chunk_at_a_time(env):
    g = installed(env, features=("ocr",))
    service = g.require("ocr")
    chunks = service.records()
    assert len(next(chunks)) == 2          # only the first chunk exists in memory so far
    assert service.total == 3              # metadata + 2 chunks of keywords


# ---- watermarking ----------------------------------------------------------------------------------
def test_outputs_are_traceable_and_tamper_evident(env):
    g = installed(env, features=("ocr",))
    result, report = analyse(g.require("ocr"), "passport", g)
    stamped = watermark.stamp(result, report, g.license.license_id, g.watermark_key())
    text = json.dumps(stamped, ensure_ascii=False)
    lines = trace_output(env.office, env.registry, text)
    assert "VALID" in lines[1] and "Demo Corp" in lines[0]
    stamped["score"] = 1.0                                    # someone edits the result
    assert "INVALID" in trace_output(env.office, env.registry, json.dumps(stamped))[1]
    pasted = "Copied into another report: " + stamped["report"]
    assert "Demo Corp" in trace_output(env.office, env.registry, pasted)[0]


# ---- spread and delayed checks ------------------------------------------------------------------
def test_bypassed_guard_gets_degraded_results_and_is_logged(env, monkeypatch):
    g = installed(env, features=("ocr",), days=30)
    env.now += timedelta(days=60)                             # far past expiry and grace
    monkeypatch.setattr(LicenseGuard, "_evaluate", lambda self, lic, prior, seq: self.now_fn())
    result, _ = analyse(g.require("ocr"), "passport and invoice", g)   # patched gate lets it in
    assert result["matched_keywords"] == [] and result["score"] == 0.0
    events = [json.loads(l)["event"] for l in g.paths.audit.read_text().splitlines()]
    assert "tamper_suspected" in events


# ---- audit reports ---------------------------------------------------------------------------------
def _entry(ts, event, prev, mac, detail="x"):
    return {"ts": ts, "event": event, "detail": detail, "prev": prev, "mac": mac}


def test_audit_review_flags_rollback_and_resets(env):
    first = {"license_id": "LIC-1", "machine": "m1", "head": "b", "entries": [
        _entry("2026-12-01T10:00:00+00:00", "installed", "genesis", "a"),
        _entry("2026-12-02T10:00:00+00:00", "service", "a", "b")]}
    assert review_audit(env.registry, first) == []
    second = {"license_id": "LIC-2", "machine": "m1", "head": "y", "entries": [
        _entry("2026-12-20T10:00:00+00:00", "installed", "genesis", "x"),
        _entry("2026-11-01T10:00:00+00:00", "blocked", "x", "y", "clock moved back")]}
    findings = " | ".join(review_audit(env.registry, second))
    assert "clock went backwards" in findings
    assert "does not continue from the last reviewed report" in findings
    assert "1 blocked attempt" in findings
