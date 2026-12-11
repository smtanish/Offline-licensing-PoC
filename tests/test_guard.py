import json
from datetime import timedelta

import pytest

from client.engine import analyse
from client.fileprotect import make_writable
from client import machine_key
from client.assets import ServiceData
from common.crypto_utils import b64d, b64e, open_sealed
from common.license_format import LicenseError, verify_license
from tests.conftest import MACHINE_B


def installed(env, **kw):
    g = env.guard()
    g.install(env.issue(g, **kw))
    return g


# ---- normal use --------------------------------------------------------------------------------
def test_install_check_and_run_licensed_service(env):
    g = installed(env, features=("ocr", "export"))
    st = g.check()
    assert st.state == "active" and st.license.features == ["export", "ocr"]
    result, report = analyse(g.require("ocr"), "copy of passport and invoice", g)
    assert result["engine"] == "OCR text analyser v1"
    assert result["matched_keywords"] == ["passport", "invoice"]


def test_unlicensed_service_is_blocked(env):
    g = installed(env, features=("ocr",))
    with pytest.raises(LicenseError, match="not included"):
        g.require("gis")


# ---- forged or edited licenses -----------------------------------------------------------------
def test_edited_license_fails_signature(env):
    g = env.guard()
    path = env.issue(g)
    prefix, payload, sig = path.read_text().split(".")
    data = json.loads(b64d(payload))
    data["features"].append("gis")
    data["expires_at"] = "2099-01-01T00:00:00Z"
    path.write_text(".".join([prefix, b64e(json.dumps(data).encode()), sig]))
    with pytest.raises(LicenseError, match="signature invalid"):
        g.install(path)


def test_license_from_another_key_is_rejected(env):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    g = env.guard()
    token = env.issue(g).read_text()
    lic = verify_license(token, env.public_keys)
    from common.license_format import sign_license
    forged = sign_license(lic, Ed25519PrivateKey.generate())
    with pytest.raises(LicenseError, match="signature invalid"):
        verify_license(forged, env.public_keys)


# ---- machine binding -----------------------------------------------------------------------------
def test_license_copied_to_another_machine_is_rejected(env):
    g = installed(env)
    env.machine = dict(MACHINE_B)
    with pytest.raises(LicenseError, match="different machine"):
        g.check()


def test_one_changed_identifier_is_tolerated(env):
    g = installed(env)
    env.machine["mac"] = "0c0000000003"            # network card replaced
    assert g.check().state == "active"


def test_two_changed_identifiers_are_not(env):
    g = installed(env)
    env.machine["mac"], env.machine["hostname"] = "0c0000000003", "renamed"
    with pytest.raises(LicenseError, match="identifiers match"):
        g.check()


def test_machine_key_file_is_useless_on_another_machine(env):
    g = installed(env)
    with pytest.raises(LicenseError, match="different machine"):
        machine_key.load(g.paths, "machine-b")


# ---- patched code cannot unlock what the license does not contain -------------------------------
def test_patched_client_still_cannot_decrypt_unlicensed_service(env):
    g = installed(env, features=("ocr",))
    g.check()
    g.license.features.append("gis")                   # attacker skips the feature check
    with pytest.raises(LicenseError, match="no key for service 'gis'"):
        g.open_service("gis")
    # Even with the OCR key in hand, the GIS data stays encrypted.
    mkey = machine_key.load(g.paths, env.machine["product_uuid"])
    ocr_key = open_sealed(mkey, g.license.asset_keys["ocr"], f"{g.license.license_id}|ocr".encode())
    with pytest.raises(LicenseError, match="cannot be decrypted"):
        ServiceData("gis", g.license.data_epoch, env.assets / "gis.enc", ocr_key).meta()


# ---- clock tampering -----------------------------------------------------------------------------
def test_clock_moved_back_is_detected(env):
    g = installed(env)
    env.now += timedelta(days=100)
    g.check()
    env.now -= timedelta(days=60)
    with pytest.raises(LicenseError, match="clock moved backwards"):
        g.check()


def test_clock_before_issue_date_is_detected(env):
    g = env.guard()
    path = env.issue(g)
    env.now -= timedelta(days=30)
    with pytest.raises(LicenseError, match="earlier than the license issue date"):
        g.install(path)


# ---- lifecycle -------------------------------------------------------------------------------------
def test_grace_period_then_expiry(env):
    g = installed(env, days=30, grace=10)
    env.now += timedelta(days=35)
    assert g.check().state == "grace"
    env.now += timedelta(days=10)
    with pytest.raises(LicenseError, match="expired"):
        g.check()


def test_renewal_replaces_license_but_older_cannot_return(env):
    g = env.guard()
    old = env.issue(g, days=30, name="old.lic")
    new = env.issue(g, days=90, name="new.lic")
    g.install(new)
    with pytest.raises(LicenseError, match="older license"):
        g.install(old)
    assert g.check().license.seq == 2


# ---- immutable license file -------------------------------------------------------------------------
def test_installed_license_is_read_only(env):
    g = installed(env)
    import os
    assert not (os.stat(g.paths.license).st_mode & 0o222)


def test_license_swapped_without_install_is_detected(env):
    g = installed(env, features=("ocr",))
    other = env.issue(g, features=("ocr", "gis"), name="other.lic").read_text()
    make_writable(g.paths.license)
    g.paths.license.write_text(other)
    with pytest.raises(LicenseError, match="replaced outside the install command"):
        g.check()


def test_license_made_writable_is_detected(env):
    g = installed(env)
    make_writable(g.paths.license)
    with pytest.raises(LicenseError, match="no longer read-only"):
        g.check()


# ---- local state tampering ---------------------------------------------------------------------------
def test_deleted_state_is_detected(env):
    g = installed(env)
    g.paths.state.unlink()
    with pytest.raises(LicenseError, match="state is missing"):
        g.check()


def test_deleted_backup_is_detected(env):
    g = installed(env)
    g.paths.backup.unlink()
    with pytest.raises(LicenseError, match="backup license state is missing"):
        g.check()


def test_hand_edited_state_is_detected(env):
    g = installed(env)
    env.now += timedelta(days=100)
    g.check()
    wrapper = json.loads(g.paths.state.read_text())
    body = json.loads(wrapper["body"])
    body["last_seen"] = "2026-01-01T00:00:00+00:00"         # try to hide the clock history
    wrapper["body"] = json.dumps(body, sort_keys=True)
    g.paths.state.write_text(json.dumps(wrapper))
    with pytest.raises(LicenseError, match="edited by hand"):
        g.check()


def test_edited_audit_log_is_detected(env):
    g = installed(env)
    g.require("ocr")
    lines = g.paths.audit.read_text().splitlines()
    entry = json.loads(lines[0])
    entry["detail"] = "nothing happened"
    lines[0] = json.dumps(entry)
    g.paths.audit.write_text("\n".join(lines) + "\n")
    with pytest.raises(LicenseError, match="audit log was edited"):
        g.check()


def test_truncated_audit_log_is_detected(env):
    g = installed(env)
    g.require("ocr")
    lines = g.paths.audit.read_text().splitlines()
    g.paths.audit.write_text(lines[0] + "\n")              # drop the latest entries
    with pytest.raises(LicenseError, match="truncated"):
        g.check()


def test_blocked_attempts_are_logged(env):
    g = installed(env, features=("ocr",))
    with pytest.raises(LicenseError):
        g.require("gis")
    events = [json.loads(l)["event"] for l in g.paths.audit.read_text().splitlines()]
    assert events[-1] == "blocked"


def test_restoring_state_after_a_blocked_attempt_recovers(env):
    """Regression: a blocked attempt must not permanently break an honest restore."""
    g = installed(env)
    saved = g.paths.state.read_bytes()
    g.paths.state.unlink()
    with pytest.raises(LicenseError, match="state is missing"):
        g.check()
    g.paths.state.write_bytes(saved)
    assert g.check().state == "active"
