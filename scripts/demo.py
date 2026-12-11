"""One-command demonstration: issue a license, run services, then try 15 attacks and 2 office checks.

    python scripts/demo.py          (add --keep to keep the demo folder afterwards)

Works on Windows, Linux and macOS. It copies the project into a temporary folder so your
working copy is not touched, and never needs a network connection.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS: list[tuple[str, bool]] = []


def banner(text: str) -> None:
    print("\n" + "=" * 78 + f"\n{text}\n" + "=" * 78)


class Demo:
    def __init__(self, base: Path):
        self.base = base
        self.proj = base / "project"
        shutil.copytree(ROOT, self.proj, ignore=shutil.ignore_patterns(
            "office_data", "__pycache__", ".pytest_cache", ".git", "*.enc", "manifest.*",
            "trusted_keys.py", "*.lic", "activation_request.json", ".venv", "venv", "dist", "outputs",
            "*.so", "*.pyd"))
        self.env = dict(os.environ, INNEFU_OFFICE_PASSPHRASE="demo-passphrase",
                        INNEFU_OFFICE_HOME=str(base / "office_data"),
                        INNEFU_LICENSE_HOME=str(base / "client_license"),
                        INNEFU_LICENSE_BACKUP=str(base / "client_backup"),
                        PYTHONIOENCODING="utf-8")
        self.home = base / "client_license"

    def run(self, *args: str, show: bool = True) -> subprocess.CompletedProcess:
        r = subprocess.run([sys.executable, "-m", *args], cwd=self.proj, env=self.env,
                           capture_output=True, text=True)
        if show:
            print(f"$ python -m {' '.join(args)}")
            out = (r.stdout + r.stderr).strip()
            print(textwrap.indent(out, "  ") if out else "  (no output)")
        return r

    def py(self, code: str) -> subprocess.CompletedProcess:
        """Run a Python snippet inside the demo project (used to simulate attacks)."""
        r = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=self.proj,
                           env=self.env, capture_output=True, text=True)
        out = (r.stdout + r.stderr).strip().splitlines()
        print(textwrap.indent("\n".join(out[-2:]) if out else "(no output)", "  "))
        return r

    def expect_blocked(self, name: str, r: subprocess.CompletedProcess, words: str) -> None:
        text = r.stdout + r.stderr
        ok = r.returncode != 0 and words in text
        RESULTS.append((name, ok))
        print(f"  -> {'[PASS] blocked as expected' if ok else '[FAIL] was NOT blocked'}")

    def unlock_file(self, path: Path) -> None:
        sys.path.insert(0, str(self.proj))
        from client.fileprotect import make_writable
        make_writable(path)

    def lock_file(self, path: Path) -> None:
        from client.fileprotect import make_readonly
        make_readonly(path)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep the demo folder afterwards")
    keep = ap.parse_args().keep
    base = Path(tempfile.mkdtemp(prefix="innefu-license-demo-"))
    d = Demo(base)
    lic = d.home / "license.lic"
    try:
        banner("OFFICE: create keys, encrypt service data, sign the client build")
        d.run("office.cli", "init")
        d.run("office.cli", "build-client")

        banner("CLIENT (offline): create an activation request")
        d.run("client.cli", "request")

        banner("OFFICE: issue a license for services ocr + export (90 days, data period E1)")
        d.run("office.cli", "issue", "--request", "activation_request.json", "--customer",
              "Demo Police HQ", "--features", "ocr", "export", "--out", "license.lic")
        d.run("office.cli", "inspect", "license.lic", show=False)
        token = (d.proj / "license.lic").read_text().strip()
        print(f"License key starts: {token[:70]}...")

        banner("CLIENT (offline): install, check, and use licensed services")
        d.run("client.cli", "install", "license.lic")
        d.run("client.cli", "status")
        d.run("client.cli", "run", "ocr", "--text", "Scanned passport and invoice",
              "--out", "outputs/ocr-result.json")
        d.run("client.cli", "run", "export", "--text", "Case summary report",
              "--out", "outputs/export-result.json")
        original = lic.read_bytes()

        banner("ATTACK 1: use a service that was not purchased (gis)")
        d.expect_blocked("unlicensed service", d.run("client.cli", "run", "gis"), "not included")

        banner("ATTACK 2: edit the license key to add 'gis' and extend expiry to 2099")
        prefix, payload, sig = token.split(".")
        sys.path.insert(0, str(d.proj))
        from common.crypto_utils import b64d, b64e
        data = json.loads(b64d(payload))
        data["features"].append("gis")
        data["expires_at"] = "2099-12-31T00:00:00Z"
        (d.proj / "edited.lic").write_text(".".join([prefix, b64e(json.dumps(data).encode()), sig]))
        d.expect_blocked("edited license", d.run("client.cli", "install", "edited.lic"),
                         "signature invalid")

        banner("ATTACK 3: copy the license folder to another machine (cloned VM)")
        r = d.py("""
            from client.guard import LicenseGuard
            fake = {"machine_id": "another-vm", "product_uuid": "another-uuid",
                    "mac": "0a1b2c3d4e5f", "hostname": "clone"}
            try:
                LicenseGuard(raw_components_fn=lambda: fake).check()
            except Exception as e:
                raise SystemExit(f"[BLOCKED] {e}")
            print("ran")""")
        d.expect_blocked("other machine", r, "different machine")

        banner("ATTACK 4: set the system clock back 60 days to stretch the license")
        r = d.py("""
            from datetime import datetime, timedelta, timezone
            from client.guard import LicenseGuard
            past = datetime.now(timezone.utc) - timedelta(days=60)
            try:
                LicenseGuard(now_fn=lambda: past).check()
            except Exception as e:
                raise SystemExit(f"[BLOCKED] {e}")
            print("ran")""")
        d.expect_blocked("clock rollback", r, "clock")

        banner("ATTACK 5: as root, remove read-only/immutable and overwrite the license file")
        d.run("office.cli", "issue", "--request", "activation_request.json", "--customer",
              "Demo Police HQ", "--features", "ocr", "gis", "--days", "30", "--out", "other.lic",
              show=False)
        d.unlock_file(lic)
        lic.write_text((d.proj / "other.lic").read_text())
        print("  (license.lic overwritten directly with a different, genuinely signed license)")
        d.expect_blocked("license swapped", d.run("client.cli", "status"),
                         "replaced outside the install command")
        d.unlock_file(lic); lic.write_bytes(original); d.lock_file(lic)

        for n, (label, path, words) in enumerate([
                ("edit the state file to erase the clock history", d.home / "state.json",
                 "edited by hand"),
                ("delete the state file", d.home / "state.json", "state is missing"),
                ("edit the audit log to hide earlier activity", d.home / "audit.log",
                 "audit log was edited")], start=6):
            banner(f"ATTACK {n}: {label}")
            saved = path.read_bytes()
            if "delete" in label:
                path.unlink()
            elif path.name == "state.json":
                w = json.loads(saved)
                body = json.loads(w["body"]); body["last_seen"] = "2026-01-01T00:00:00+00:00"
                w["body"] = json.dumps(body, sort_keys=True)
                path.write_text(json.dumps(w))
            else:
                lines = saved.decode().splitlines()
                e = json.loads(lines[0]); e["detail"] = "nothing to see here"
                lines[0] = json.dumps(e)
                path.write_text("\n".join(lines) + "\n")
            d.expect_blocked(label, d.run("client.cli", "status"), words)
            path.write_bytes(saved)

        banner("ATTACK 9: patch the client code to skip the 'service not licensed' check")
        guard = d.proj / "client" / "guard.py"
        saved_code = guard.read_bytes()
        guard.write_text(guard.read_text().replace("raise LicenseError(reason)", "pass", 1))
        d.expect_blocked("patched code", d.run("client.cli", "run", "gis"), "was modified")
        guard.write_bytes(saved_code)

        banner("ATTACK 10: patch the code AND skip the integrity check, then decrypt GIS data")
        r = d.py("""
            from client.guard import LicenseGuard
            g = LicenseGuard(verify_code=False)
            g.check()
            g.license.features.append("gis")        # pretend gis is licensed
            try:
                g.open_service("gis")
            except Exception as e:
                raise SystemExit(f"[BLOCKED] {e}")
            print("decrypted gis data")""")
        d.expect_blocked("crypto-locked service data", r, "no key for service 'gis'")

        banner("ATTACK 11: plant an extra Python module next to the client code")
        (d.proj / "client" / "helper.py").write_text("print('injected')\n")
        d.expect_blocked("planted module", d.run("client.cli", "status"), "unexpected code file")
        (d.proj / "client" / "helper.py").unlink()

        banner("ATTACK 12: install an older license again after a renewal")
        d.run("office.cli", "issue", "--request", "activation_request.json", "--customer",
              "Demo Police HQ", "--features", "ocr", "export", "--out", "renewal.lic", show=False)
        d.run("client.cli", "install", "renewal.lic")
        d.expect_blocked("older license", d.run("client.cli", "install", "other.lic"),
                         "older license")

        banner("ATTACK 13: get a 1-year license to stretch any bypass over a long period")
        d.expect_blocked("long license refused", d.run(
            "office.cli", "issue", "--request", "activation_request.json", "--customer",
            "Demo Police HQ", "--features", "ocr", "--days", "365", "--out", "long.lic"),
            "exceeds the 92-day policy")

        banner("ATTACK 14: keep using service data copied out during this period")
        print("  The office starts data period E2: new keys, and the OCR data gains a new record.")
        src = d.proj / "office" / "assets_src" / "ocr.json"
        data = json.loads(src.read_text()); data["engine"] = "OCR text analyser v2"
        data["keywords"].append("visa"); src.write_text(json.dumps(data))
        d.run("office.cli", "rotate-keys")
        d.run("office.cli", "build-client")
        print("  (the update is shipped; the customer still holds the period E1 license)")
        d.expect_blocked("stale period", d.run("client.cli", "run", "ocr"), "from period E2")
        print("  After paying, the customer receives a renewal for period E2:")
        d.run("office.cli", "issue", "--request", "activation_request.json", "--customer",
              "Demo Police HQ", "--features", "ocr", "export", "--out", "renewal-e2.lic", show=False)
        d.run("client.cli", "install", "renewal-e2.lic")
        d.run("client.cli", "run", "ocr", "--text", "visa and passport", "--out", "leaked.json")

        banner("OFFICE CHECK A: a result leaks; trace it, then detect an edited copy")
        r = d.run("office.cli", "trace", "leaked.json")
        body = json.loads((d.proj / "leaked.json").read_text(encoding="utf-8"))
        body["score"] = 1.0
        (d.proj / "edited.json").write_text(json.dumps(body, ensure_ascii=False), encoding="utf-8")
        r2 = d.run("office.cli", "trace", "edited.json")
        ok = "VALID" in r.stdout and "Demo Police HQ" in r.stdout and "INVALID" in r2.stdout
        RESULTS.append(("leaked output traced, edit detected", ok))
        print(f"  -> {'[PASS] traced to the customer; edited copy detected' if ok else '[FAIL]'}")

        banner("OFFICE CHECK B: renewal-time audit review")
        d.run("client.cli", "audit-report")
        r = d.run("office.cli", "review-audit", "audit_report.json")
        ok = "clock went backwards" in r.stdout and "blocked attempt" in r.stdout
        RESULTS.append(("audit review flags the attempts", ok))
        print(f"  -> {'[PASS] rollback and blocked attempts flagged' if ok else '[FAIL]'}")

        banner("ATTACK 15: patch out the main gate, then use the license 200 days after expiry")
        r = d.py("""
            from datetime import datetime, timedelta, timezone
            from client.engine import analyse
            from client.guard import LicenseGuard
            from client.state import StateStore
            future = datetime.now(timezone.utc) + timedelta(days=200)
            LicenseGuard._evaluate = lambda self, lic, prior, seq: self.now_fn()   # gate removed
            StateStore.save = lambda self, data: None                            # hide traces
            g = LicenseGuard(verify_code=False, now_fn=lambda: future)
            result, _ = analyse(g.require("ocr"), "visa and passport", g)
            if not result["matched_keywords"]:
                raise SystemExit("[DEGRADED] it ran, but returned nothing useful; "
                                 "tamper_suspected was logged")
            print("full results:", result)""")
        d.expect_blocked("bypassed gate degraded", r, "DEGRADED")

        banner("AUDIT LOG (tamper-evident: every install, service use and blocked attempt)")
        d.run("client.cli", "audit")
    finally:
        for p in base.rglob("license.lic"):
            try:
                d.unlock_file(p)
            except OSError:
                pass
        if keep:
            print(f"\nDemo folder kept at: {base}")
        else:
            shutil.rmtree(base, ignore_errors=True)

    banner("SUMMARY")
    for name, ok in RESULTS:
        print(f"  {'[PASS]' if ok else '[FAIL]'}  {name}")
    passed = sum(ok for _, ok in RESULTS)
    print(f"\n{passed}/{len(RESULTS)} checks passed (15 attacks blocked + 2 office checks).")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
