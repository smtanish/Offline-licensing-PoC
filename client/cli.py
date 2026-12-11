"""Client command line (runs on the customer's offline server).

    python -m client.cli request                 create activation_request.json for the office
    python -m client.cli install license.lic     verify, install read-only (+ immutable on Linux root)
    python -m client.cli status                  full offline check
    python -m client.cli run ocr --text "..."    run a licensed service (watermarked output file)
    python -m client.cli verify-code             check the client code against the signed manifest
    python -m client.cli audit                   show the tamper-evident audit log
    python -m client.cli audit-report            export the audit log for the office (renewals)
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from client.engine import analyse
from common import watermark
from client.guard import LicenseGuard, load_trusted_keys
from client.integrity import verify_integrity
from client.paths import ClientPaths, default_paths
from common.license_format import LicenseError


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="client", description="Innefu offline license client")
    p.add_argument("--home", type=Path, help="license folder (default depends on OS/user)")
    p.add_argument("--backup-dir", type=Path, help="folder for the backup state copy")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("request", help="create an activation request")
    s.add_argument("--out", type=Path, default=Path("activation_request.json"))
    s = sub.add_parser("install", help="install a license key file")
    s.add_argument("file", type=Path)
    sub.add_parser("status", help="check the installed license")
    s = sub.add_parser("run", help="run a licensed service")
    s.add_argument("feature")
    s.add_argument("--text", default="Scanned passport and invoice for account 4471")
    s.add_argument("--out", type=Path, help="result file (default: outputs/<service>-<time>.json)")
    sub.add_parser("verify-code", help="verify client code integrity")
    sub.add_parser("audit", help="print the audit log")
    s = sub.add_parser("audit-report", help="export the audit log for the office")
    s.add_argument("--out", type=Path, default=Path("audit_report.json"))
    a = p.parse_args(argv)

    paths = default_paths()
    if a.home or a.backup_dir:
        paths = ClientPaths(a.home or paths.home, a.backup_dir or paths.backup_dir)
    guard = LicenseGuard(paths=paths, verify_code=True)

    try:
        if a.cmd == "request":
            req = guard.create_request()
            a.out.write_text(req.model_dump_json(indent=2))
            print(f"Activation request written to {a.out}")
            print(f"  machine identifiers: {', '.join(sorted(req.components))} (anchor: {req.anchor})")
            print("Carry this file to the office. It contains hashes only, no secrets.")
        elif a.cmd == "install":
            st = guard.install(a.file)
            lic = st.license
            print(f"[OK] Installed {lic.license_id} for {lic.customer} into {paths.license}")
            print(f"     services: {lic.features}; expires {lic.expires_at:%d %b %Y} ({st.state})")
            print(f"     read-only: yes; Linux immutable flag: "
                  f"{ {True: 'yes', False: 'no (needs root on Linux)', None: 'n/a on this OS'}[st.immutable_attr] }")
        elif a.cmd == "status":
            st = guard.check()
            lic = st.license
            print(f"[OK] {lic.license_id} for {lic.customer}: {st.state.upper()}, "
                  f"{st.days_left} days left, services {lic.features}")
        elif a.cmd == "run":
            service = guard.require(a.feature)
            result, report = analyse(service, a.text, guard)
            stamped = watermark.stamp(result, report, guard.license.license_id,
                                      guard.watermark_key())
            out = a.out or Path("outputs") / (
                f"{a.feature}-{datetime.now(timezone.utc):%Y%m%d-%H%M%S-%f}.json")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(stamped, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"[OK] service '{a.feature}' ran (data period {result['data_epoch']}): "
                  f"matched {result['matched_keywords']}, score {result['score']}")
            print(f"     watermarked result saved to {out} (license {stamped['license_tag']})")
        elif a.cmd == "verify-code":
            n = verify_integrity(load_trusted_keys())
            print(f"[OK] {n} client files match the office-signed manifest")
        elif a.cmd == "audit":
            from client.fingerprint import raw_components
            from client.state import StateStore
            from common.license_format import verify_license
            lic = verify_license(paths.license.read_text(), load_trusted_keys())
            store = StateStore(paths, raw_components()[lic.binding.anchor])
            store.audit_verify()
            for e in store.audit_entries():
                print(f"{e['ts'][:19]}  {e['event']:<16} {e['detail']}")
            print("[OK] audit chain intact")
        elif a.cmd == "audit-report":
            st = guard.check()
            lic = st.license
            from client.state import StateStore
            store = StateStore(paths, guard._anchor_raw)
            _, head, _ = store.audit_verify()
            report = {"format": 1, "license_id": lic.license_id, "customer": lic.customer,
                      "machine": lic.binding.components[lic.binding.anchor],
                      "generated_at": datetime.now(timezone.utc).isoformat(),
                      "entries": store.audit_entries(), "head": head}
            a.out.write_text(json.dumps(report, indent=2))
            print(f"[OK] audit report with {len(report['entries'])} entries written to {a.out}")
            print("     Bring it to the office with the renewal request.")
    except LicenseError as e:
        print(f"[BLOCKED] {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
