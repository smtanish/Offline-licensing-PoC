"""Office command line.

    python -m office.cli init            create signing key + service keys (once)
    python -m office.cli build-client    encrypt service assets + sign the client code manifest
    python -m office.cli issue --request request.json --customer "Demo Corp" --features ocr gis --days 365
    python -m office.cli list
    python -m office.cli inspect license.lic
"""
import argparse
import json
import sys
from pathlib import Path

from common.license_format import ActivationRequest, LicenseError, decode_unverified
from office.build_client import encrypt_assets, sign_manifest
from office.issuer import issue_license
from office.keystore import DEFAULT_HOME, get_passphrase, init_office, load_office
from office.registry import Registry


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="office", description="Innefu offline license issuer")
    p.add_argument("--home", type=Path, default=DEFAULT_HOME, help="office key folder")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create the office signing key and service keys")
    s.add_argument("--kid", default="office-2026", help="key ID written into every license")
    s.add_argument("--features", nargs="+", default=["ocr", "gis", "export"])
    s.add_argument("--force", action="store_true")

    sub.add_parser("build-client", help="encrypt service assets and sign the client manifest")

    s = sub.add_parser("issue", help="issue a license key from an activation request")
    s.add_argument("--request", type=Path, required=True)
    s.add_argument("--customer", required=True)
    s.add_argument("--features", nargs="+", required=True)
    s.add_argument("--days", type=int, default=365)
    s.add_argument("--grace", type=int, default=15)
    s.add_argument("--threshold", type=int, help="identifiers that must match (default: all but one)")
    s.add_argument("--out", type=Path, default=Path("license.lic"))

    sub.add_parser("list", help="show issued licenses")
    s = sub.add_parser("inspect", help="decode a license key (display only)")
    s.add_argument("file", type=Path)

    a = p.parse_args(argv)

    if a.cmd == "init":
        pub = init_office(a.home, a.kid, a.features, get_passphrase(confirm=True), force=a.force)
        print(f"Office keys created in {a.home}  (kid={a.kid}, services={a.features})")
        print(f"Public key {pub[:16]}... written to client/trusted_keys.py")
        print("Next: python -m office.cli build-client")
    elif a.cmd == "build-client":
        office = load_office(a.home, get_passphrase())
        for path in encrypt_assets(office):
            print(f"encrypted  {path.name}")
        print(f"signed     {sign_manifest(office).name} (+ manifest.sig)")
    elif a.cmd == "issue":
        office = load_office(a.home, get_passphrase())
        req = ActivationRequest.model_validate_json(a.request.read_text())
        try:
            lic, token = issue_license(office, Registry(a.home / "registry.db"), req, a.customer,
                                       a.features, a.days, a.grace, a.threshold)
        except ValueError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
        a.out.write_text(token + "\n")
        print(f"Issued {lic.license_id} (seq {lic.seq}) for {lic.customer}: {lic.features}, "
              f"expires {lic.expires_at:%d %b %Y}, bound to {req.hostname_hint}")
        print(f"License key written to {a.out} ({len(token)} characters)")
    elif a.cmd == "list":
        for r in Registry(a.home / "registry.db").all():
            print(f"{r.license_id}  seq {r.seq}  {r.customer:<20} {json.loads(r.features)}  "
                  f"expires {r.expires_at:%Y-%m-%d}")
    elif a.cmd == "inspect":
        try:
            print(json.dumps(decode_unverified(a.file.read_text()), indent=2))
        except LicenseError as e:
            print(f"ERROR: {e}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
