"""Prepare a client build: encrypt each service's assets and sign the code manifest."""
import json
from datetime import datetime, timezone
from pathlib import Path

from common.crypto_utils import aead_encrypt, sha256_hex
from common.license_format import sign_payload
from office.keystore import PROJECT_ROOT, Office

MANIFEST_DIRS = ("client", "common")


def encrypt_assets(office: Office, src_dir: Path = PROJECT_ROOT / "office" / "assets_src",
                   out_dir: Path = PROJECT_ROOT / "client" / "assets") -> list[Path]:
    """Encrypt each service's data (rules, models) with that service's content key."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for feature, key in sorted(office.content_keys.items()):
        src = src_dir / f"{feature}.json"
        if not src.exists():
            raise SystemExit(f"Missing asset source {src}")
        out = out_dir / f"{feature}.enc"
        out.write_bytes(aead_encrypt(key, src.read_bytes(), aad=f"asset|{feature}".encode()))
        written.append(out)
    return written


def build_manifest(root: Path, kid: str) -> bytes:
    files = {}
    for d in MANIFEST_DIRS:
        for path in sorted((root / d).glob("*.py")):
            files[path.relative_to(root).as_posix()] = sha256_hex(path.read_bytes())
    for path in sorted((root / "client" / "assets").glob("*.enc")):
        files[path.relative_to(root).as_posix()] = sha256_hex(path.read_bytes())
    manifest = {"kid": kid, "created_at": datetime.now(timezone.utc).isoformat(), "files": files}
    return json.dumps(manifest, indent=2, sort_keys=True).encode()


def sign_manifest(office: Office, root: Path = PROJECT_ROOT) -> Path:
    """Sign the hashes of every client file, so the client can detect edited code."""
    manifest = build_manifest(root, office.kid)
    (root / "client" / "manifest.json").write_bytes(manifest)
    (root / "client" / "manifest.sig").write_text(sign_payload(manifest, office.signing_key))
    return root / "client" / "manifest.json"
