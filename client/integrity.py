"""Self-check: is this client's code exactly what the office signed?"""
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client.paths import CLIENT_DIR
from common.constants import CODE_DIRS, SUSPICIOUS_SUFFIXES
from common.crypto_utils import sha256_hex
from common.license_format import LicenseError, split_token

PROJECT_ROOT = CLIENT_DIR.parent


def verify_integrity(public_keys: dict[str, Ed25519PublicKey], root: Path = PROJECT_ROOT) -> int:
    manifest_path = root / "client" / "manifest.json"
    sig_path = root / "client" / "manifest.sig"
    if not manifest_path.exists() or not sig_path.exists():
        raise LicenseError("client build is not signed: run `python -m office.cli build-client`")
    manifest_bytes = manifest_path.read_bytes()
    payload, signature = split_token(sig_path.read_text())
    if payload != manifest_bytes:
        raise LicenseError("manifest.json was changed after it was signed")
    manifest = json.loads(manifest_bytes)
    key = public_keys.get(manifest.get("kid"))
    if key is None:
        raise LicenseError("client manifest was signed by an unknown key")
    try:
        key.verify(signature, payload)
    except InvalidSignature:
        raise LicenseError("client manifest signature is invalid")

    files: dict[str, str] = manifest["files"]
    for rel, digest in files.items():
        path = root / rel
        if not path.exists():
            raise LicenseError(f"client file {rel} is missing")
        if sha256_hex(path.read_bytes()) != digest:
            raise LicenseError(f"client file {rel} was modified after the office signed this build")
    for d in CODE_DIRS:                 # sources, compiled modules and stray bytecode
        for path in (root / d).iterdir():
            if path.is_file() and path.suffix in SUSPICIOUS_SUFFIXES:
                rel = path.relative_to(root).as_posix()
                if rel not in files:
                    raise LicenseError(f"unexpected code file {rel} is not part of the signed build")
    return len(files)
