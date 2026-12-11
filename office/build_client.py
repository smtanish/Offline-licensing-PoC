"""Prepare a client build: encrypt each service's data in chunks and sign the code manifest."""
import json
from datetime import datetime, timezone
from pathlib import Path

from client.assets import asset_aad   # chunk binding: service, period, position
from common.constants import ASSET_CHUNK_RECORDS, ASSET_FORMAT, CODE_DIRS, CODE_SUFFIXES
from common.crypto_utils import aead_encrypt, b64e, sha256_hex
from common.license_format import sign_payload
from office.keystore import PROJECT_ROOT, Office


def encrypt_asset(feature: str, epoch: str, key: bytes, source: dict) -> str:
    """Chunk 0 = metadata, then the records in small groups, each encrypted separately."""
    records = source["keywords"]
    meta = {k: v for k, v in source.items() if k != "keywords"}
    chunks = [meta] + [records[i:i + ASSET_CHUNK_RECORDS]
                       for i in range(0, len(records), ASSET_CHUNK_RECORDS)]
    header = {"format": ASSET_FORMAT, "feature": feature, "epoch": epoch, "chunks": len(chunks)}
    lines = [json.dumps(header)]
    for i, chunk in enumerate(chunks):
        blob = aead_encrypt(key, json.dumps(chunk).encode(), aad=asset_aad(feature, epoch, i, len(chunks)))
        lines.append(b64e(blob))
    return "\n".join(lines) + "\n"


def encrypt_assets(office: Office, src_dir: Path = PROJECT_ROOT / "office" / "assets_src",
                   out_dir: Path = PROJECT_ROOT / "client" / "assets") -> list[Path]:
    """Encrypt each service's data with that service's key for the CURRENT period."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for feature, key in sorted(office.content_keys.items()):
        src = src_dir / f"{feature}.json"
        if not src.exists():
            raise SystemExit(f"Missing asset source {src}")
        out = out_dir / f"{feature}.enc"
        out.write_text(encrypt_asset(feature, office.epoch, key, json.loads(src.read_text())))
        written.append(out)
    return written


def code_files(root: Path) -> list[Path]:
    files = []
    for d in CODE_DIRS:
        for path in sorted((root / d).iterdir()):
            if path.is_file() and path.suffix in CODE_SUFFIXES:
                files.append(path)
    return files + sorted((root / "client" / "assets").glob("*.enc"))


def build_manifest(root: Path, kid: str) -> bytes:
    files = {p.relative_to(root).as_posix(): sha256_hex(p.read_bytes()) for p in code_files(root)}
    manifest = {"kid": kid, "created_at": datetime.now(timezone.utc).isoformat(), "files": files}
    return json.dumps(manifest, indent=2, sort_keys=True).encode()


def sign_manifest(office: Office, root: Path = PROJECT_ROOT) -> Path:
    """Sign the hashes of every client file, so the client can detect edited code."""
    manifest = build_manifest(root, office.kid)
    (root / "client" / "manifest.json").write_bytes(manifest)
    (root / "client" / "manifest.sig").write_text(sign_payload(manifest, office.signing_key))
    return root / "client" / "manifest.json"
