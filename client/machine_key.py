"""A per-machine X25519 key, created at activation. The office seals service keys to it.

The private key is stored encrypted with a key derived from this machine's anchor identifier,
so copying the file to another machine does not make it usable there.
"""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from client.paths import ClientPaths
from common.crypto_utils import DecryptionError, aead_decrypt, aead_encrypt, hkdf
from common.license_format import LicenseError


def _wrapping_key(anchor_raw: str) -> bytes:
    return hkdf(anchor_raw.encode(), salt=b"innefu-machine-key", info=b"v1")


def _load(paths: ClientPaths, anchor_raw: str) -> X25519PrivateKey:
    raw = aead_decrypt(_wrapping_key(anchor_raw), paths.machine_key.read_bytes(), aad=b"machine-key")
    return X25519PrivateKey.from_private_bytes(raw)


def create_or_load(paths: ClientPaths, anchor_raw: str) -> X25519PrivateKey:
    if paths.machine_key.exists():
        try:
            return _load(paths, anchor_raw)
        except DecryptionError:
            pass                    # file came from another machine: replace it
    key = X25519PrivateKey.generate()
    raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    paths.home.mkdir(parents=True, exist_ok=True)
    paths.machine_key.write_bytes(aead_encrypt(_wrapping_key(anchor_raw), raw, aad=b"machine-key"))
    return key


def load(paths: ClientPaths, anchor_raw: str) -> X25519PrivateKey:
    if not paths.machine_key.exists():
        raise LicenseError("machine key is missing: create a new activation request")
    try:
        return _load(paths, anchor_raw)
    except DecryptionError:
        raise LicenseError("machine key belongs to a different machine")
