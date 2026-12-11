"""Small wrappers around the `cryptography` library so the rest of the code stays readable."""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class DecryptionError(Exception):
    """Ciphertext could not be opened: wrong key, or the data was modified."""


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive a fixed-length key from input key material."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM. Output = 12-byte nonce + ciphertext + tag. `aad` is authenticated, not encrypted."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    except (InvalidTag, ValueError) as e:
        raise DecryptionError("cannot decrypt: wrong key or modified data") from e


def x25519_public_raw(private_key: X25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                 serialization.PublicFormat.Raw)


def seal_to_public_key(recipient_public_raw: bytes, plaintext: bytes, context: bytes) -> dict:
    """Encrypt so that only the holder of the matching X25519 private key can decrypt (ECIES)."""
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(recipient_public_raw))
    key = hkdf(shared, salt=context, info=b"innefu-seal-v1")
    return {"eph": b64e(x25519_public_raw(ephemeral)),
            "ct": b64e(aead_encrypt(key, plaintext, aad=context))}


def open_sealed(private_key: X25519PrivateKey, sealed: dict, context: bytes) -> bytes:
    shared = private_key.exchange(X25519PublicKey.from_public_bytes(b64d(sealed["eph"])))
    key = hkdf(shared, salt=context, info=b"innefu-seal-v1")
    return aead_decrypt(key, b64d(sealed["ct"]), aad=context)
