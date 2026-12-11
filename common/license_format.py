"""The license key format: a signed JSON payload.

    INNEFU-LIC2.<base64url(JSON payload)>.<base64url(Ed25519 signature)>

The office signs with its private key. The client verifies with the public key built into it,
so verification needs no network at all.
"""
import json
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, ValidationError

from common.constants import LICENSE_PREFIX
from common.crypto_utils import b64d, b64e


class LicenseError(Exception):
    """Any reason the client must refuse to run a licensed service."""


class MachineBinding(BaseModel):
    anchor: str                    # identifier that MUST match, e.g. "product_uuid"
    components: dict[str, str]     # name -> salted SHA-256 of each machine identifier
    threshold: int                 # how many components must match in total
    machine_public_key: str        # X25519 public key created on the client at activation


class ActivationRequest(BaseModel):
    """Produced on the client, carried to the office. Contains no secrets."""
    format_version: int = 1
    request_id: str
    product: str
    created_at: datetime
    hostname_hint: str
    anchor: str
    components: dict[str, str]
    machine_public_key: str


class License(BaseModel):
    format_version: int = 2
    license_id: str
    seq: int                         # rises with every re-issue for the same machine
    customer: str
    product: str
    features: list[str]              # services this license unlocks
    issued_at: datetime
    not_before: datetime
    expires_at: datetime
    grace_days: int
    kid: str                         # which office key signed it
    binding: MachineBinding
    data_epoch: str                          # which period's service data this license unlocks
    asset_keys: dict[str, dict[str, str]]   # feature -> content key sealed to the machine key
    watermark_key: dict[str, str]            # key for stamping outputs, sealed to the machine key


def sign_payload(payload: bytes, private_key: Ed25519PrivateKey) -> str:
    return f"{LICENSE_PREFIX}.{b64e(payload)}.{b64e(private_key.sign(payload))}"


def sign_license(lic: License, private_key: Ed25519PrivateKey) -> str:
    return sign_payload(lic.model_dump_json().encode(), private_key)


def split_token(token: str) -> tuple[bytes, bytes]:
    try:
        prefix, payload_b64, sig_b64 = token.strip().split(".")
        payload, signature = b64d(payload_b64), b64d(sig_b64)
    except ValueError:
        raise LicenseError("license key is damaged or not an Innefu license")
    if prefix != LICENSE_PREFIX:
        raise LicenseError("unknown license format")
    return payload, signature


def decode_unverified(token: str) -> dict:
    """For display only (office `inspect`). Never trust this output without verify_license."""
    payload, _ = split_token(token)
    return json.loads(payload)


def verify_license(token: str, public_keys: dict[str, Ed25519PublicKey]) -> License:
    payload, signature = split_token(token)
    try:
        kid = json.loads(payload)["kid"]          # untrusted until the signature is checked
    except (ValueError, KeyError, TypeError):
        raise LicenseError("license key is damaged")
    key = public_keys.get(kid)
    if key is None:
        raise LicenseError(f"license was signed by an unknown key ({kid!r})")
    try:
        key.verify(signature, payload)
    except InvalidSignature:
        raise LicenseError("signature invalid: the license was edited or not issued by the office")
    try:
        return License.model_validate_json(payload)
    except ValidationError as e:
        raise LicenseError(f"license content is invalid: {e.error_count()} error(s)")
