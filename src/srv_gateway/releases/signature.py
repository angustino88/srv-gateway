"""Ed25519 signature over ``index.json``.

The signed bytes are the index without its ``signature`` member, as compact JSON with sorted keys. This
is the format the publishing tools already write.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_public_key

SignatureStatus = Literal["valid", "invalid", "missing", "unchecked"]


def load_public_key(text: str) -> Ed25519PublicKey:
    """Accept a PEM public key or its bare base64 body."""
    text = text.strip()
    try:
        key = (
            load_pem_public_key(text.encode())
            if "-----BEGIN" in text
            else load_der_public_key(base64.b64decode("".join(text.split()), validate=True))
        )
    except (ValueError, binascii.Error) as exc:
        raise ValueError("not a valid public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("the public key must be Ed25519")
    return key


def canonical_bytes(index: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in index.items() if key != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()


def check_index(index: dict[str, Any], public_keys: tuple[str, ...]) -> SignatureStatus:
    if not public_keys:
        return "unchecked"
    encoded = index.get("signature")
    if not isinstance(encoded, str) or not encoded:
        return "missing"
    try:
        signature = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        return "invalid"
    payload = canonical_bytes(index)
    for text in public_keys:
        try:
            load_public_key(text).verify(signature, payload)
            return "valid"
        except InvalidSignature:
            continue
    return "invalid"
