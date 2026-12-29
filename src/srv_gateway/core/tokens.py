"""Signed tokens (EdDSA JWT). Other services verify them with ``/.well-known/jwks.json``."""

from __future__ import annotations

import base64
import hashlib
import json
import time
import uuid
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .errors import Unauthenticated

ISSUER = "srv-gateway"
# The audience separates token kinds, so a download or operator token never works as an access token.
AUDIENCE_ACCESS = "srv-gateway"
AUDIENCE_DOWNLOAD = "srv-gateway/download"
AUDIENCE_OPERATOR = "srv-gateway/operator"

_PEM_END = "-----END PRIVATE KEY-----"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _public_jwk(key: Ed25519PublicKey) -> dict[str, str]:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": _b64url(raw)}
    # RFC 7638 thumbprint: SHA-256 over the required members in lexicographic order.
    thumbprint = hashlib.sha256(json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode()).digest()
    return {**jwk, "kid": _b64url(thumbprint), "alg": "EdDSA", "use": "sig"}


class TokenSigner:
    def __init__(self, keys: list[Ed25519PrivateKey]) -> None:
        if not keys:
            raise ValueError("at least one signing key is required")
        jwks = [(_public_jwk(key.public_key()), key) for key in keys]
        self._active_kid, self._active_key = jwks[0][0]["kid"], jwks[0][1]
        self._public = {jwk["kid"]: key.public_key() for jwk, key in jwks}
        self.jwks: dict[str, Any] = {"keys": [jwk for jwk, _ in jwks]}

    @classmethod
    def from_pem(cls, pem: str) -> TokenSigner:
        keys = []
        for block in filter(str.strip, pem.replace("\\n", "\n").split(_PEM_END)):
            key = serialization.load_pem_private_key((block.strip() + "\n" + _PEM_END + "\n").encode(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise ValueError("signing keys must be Ed25519")
            keys.append(key)
        return cls(keys)

    def issue(self, audience: str, subject: str, ttl: int, claims: dict[str, Any]) -> str:
        now = int(time.time())
        payload = {
            **claims,
            "iss": ISSUER,
            "aud": audience,
            "sub": subject,
            "iat": now,
            "exp": now + ttl,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(payload, self._active_key, algorithm="EdDSA", headers={"kid": self._active_kid})

    def verify(self, token: str, audience: str) -> dict[str, Any]:
        try:
            key = self._public[jwt.get_unverified_header(token).get("kid", "")]
            return jwt.decode(
                token,
                key,
                algorithms=["EdDSA"],
                audience=audience,
                issuer=ISSUER,
                leeway=10,
                options={"require": ["exp", "iat", "sub", "aud", "iss"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise Unauthenticated("The token has expired.", code="token_expired") from exc
        except (jwt.InvalidTokenError, KeyError) as exc:
            raise Unauthenticated("The token is not valid.", code="token_invalid") from exc


def generate_signing_key() -> str:
    return (
        Ed25519PrivateKey.generate()
        .private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        .decode()
    )
