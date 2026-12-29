"""Secret values at rest, secret generation and password hashing."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_BYTES = 12


class SecretBox:
    """AES-256-GCM with a key ring.

    A stored value looks like ``v1:<kid>:<base64(nonce + ciphertext)>``. The context string is
    authenticated, so a ciphertext copied to another record or application does not decrypt.
    """

    def __init__(self, keys: dict[str, bytes]) -> None:
        if not keys:
            raise ValueError("at least one encryption key is required")
        for kid, key in keys.items():
            if len(key) != 32 or not kid or ":" in kid:
                raise ValueError(f"encryption key {kid!r} must be 'kid:base64' of 32 bytes")
        self._keys = {kid: AESGCM(key) for kid, key in keys.items()}
        self._primary = next(iter(keys))
        self._otp_key = hmac.digest(keys[self._primary], b"srv-gateway/otp", "sha256")

    @classmethod
    def parse(cls, value: str) -> SecretBox:
        keys: dict[str, bytes] = {}
        for item in filter(None, (part.strip() for part in value.split(","))):
            kid, _, encoded = item.partition(":")
            try:
                keys[kid] = base64.b64decode(encoded, validate=True)
            except binascii.Error as exc:
                raise ValueError(f"encryption key {kid!r} is not valid base64") from exc
        return cls(keys)

    def encrypt(self, plaintext: str, context: str) -> str:
        nonce = os.urandom(_NONCE_BYTES)
        sealed = self._keys[self._primary].encrypt(nonce, plaintext.encode(), context.encode())
        return f"v1:{self._primary}:{base64.b64encode(nonce + sealed).decode()}"

    def decrypt(self, value: str, context: str) -> str:
        version, kid, encoded = value.split(":", 2)
        key = self._keys.get(kid)
        if version != "v1" or key is None:
            raise ValueError(f"no encryption key {kid!r} for this value")
        raw = base64.b64decode(encoded)
        try:
            return key.decrypt(raw[:_NONCE_BYTES], raw[_NONCE_BYTES:], context.encode()).decode()
        except InvalidTag as exc:
            raise ValueError("stored secret cannot be decrypted with the configured keys") from exc

    def needs_rotation(self, value: str) -> bool:
        return value.split(":", 2)[1] != self._primary

    def otp_digest(self, challenge_id: str, code: str) -> str:
        """Keyed digest, because a six-digit code is trivially reversed from a plain hash."""
        return hmac.new(self._otp_key, f"{challenge_id}:{code}".encode(), hashlib.sha256).hexdigest()


def new_secret(prefix: str) -> str:
    """Random 256-bit credential. The prefix lets secret scanners recognise a leaked value."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def hash_secret(value: str) -> str:
    """Digest for high-entropy generated secrets; a slow password hash adds nothing to 256 random bits."""
    return hashlib.sha256(value.encode()).hexdigest()


def same_digest(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode(), right.encode())


_password_hasher = PasswordHasher()
_DUMMY_HASH = _password_hasher.hash("timing equaliser")


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(stored: str | None, password: str) -> bool:
    """Check an operator password. An unknown account costs the same time as a wrong password."""
    try:
        return _password_hasher.verify(stored or _DUMMY_HASH, password) and stored is not None
    except VerificationError, InvalidHashError:
        return False
