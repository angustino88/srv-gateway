"""Loads the key material, creating it once for development."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from ..settings import Settings
from .crypto import SecretBox
from .tokens import TokenSigner, generate_signing_key


def generate_encryption_key(kid: str = "k1") -> str:
    return f"{kid}:{base64.b64encode(os.urandom(32)).decode()}"


def _development_value(path: Path, create: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as handle:
            handle.write(create)
    except FileExistsError:
        return path.read_text()
    return create


def load_keys(settings: Settings) -> tuple[SecretBox, TokenSigner]:
    encryption = settings.encryption_keys.get_secret_value()
    signing = settings.signing_keys.get_secret_value()
    # Production settings refuse to load without both values, so only development reaches the files.
    if not encryption:
        encryption = _development_value(settings.data_dir / "keys" / "encryption.key", generate_encryption_key("dev"))
    if not signing:
        signing = _development_value(settings.data_dir / "keys" / "signing.pem", generate_signing_key())
    return SecretBox.parse(encryption), TokenSigner.from_pem(signing)
