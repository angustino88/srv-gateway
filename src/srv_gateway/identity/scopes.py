"""Scopes a client can hold and roles an operator can hold."""

from __future__ import annotations

import re
from collections.abc import Iterable

CONFIG_READ = "config:read"  # non-secret settings
SECRET_READ = "secret:read"  # secret settings, such as an API key
PACKAGE_READ = "package:read"  # releases, update checks and downloads
OTP_SEND = "otp:send"  # one-time passcodes

BUILT_IN = (CONFIG_READ, SECRET_READ, PACKAGE_READ, OTP_SEND)
DEFAULT = [CONFIG_READ, PACKAGE_READ]
# "service:<name>" admits a client to an internal service behind the edge proxy (see /v2/auth/verify).
_SERVICE = re.compile(r"service:[a-z0-9][a-z0-9-]{0,62}")

ROLES = ("viewer", "operator", "admin")


def validate_scopes(scopes: Iterable[str]) -> list[str]:
    unique = list(dict.fromkeys(scopes))
    for scope in unique:
        if scope not in BUILT_IN and not _SERVICE.fullmatch(scope):
            raise ValueError(f"unknown scope {scope!r}")
    return unique


def has_role(role: str, required: str) -> bool:
    return role in ROLES and ROLES.index(role) >= ROLES.index(required)
