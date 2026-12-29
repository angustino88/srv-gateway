"""Where one application's releases live, and the rules for URLs found in release metadata."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

from ..core.errors import UpstreamError

SignatureMode = Literal["off", "warn", "require"]
Delivery = Literal["proxy", "direct"]

_SAFE_PATH = re.compile(r"[A-Za-z0-9._~@+=/-]+")
FILENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,199}")


def origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)


@dataclass(frozen=True)
class Source:
    app: str
    base_url: str  # https://host/artifactory
    repository: str
    package_name: str
    metadata_dir: str = "tool-metadata"
    package_dir: str = "tool-packages"
    signature_mode: SignatureMode = "require"
    public_keys: tuple[str, ...] = ()
    delivery: Delivery = "proxy"
    username: str = ""
    credential: str = field(default="", repr=False)
    direct_credential: str = field(default="", repr=False)

    @property
    def fingerprint(self) -> str:
        """Changes with anything that affects metadata, so edits never read another source's cache."""
        parts = [
            self.base_url, self.repository, self.package_name, self.metadata_dir, self.package_dir,
            self.signature_mode, *self.public_keys,
        ]  # fmt: skip
        return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:24]

    @property
    def repository_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/{self.repository.strip('/')}"

    @property
    def metadata_url(self) -> str:
        return f"{self.repository_url}/{self.metadata_dir.strip('/')}/{self.package_name}"

    @property
    def index_url(self) -> str:
        return f"{self.metadata_url}/index.json"

    def resolve(self, reference: str, base: str) -> str:
        """Turn a reference from release metadata into an Artifactory URL.

        The gateway sends its credential to this URL, so it must stay inside the configured
        Artifactory. Anything else could leak the credential or reach other internal services.
        """
        url = reference if "://" in reference else f"{base}/{reference.lstrip('/')}"
        parts = urlsplit(url)
        prefix = urlsplit(self.base_url).path.rstrip("/") + "/"
        if (
            origin(url) != origin(self.base_url)
            or parts.username is not None
            or parts.query
            or parts.fragment
            or not parts.path.startswith(prefix)
            or not _SAFE_PATH.fullmatch(parts.path)
            or any(segment in ("", ".", "..") for segment in parts.path[1:].split("/"))
        ):
            raise UpstreamError(
                "Release metadata points outside the configured Artifactory.", code="metadata_url_not_allowed"
            )
        return url
