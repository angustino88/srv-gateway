"""Application manifests: one YAML file that describes an application, applied with ``gatewayctl app apply``.

Only what a manifest mentions is changed. Channels and settings that exist only in the database stay.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field

from .management import (
    AppPatch,
    AppSpec,
    AuthSpec,
    ChannelName,
    ChannelSpec,
    Management,
    PackageSpec,
    Slug,
    Spec,
)

_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class Manifest(Spec):
    slug: Slug
    name: str = Field(min_length=1, max_length=128)
    enabled: bool = True
    auth: AuthSpec = AuthSpec()
    package: PackageSpec | None = None
    channels: dict[ChannelName, ChannelSpec] = Field(default_factory=dict)
    settings: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)


def _expand(value: Any) -> Any:
    """Replace a value that is exactly ``${NAME}`` with that environment variable."""
    if isinstance(value, dict):
        return {key: _expand(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand(item) for item in value]
    if isinstance(value, str) and (match := _VARIABLE.fullmatch(value)):
        if match[1] not in os.environ:
            raise ValueError(f"the environment variable {match[1]} is not set")
        return os.environ[match[1]]
    return value


def load_manifest(path: Path) -> Manifest:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} does not contain a mapping")
    return Manifest.model_validate(_expand(data))


async def apply_manifest(manage: Management, manifest: Manifest, *, exists: bool) -> None:
    if exists:
        app = await manage.app(manifest.slug)
        await manage.update_app(app, AppPatch(name=manifest.name, enabled=manifest.enabled, auth=manifest.auth))
    else:
        app = await manage.create_app(
            AppSpec(slug=manifest.slug, name=manifest.name, enabled=manifest.enabled, auth=manifest.auth)
        )
    if manifest.package is not None:
        await manage.set_package(app, manifest.package)
    for name, channel in manifest.channels.items():
        await manage.put_channel(app, name, channel)
    for key, value in manifest.settings.items():
        await manage.put_setting(app, key, value, secret=False)
    for key, secret in manifest.secrets.items():
        await manage.put_setting(app, key, secret, secret=True)
