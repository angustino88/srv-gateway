"""Which release a client should run. Pure functions, no I/O."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Literal

from ..core.versioning import Version, update_type
from .catalog import ReleaseIndex

Reason = Literal["update", "up_to_date", "mandatory", "recalled", "rollout_pending", "incompatible", "no_release"]


@dataclass(frozen=True)
class ChannelPolicy:
    name: str = "stable"
    include_prerelease: bool = False
    pinned_version: Version | None = None
    minimum_version: Version | None = None
    blocked_versions: frozenset[Version] = frozenset()
    rollout_percent: int = 100


@dataclass(frozen=True)
class Decision:
    """``target`` is never a version the client must not install.

    Existing clients compare versions themselves and update whenever the reported version is newer, so a
    release that is held back must not be reported at all.
    """

    target: Version | None
    update_available: bool
    mandatory: bool
    reason: Reason
    update_type: str | None


def allowed_versions(index: ReleaseIndex, policy: ChannelPolicy) -> list[Version]:
    """Versions of a channel, newest first."""
    versions = (Version(entry.version) for entry in index.versions)
    return [
        version
        for version in versions
        if version not in policy.blocked_versions
        and (policy.include_prerelease or not version.is_prerelease or version == policy.pinned_version)
    ]


def channel_head(index: ReleaseIndex, policy: ChannelPolicy) -> Version | None:
    """The release a channel currently points to, before staged rollout."""
    allowed = allowed_versions(index, policy)
    if policy.pinned_version is not None:
        return policy.pinned_version if policy.pinned_version in allowed else None
    published = Version.parse(index.latest)
    if published in allowed and not policy.include_prerelease:
        return published
    return allowed[0] if allowed else None


def in_rollout(client_key: str, version: Version, percent: int) -> bool:
    """Stable per client and version: raising the percentage only adds clients, and each release starts
    with a different group."""
    digest = hashlib.sha256(f"{version}:{client_key}".encode()).digest()
    return int.from_bytes(digest[:8]) % 100 < percent


def decide(
    index: ReleaseIndex,
    policy: ChannelPolicy,
    *,
    client_key: str,
    current: Version | None,
    allow_downgrade: bool = False,
) -> Decision:
    head = channel_head(index, policy)
    recalled = current is not None and current in policy.blocked_versions
    mandatory = current is not None and policy.minimum_version is not None and current < policy.minimum_version

    target, held_back = head, False
    if head is not None and not mandatory and not in_rollout(client_key, head, policy.rollout_percent):
        held_back = True
        target = next((version for version in allowed_versions(index, policy) if version < head), None)

    if target is None:
        reason: Reason = "rollout_pending" if held_back else "no_release"
        return Decision(None, False, False, reason, None)

    # A recalled version is replaced even by an older one.
    available = target != current if current is None or recalled or allow_downgrade else target > current

    if not available:
        reason = (
            "rollout_pending"
            if held_back and current is not None and head is not None and head > current
            else ("up_to_date")
        )
    elif recalled:
        reason = "recalled"
    else:
        reason = "mandatory" if mandatory else "update"
    return Decision(target, available, available and (mandatory or recalled), reason, update_type(current, target))


def is_compatible(requires: dict[str, Any] | None, os: str | None, arch: str | None) -> bool:
    """Check a release's ``requires.os`` and ``requires.arch`` lists against what the client reports."""
    for name, value in (("os", os), ("arch", arch)):
        wanted = (requires or {}).get(name)
        if value and isinstance(wanted, list) and wanted and value.lower() not in {str(w).lower() for w in wanted}:
            return False
    return True
