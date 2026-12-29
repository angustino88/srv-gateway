"""Which release a client should run."""

from __future__ import annotations

import pytest

from srv_gateway.core.versioning import Version
from srv_gateway.releases.catalog import IndexEntry, ReleaseIndex
from srv_gateway.releases.policy import ChannelPolicy, decide, in_rollout, is_compatible


def index(*versions: str, latest: str | None = None) -> ReleaseIndex:
    ordered = sorted(map(Version, versions), reverse=True)
    return ReleaseIndex(
        latest=latest, versions=[IndexEntry(version=str(v), metadata_url="") for v in ordered], signature="valid"
    )


def run(release_index: ReleaseIndex, current: str | None, client: str = "c", **policy: object) -> tuple[object, ...]:
    for name in ("pinned_version", "minimum_version"):
        if name in policy:
            policy[name] = Version(str(policy[name]))
    if "blocked_versions" in policy:
        policy["blocked_versions"] = frozenset(map(Version, policy["blocked_versions"]))  # type: ignore[arg-type]
    decision = decide(
        release_index,
        ChannelPolicy(**policy),  # type: ignore[arg-type]
        client_key=client,
        current=Version.parse(current),
    )
    return (str(decision.target) if decision.target else None, decision.update_available, decision.reason)


RELEASES = index("1.0.0", "1.9.0", "1.10.0", "2.0.0-rc1", latest="1.10.0")


def test_offers_the_published_latest() -> None:
    assert run(RELEASES, "1.0.0") == ("1.10.0", True, "update")
    assert run(RELEASES, "1.10.0") == ("1.10.0", False, "up_to_date")
    assert run(RELEASES, None) == ("1.10.0", True, "update")


def test_does_not_downgrade_a_newer_client() -> None:
    assert run(RELEASES, "3.0.0") == ("1.10.0", False, "up_to_date")


def test_prereleases_only_on_channels_that_include_them() -> None:
    assert run(RELEASES, "1.10.0", include_prerelease=True) == ("2.0.0-rc1", True, "update")
    assert run(index("2.0.0-rc1", latest="2.0.0-rc1"), "1.0.0") == (None, False, "no_release")


def test_publisher_can_hold_latest_below_the_newest_version() -> None:
    assert run(index("1.0.0", "1.1.0", latest="1.0.0"), "1.0.0") == ("1.0.0", False, "up_to_date")


def test_pinned_version_wins() -> None:
    assert run(RELEASES, "1.0.0", pinned_version="1.9.0") == ("1.9.0", True, "update")
    assert run(RELEASES, "1.0.0", pinned_version="7.0.0") == (None, False, "no_release")


def test_blocked_version_is_skipped_and_recalled() -> None:
    assert run(RELEASES, "1.0.0", blocked_versions=["1.10.0"]) == ("1.9.0", True, "update")
    # A device that already installed it goes back to the last good version.
    assert run(RELEASES, "1.10.0", blocked_versions=["1.10.0"]) == ("1.9.0", True, "recalled")


def test_rollout_reports_nothing_newer_to_clients_that_must_wait() -> None:
    assert run(RELEASES, "1.9.0", rollout_percent=0) == ("1.9.0", False, "rollout_pending")
    assert run(RELEASES, "1.0.0", rollout_percent=0) == ("1.9.0", True, "update")
    assert run(index("1.0.0", latest="1.0.0"), "0.9.0", rollout_percent=0) == (None, False, "rollout_pending")


def test_clients_below_the_minimum_skip_the_rollout() -> None:
    result = run(RELEASES, "1.0.0", rollout_percent=0, minimum_version="1.5.0")
    assert result == ("1.10.0", True, "mandatory")


def test_rollout_is_stable_and_only_grows() -> None:
    clients = [f"client-{number}" for number in range(2000)]
    version = Version("1.0.0")
    groups = [{c for c in clients if in_rollout(c, version, percent)} for percent in (0, 10, 50, 100)]
    assert [len(group) for group in groups][::3] == [0, 2000]
    assert 140 < len(groups[1]) < 260
    assert groups[1] < groups[2]
    assert groups[1] != {c for c in clients if in_rollout(c, Version("1.0.1"), 10)}


@pytest.mark.parametrize(
    ("os", "arch", "expected"),
    [
        ("windows", "amd64", True),
        ("Windows", None, True),
        ("linux", "x86_64", False),
        (None, "arm64", False),
        (None, None, True),
    ],
)
def test_compatibility(os: str | None, arch: str | None, expected: bool) -> None:
    assert is_compatible({"os": ["windows"], "arch": ["x86_64", "AMD64"]}, os, arch) is expected
    assert is_compatible(None, os, arch)
