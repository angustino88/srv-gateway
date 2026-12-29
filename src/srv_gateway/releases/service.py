"""Releases of one application, as seen by one client."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..core import metrics
from ..core.crypto import SecretBox
from ..core.errors import InvalidRequest, NotFound, Unauthenticated
from ..core.tokens import AUDIENCE_DOWNLOAD, TokenSigner
from ..core.versioning import Version, update_type
from ..db.models import App, Channel, Client, PackageSource, utcnow
from ..db.session import Database
from ..identity.service import IdentityService, Principal, get_app
from ..settings import Settings
from .catalog import CLIENT_REFRESH_MAX_AGE, Catalog, Release, ReleaseIndex
from .policy import ChannelPolicy, Decision, allowed_versions, channel_head, decide, is_compatible
from .source import Source
from .store import ArtifactStore, CachedFile, LiveStream

DEFAULT_CHANNEL = "stable"


def credential_context(app: App, field: str) -> str:
    return f"app:{app.id}:package:{field}"


@dataclass(frozen=True)
class Download:
    url: str
    token: str | None
    expires_in: int | None


@dataclass(frozen=True)
class UpdateCheck:
    channel: str
    current: Version | None
    decision: Decision
    release: Release | None
    download: Download | None
    versions: list[Version]


class ReleaseService:
    def __init__(
        self,
        db: Database,
        catalog: Catalog,
        store: ArtifactStore,
        box: SecretBox,
        signer: TokenSigner,
        identity: IdentityService,
        settings: Settings,
    ) -> None:
        self._db = db
        self._catalog = catalog
        self._store = store
        self._box = box
        self._signer = signer
        self._identity = identity
        self._settings = settings

    # ---------------------------------------------------------------- lookups

    def source_of(self, app: App) -> Source:
        package = app.package
        if package is None:
            raise NotFound(f"{app.slug} has no package source.", code="package_source_missing")
        return Source(
            app=app.slug,
            base_url=package.base_url,
            repository=package.repository,
            package_name=package.package_name,
            metadata_dir=package.metadata_dir,
            package_dir=package.package_dir,
            signature_mode=package.signature_mode,  # type: ignore[arg-type]  # validated on write
            public_keys=tuple(package.public_keys),
            delivery=package.delivery,  # type: ignore[arg-type]
            username=package.username,
            credential=self._open(app, package, "credential"),
            direct_credential=self._open(app, package, "direct_credential"),
        )

    def _open(self, app: App, package: PackageSource, field: str) -> str:
        sealed = getattr(package, f"{field}_encrypted")
        return self._box.decrypt(sealed, credential_context(app, field)) if sealed else ""

    async def load(self, app_slug: str, channel: str | None = None) -> tuple[Source, ChannelPolicy]:
        async with self._db.sessions() as session:
            app = await get_app(session, app_slug, with_package=True)
            policy = await load_policy(session, app, channel or DEFAULT_CHANNEL)
        return self.source_of(app), policy

    async def index(self, source: Source, *, fresh: bool = False) -> ReleaseIndex:
        return await self._catalog.index(source, max_age=0 if fresh else None)

    async def release(self, source: Source, version: Version) -> Release:
        return await self._catalog.release(source, version)

    async def list_versions(self, app: str, channel: str, *, refresh: bool = False) -> tuple[Source, list[Version]]:
        source, policy = await self.load(app, channel)
        index = await self._catalog.index(source, max_age=CLIENT_REFRESH_MAX_AGE if refresh else None)
        return source, allowed_versions(index, policy)

    async def details(self, source: Source, versions: list[Version]) -> list[Release]:
        return await self._catalog.releases(source, versions)

    async def visible(self, app: str, channel: str, version: Version | None) -> tuple[Source, Release]:
        """One release of a channel, or the release the channel points to when no version is given."""
        source, policy = await self.load(app, channel)
        index = await self._catalog.index(source)
        if version is None:
            version = channel_head(index, policy)
            if version is None:
                raise NotFound("No release is published.", code="no_release")
        elif version not in allowed_versions(index, policy):
            raise NotFound(f"Version {version} is not available.", code="version_not_found")
        return source, await self._catalog.release(source, version)

    # ---------------------------------------------------------------- update check

    async def check(
        self,
        principal: Principal,
        *,
        current: Version | None,
        base_url: str,
        channel: str | None = None,
        requested: Version | None = None,
        minimum: Version | None = None,
        allow_downgrade: bool = False,
        os: str | None = None,
        arch: str | None = None,
        refresh: bool = False,
    ) -> UpdateCheck:
        source, policy = await self.load(principal.app, channel or principal.channel)
        index = await self._catalog.index(source, max_age=CLIENT_REFRESH_MAX_AGE if refresh else None)
        versions = allowed_versions(index, policy)

        if requested is not None:
            if requested not in versions:
                raise NotFound(f"Version {requested} is not available.", code="version_not_found")
            available = current is None or (requested != current if allow_downgrade else requested > current)
            decision = Decision(
                requested, available, False, "update" if available else "up_to_date", update_type(current, requested)
            )
        else:
            decision = decide(
                index, policy, client_key=str(principal.client_id), current=current, allow_downgrade=allow_downgrade
            )
        if minimum is not None and decision.target is not None and decision.target < minimum:
            decision = Decision(decision.target, False, False, "up_to_date", decision.update_type)

        release = None
        if decision.target is not None:
            release = await self._catalog.release(source, decision.target)
            if not is_compatible(release.requires, os, arch):
                decision = Decision(None, False, False, "incompatible", None)
                release = None

        await self._note_version(principal, current)
        metrics.UPDATE_CHECKS.labels(principal.app, policy.name, decision.reason).inc()
        return UpdateCheck(
            channel=policy.name,
            current=current,
            decision=decision,
            release=release,
            download=self.download_for(source, release, principal, policy.name, base_url) if release else None,
            versions=versions,
        )

    async def _note_version(self, principal: Principal, current: Version | None) -> None:
        async with self._db.transaction() as session:
            await session.execute(
                update(Client)
                .where(Client.id == principal.client_id)
                .values(last_seen_at=utcnow(), **({"last_version": str(current)} if current else {}))
            )

    # ---------------------------------------------------------------- downloads

    def download_for(
        self, source: Source, release: Release, principal: Principal, channel: str, base_url: str
    ) -> Download:
        """Where to download a release. With proxy delivery the token opens this one file and nothing else."""
        if source.delivery == "direct":
            return Download(release.download_url, source.direct_credential or None, None)
        ttl = self._settings.download_token_ttl
        token = self._signer.issue(
            AUDIENCE_DOWNLOAD,
            str(principal.client_id),
            ttl,
            {
                "app": source.app,
                "ver": release.version,
                "sum": release.checksum,
                "chn": channel,
                "epoch": principal.epoch,
            },
        )
        url = f"{base_url}/v2/apps/{source.app}/releases/{release.version}/files/{release.filename}"
        return Download(url, token, ttl)

    async def open_file(
        self, app: str, version: Version, filename: str, token: str
    ) -> tuple[Release, CachedFile | LiveStream]:
        """Open a release file for the holder of a download token."""
        claims = self._signer.verify(token, AUDIENCE_DOWNLOAD)
        if claims.get("app") != app or claims.get("ver") != str(version):
            raise Unauthenticated("The token does not allow this download.", code="token_invalid")
        await self._identity.load_principal(claims["sub"], claims.get("epoch"))
        source, policy = await self.load(app, claims.get("chn"))
        if source.delivery != "proxy":
            raise NotFound("This application does not deliver files through the gateway.", code="not_proxied")
        if version in policy.blocked_versions:
            raise NotFound(f"Version {version} is not available.", code="version_not_found")
        release = await self._catalog.release(source, version)
        if release.checksum != claims.get("sum"):
            raise NotFound("This release was replaced. Check for updates again.", code="release_replaced")
        if release.filename != filename:
            raise NotFound()
        return release, await self._store.open(source, release)


async def load_policy(session: AsyncSession, app: App, name: str) -> ChannelPolicy:
    row = await session.scalar(select(Channel).where(Channel.app_id == app.id, Channel.name == name))
    if row is None:
        if name == DEFAULT_CHANNEL:
            return ChannelPolicy()
        raise InvalidRequest(f"There is no channel {name[:32]!r}.", code="unknown_channel")
    return ChannelPolicy(
        name=row.name,
        include_prerelease=row.include_prerelease,
        pinned_version=Version.parse(row.pinned_version),
        minimum_version=Version.parse(row.minimum_version),
        blocked_versions=frozenset(version for text in row.blocked_versions if (version := Version.parse(text))),
        rollout_percent=row.rollout_percent,
    )
