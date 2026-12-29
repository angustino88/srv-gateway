"""Builds the services of one gateway process."""

from __future__ import annotations

import httpx

from .core.cache import Backend, create_backend
from .core.crypto import SecretBox
from .core.keys import load_keys
from .core.tokens import TokenSigner
from .db.session import Database
from .identity.service import IdentityService
from .releases.artifactory import Artifactory
from .releases.catalog import Catalog
from .releases.service import ReleaseService
from .releases.store import ArtifactStore
from .services.config import ConfigService
from .services.limits import Limiter
from .services.mail import Mailer
from .services.otp import OtpService
from .settings import Settings


class Container:
    def __init__(self, settings: Settings, *, upstream: httpx.AsyncBaseTransport | None = None) -> None:
        """``upstream`` replaces the network connection to Artifactory in tests."""
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        box, signer = load_keys(settings)
        self.settings = settings
        self.box: SecretBox = box
        self.signer: TokenSigner = signer
        self.db = Database(settings.sqlalchemy_url)
        self.cache: Backend = create_backend(settings.redis_url.get_secret_value())
        self.artifactory = Artifactory(
            timeout=settings.upstream_timeout, ca_file=settings.upstream_ca_file, transport=upstream
        )
        limiter = Limiter(self.cache, settings.rate_limits_enabled)
        self.identity = IdentityService(self.db, signer, limiter, settings)
        self.config = ConfigService(self.db, box)
        self.mailer = Mailer(settings)
        self.otp = OtpService(self.db, box, self.config, self.mailer, limiter)
        self.store = ArtifactStore(
            self.artifactory,
            settings.artifact_cache_dir,
            max_bytes=settings.artifact_cache_max_bytes,
            max_file_bytes=settings.artifact_max_bytes,
        )
        self.releases = ReleaseService(
            self.db,
            Catalog(
                self.artifactory,
                self.cache,
                ttl=settings.metadata_ttl,
                stale_ttl=settings.metadata_stale_ttl,
                cooldown=settings.upstream_cooldown,
            ),
            self.store,
            box,
            signer,
            self.identity,
            settings,
        )

    async def close(self) -> None:
        await self.store.close()
        await self.artifactory.close()
        await self.cache.close()
        await self.db.close()
