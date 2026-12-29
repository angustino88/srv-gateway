"""``gatewayctl``: run and set up the gateway."""

from __future__ import annotations

import asyncio
import getpass
import sys
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, NoReturn

import typer
from pydantic import SecretStr, ValidationError
from sqlalchemy import select

from .container import Container
from .core.errors import GatewayError
from .core.keys import generate_encryption_key
from .core.logging import configure_logging
from .core.tokens import generate_signing_key
from .core.versioning import Version
from .db.migrate import upgrade
from .db.models import App
from .releases.policy import channel_head
from .services.management import EnrollmentSpec, Management, OperatorPatch, OperatorSpec, Role
from .services.manifest import apply_manifest, load_manifest
from .settings import get_settings

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Run and set up the service gateway.")
db_app = typer.Typer(no_args_is_help=True, help="Database schema.")
keys_app = typer.Typer(no_args_is_help=True, help="Key material.")
operator_app = typer.Typer(no_args_is_help=True, help="People who manage the gateway.")
apps_app = typer.Typer(no_args_is_help=True, help="Applications served by the gateway.")
app.add_typer(db_app, name="db")
app.add_typer(keys_app, name="keys")
app.add_typer(operator_app, name="operator")
app.add_typer(apps_app, name="app")


@app.callback()
def _setup() -> None:
    # Problems go to standard error; standard output only carries what a command prints.
    configure_logging("WARNING", "console", sys.stderr)


def _fail(message: str) -> NoReturn:
    typer.secho(message, fg=typer.colors.RED, err=True)
    raise typer.Exit(1)


def _run[T](action: Callable[[Container], Coroutine[Any, Any, T]]) -> T:
    async def main() -> T:
        container = Container(get_settings())
        try:
            return await action(container)
        finally:
            await container.close()

    try:
        return asyncio.run(main())
    except GatewayError as exc:
        _fail(exc.detail)
    except ValidationError as exc:
        _fail("\n".join(f"{'.'.join(map(str, error['loc']))}: {error['msg']}" for error in exc.errors()))
    except (ValueError, OSError) as exc:
        _fail(str(exc))


@asynccontextmanager
async def _manage(container: Container) -> AsyncIterator[Management]:
    async with container.db.transaction() as session:
        yield Management(session, container.box, f"cli:{getpass.getuser()}")


@app.command()
def serve(
    host: str = "0.0.0.0",  # noqa: S104 - the container's own network namespace
    port: int = 8000,
    reload: Annotated[bool, typer.Option(help="Restart on code changes (development).")] = False,
) -> None:
    """Run the gateway. Start more replicas for more capacity; each process keeps its own metrics."""
    import uvicorn

    uvicorn.run(
        "srv_gateway.main:create_app",
        factory=True,
        host=host,
        port=port,
        reload=reload,
        access_log=False,
        log_config=None,
        server_header=False,
        proxy_headers=False,  # applied inside the app, from GATEWAY_TRUSTED_PROXIES
        timeout_graceful_shutdown=30,
    )


@db_app.command("upgrade")
def db_upgrade() -> None:
    """Create or update the database schema."""
    upgrade()
    typer.echo("The database schema is up to date.")


@keys_app.command("encryption")
def keys_encryption(kid: Annotated[str, typer.Argument(help="Name of the key.")] = "k1") -> None:
    """Print a new value for GATEWAY_ENCRYPTION_KEYS."""
    typer.echo(generate_encryption_key(kid))


@keys_app.command("signing")
def keys_signing() -> None:
    """Print a new Ed25519 key for GATEWAY_SIGNING_KEYS."""
    typer.echo(generate_signing_key(), nl=False)


@keys_app.command("reencrypt")
def keys_reencrypt() -> None:
    """Re-encrypt stored secrets with the first key of GATEWAY_ENCRYPTION_KEYS."""

    async def action(container: Container) -> int:
        async with _manage(container) as manage:
            return await manage.reencrypt()

    typer.echo(f"{_run(action)} values re-encrypted.")


def _read_password(from_stdin: bool) -> SecretStr:
    if from_stdin:
        return SecretStr(sys.stdin.readline().rstrip("\n"))
    return SecretStr(typer.prompt("Password", hide_input=True, confirmation_prompt=True))


PasswordStdin = Annotated[bool, typer.Option("--password-stdin", help="Read the password from standard input.")]


@operator_app.command("create")
def operator_create(
    username: str,
    role: Annotated[str, typer.Option(help="viewer, operator or admin")] = "admin",
    password_stdin: PasswordStdin = False,
) -> None:
    """Create an account for the console and the admin API."""
    password = _read_password(password_stdin)

    async def action(container: Container) -> None:
        checked: Role = role  # type: ignore[assignment]  # validated by the model
        async with _manage(container) as manage:
            await manage.create_operator(OperatorSpec(username=username, password=password, role=checked))

    _run(action)
    typer.echo(f"Operator {username} created with the role {role}.")


@operator_app.command("set-password")
def operator_set_password(username: str, password_stdin: PasswordStdin = False) -> None:
    """Replace a password and end the operator's sessions."""
    password = _read_password(password_stdin)

    async def action(container: Container) -> None:
        async with _manage(container) as manage:
            await manage.update_operator(username, OperatorPatch(password=password))

    _run(action)
    typer.echo(f"Password of {username} changed.")


@apps_app.command("apply")
def app_apply(manifest: Annotated[Path, typer.Argument(exists=True, dir_okay=False)]) -> None:
    """Create or update an application from a YAML manifest."""

    async def action(container: Container) -> tuple[str, bool]:
        spec = load_manifest(manifest)
        async with _manage(container) as manage, container.db.sessions() as session:
            exists = await session.scalar(select(App.id).where(App.slug == spec.slug)) is not None
            await apply_manifest(manage, spec, exists=exists)
        return spec.slug, exists

    slug, existed = _run(action)
    typer.echo(f"Application {slug} {'updated' if existed else 'created'}.")


@apps_app.command("check")
def app_check(slug: str) -> None:
    """Read an application's releases from Artifactory and report problems before clients see them."""

    async def action(container: Container) -> bool:
        source, policy = await container.releases.load(slug)
        index = await container.releases.index(source, fresh=True)
        typer.echo(f"index.json: {len(index.versions)} versions, latest {index.latest}, signature {index.signature}")
        head = channel_head(index, policy)
        typer.echo(f"stable points to {head}")
        healthy = head is not None
        for entry in index.versions:
            try:
                release = await container.releases.release(source, Version(entry.version))
                pinned = "covered by the signature" if release.metadata_pinned else "not covered by the signature"
                typer.echo(f"  {entry.version}: {release.filename}, checksum {pinned}")
            except GatewayError as exc:
                healthy = False
                typer.secho(f"  {entry.version}: {exc.detail}", fg=typer.colors.RED)
        return healthy

    if not _run(action):
        raise typer.Exit(1)


@apps_app.command("enrollment-token")
def app_enrollment_token(
    slug: str,
    uses: Annotated[int, typer.Option(help="How many devices may enroll with it.")] = 1,
    hours: Annotated[int, typer.Option(help="Lifetime in hours.")] = 24,
    scope: Annotated[list[str] | None, typer.Option(help="Repeat for several scopes.")] = None,
    description: str = "",
) -> None:
    """Print a token that lets devices obtain their own secret."""

    async def action(container: Container) -> str:
        spec: dict[str, Any] = {"max_uses": uses, "expires_in_hours": hours, "description": description}
        if scope:
            spec["scopes"] = scope
        async with _manage(container) as manage:
            _, secret = await manage.create_enrollment_token(await manage.app(slug), EnrollmentSpec(**spec))
        return secret

    typer.echo(_run(action))


if __name__ == "__main__":
    app()
