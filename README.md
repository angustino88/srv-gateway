# srv-gateway

One gateway for all desktop tools and agents. It provides:

- **Software updates** from Artifactory: signed release index, channels, staged rollout, recall, and downloads
  through a cache, so devices never hold an Artifactory credential.
- **Identity**: every device has its own secret, short-lived tokens and only the access it needs.
- **Remote configuration**: settings, encrypted secrets, safe mode.
- **One-time passcodes** by mail, created and checked on the server.
- **Access to other internal services**: the edge proxy asks the gateway who is calling.
- **Administration**: console, API, command line, and an audit log.

An application is data, not code. Adding one takes a YAML file or a few minutes in the console.

Deployed Lab Mango agents work without a change: `/api/lab-mango/...` keeps their contract
([docs/api-v1.md](docs/api-v1.md)).

## Try it

Needs [uv](https://docs.astral.sh/uv/). Uses SQLite, creates its own keys in `var/`.

```bash
uv sync
uv run gatewayctl db upgrade
uv run gatewayctl operator create admin
uv run gatewayctl serve --reload
```

The console is at <http://localhost:8000/console/>, the API reference at <http://localhost:8000/docs>.

To load an application, copy `apps/lab-mango.example.yaml` to `apps/lab-mango.yaml`, adjust it, then:

```bash
uv run gatewayctl app apply apps/lab-mango.yaml
uv run gatewayctl app check lab-mango
```

`app check` reads the releases from Artifactory and reports every problem a client would run into.

## Deploy

`compose.yaml` runs the complete stack on one host: Traefik, gateway, PostgreSQL, Valkey.
[docs/operations.md](docs/operations.md) covers setup, the move from the previous gateway, key rotation, backup
and monitoring.

## Develop

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest -n auto
```

The tests use SQLite and an in-process cache. CI also runs them on PostgreSQL and Valkey, and starts the whole
stack. To do the same locally, set `TEST_DATABASE_URL` and `TEST_REDIS_URL`; **that database is emptied**.

| Path | Content |
| --- | --- |
| `src/srv_gateway/api` | HTTP: `v1.py` for deployed agents, `v2/` for everything new |
| `src/srv_gateway/identity` | Clients, enrollment, tokens, operators |
| `src/srv_gateway/releases` | Artifactory, signatures, release policy, download cache |
| `src/srv_gateway/services` | Configuration, passcodes, mail, management, audit |
| `src/srv_gateway/console` | Operator console: static files, no build step |
| `deploy/` | Traefik configuration, secret generator |

## Documentation

- [Architecture](docs/architecture.md)
- [API for new clients](docs/api-v2.md)
- [API for deployed agents](docs/api-v1.md)
- [Publishing releases](docs/publishing.md)
- [Operations](docs/operations.md)
- [Security](docs/security.md)
- [Design decisions](docs/decisions.md)
