# Architecture

```mermaid
flowchart LR
  A[Agents and tools] -->|HTTPS| P[Traefik]
  O[Operators] -->|console| P
  P --> G[Gateway replicas]
  P -.->|may this caller pass?| G
  P --> S[Other internal services]
  G --> D[(PostgreSQL)]
  G --> V[(Valkey)]
  G -->|read-only token| R[Artifactory]
  G --> M[Mail server]
```

**Traefik** terminates TLS and routes. For other internal services it first asks the gateway
(`/v2/auth/verify`), then passes the caller's identity on in `X-Gateway-*` headers.

**The gateway** is stateless apart from a disk cache of downloads. Run as many replicas as needed.

**PostgreSQL** holds applications, clients, settings and the audit log. It is the only state that needs a backup.

**Valkey** holds cached release metadata and rate limits. When it is unreachable, each
replica continues with a cache and rate limits of its own, and `/readyz` reports `"cache": "degraded"`.

## An update

1. A client sends its version to `updates/check` (or `package/update` in the first API version).
2. The gateway reads `index.json` from Artifactory, or its copy when that is younger than 60 seconds, and verifies
   the signature.
3. The policy of the client's channel picks one release ([rules](#release-policy)).
4. The answer names the release, its checksum and a download address on the gateway, with a token that opens only
   that file for 12 hours.
5. The first download of a file streams it from Artifactory and stores it at the same time. Others that arrive
   meanwhile share the transfer. Later ones come from disk.

The last 64 KiB of a file are held back until its checksum is verified, so a corrupted file never arrives complete.

When Artifactory is unreachable, the last good metadata is served for up to seven days, and cached files can still
be downloaded. A bad signature is different: it stops updates at once.

## Release policy

Each application has channels; `stable` always exists. A client belongs to one channel.

| Setting | Effect |
| --- | --- |
| Pinned version | Delivers exactly this version |
| Include prereleases | Offers versions such as `3.1.0-rc1` |
| Rollout share | Part of the devices that get the newest release; the others are offered the one before it |
| Minimum version | Older devices must update, whatever the rollout share |
| Recalled versions | Never delivered. Devices that run one go back to the newest allowed release |

Without a pin, `stable` follows `latest` of the index. Channels with prereleases follow the highest version.

The rollout group is derived from the client and the version. Raising the share only adds devices, and every
release starts with a different group.

## Identity

| Credential | Lifetime | Use |
| --- | --- | --- |
| Enrollment token | hours to days, limited uses | An installer exchanges it for a client secret |
| Client secret | until replaced | Signs in |
| Refresh token | 7 days, works once | Renews access without the secret |
| Access token | 1 hour | Calls the API. Signed with Ed25519; services can verify it with `/.well-known/jwks.json` |
| Download token | 12 hours | Opens one file |
| Operator token | 8 hours | Console and admin API |

Every request also checks the client in the database, so disabling a client or changing its access takes effect at
once and not when a token expires.

Scopes: `config:read`, `secret:read`, `package:read`, `otp:send`, and `service:<name>` for a service behind the proxy.

Operator roles: `viewer` reads, `operator` runs releases, plain settings and clients, `admin` also holds secrets,
package sources, access and accounts.

## Capacity

Measured on a 4-core machine that also ran PostgreSQL, Redis and the load generator, with one gateway process:
175 update checks per second (median 89 ms with 16 parallel callers), and 20 parallel downloads of a 60 MB file in
2.3 seconds with one transfer from Artifactory. An agent checks for updates once per hour, so one process has room
for far more devices than a department has. Run two or more replicas for availability, not for speed.
