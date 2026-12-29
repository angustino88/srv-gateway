# Operations

## First deployment

One Linux host with Docker, reachable by the clients.

1. Copy `.env.example` to `.env` and set `GATEWAY_HOST`. Set `ADMIN_NETWORKS` to the networks that may open the console.
2. Create keys and passwords, then back up `deploy/secrets/`:

   ```bash
   ./deploy/init-secrets.sh
   ```

3. Put the certificate chain in `deploy/certs/tls.crt` and its key in `deploy/certs/tls.key`.
4. For passcodes, set the mail server in `.env` and write its password to `deploy/secrets/gateway_smtp_password`.
5. Start:

   ```bash
   docker compose up --detach --build --wait
   ```

6. Create the first operator:

   ```bash
   docker compose exec gateway gatewayctl operator create admin
   ```

7. Open `https://<host>/console/` and add the application, or apply a manifest.

Behind a proxy that inspects TLS, build the image with its certificate:
`docker build --secret id=build_ca,src=company-ca.pem -t srv-gateway:local .` If Artifactory uses an internal
certificate authority, mount its certificate and set `GATEWAY_UPSTREAM_CA_FILE`.

**Client addresses.** Passwordless sign-in depends on them. Docker on Linux passes them on. Docker Desktop and rootless
Docker do not. If another load balancer stands in front, list it under `trustedIPs` in `deploy/traefik/traefik.yaml`.
Check the address shown in the console next to a client you know.

## Moving from the previous gateway

The new gateway has its own database. Nothing is imported: computers appear when they first sign in.

The gateway address, including the port, is built into every installed agent. Agents released before the setting
`LABMANGO_SERVICE_GATEWAY_URL` existed know no other address. Keep the old gateway running until they are updated,
because they can get that update only from there.

1. Deploy under a new host name. Apply the manifest and run `app check`.
2. **Check downloads from a test computer.** The deployed agent does not verify certificates for API calls, but it does
   for downloads, against the public certificate authorities in Python. With a certificate from an internal authority,
   downloads from the gateway fail. Either use a publicly trusted certificate, or set `delivery: direct` with a read-only
   token until the agent trusts your authority. Agents that know `LABMANGO_SERVICE_GATEWAY_URL` also use `tls.ca_bundle`
   of their settings for downloads.
3. Publish an agent release that knows the setting, **through the old gateway**, and wait until the computers run it.
4. Move one computer first: set the machine-wide variable as an administrator
   (`setx /M LABMANGO_SERVICE_GATEWAY_URL "https://gateway.example.com"`), restart the agent, and watch it sign in, sync
   and update. Then set the variable on the other computers, or build the new address into the next agent release and
   publish that through the old gateway too. Tokens of the old gateway are refused once, and the agents sign in again by
   themselves. Switch the old gateway off when no computer calls it any more.
5. Replace the Artifactory key, the server API key and the OTP master code. The previous gateway gave them to anyone who
   sent a computer name, so treat them as known.
6. Give the agents their own secrets (enrollment). Then remove `secret:read` from passwordless access, and finally turn
   passwordless sign-in off. The console shows a warning until then.

## Updating the gateway

```bash
git pull
docker compose up --detach --build --wait
```

Migrations run first, in their own container. Running downloads get 30 seconds to finish. More replicas:
`docker compose up --detach --scale gateway=2`. Replicas on one host share the download cache.

## Configuration

Settings are environment variables `GATEWAY_*`, or files of the same name in lower case in `GATEWAY_SECRETS_DIR`. All of
them, with defaults, are in [`settings.py`](../src/srv_gateway/settings.py). In production the gateway refuses to start
without `GATEWAY_DATABASE_URL`, `GATEWAY_REDIS_URL`, `GATEWAY_ENCRYPTION_KEYS`, `GATEWAY_SIGNING_KEYS` and
`GATEWAY_PUBLIC_URL`.

Settings of an application are data. These keys have a meaning to the gateway; all others are passed on to the clients:

| Key | Use |
| --- | --- |
| `server.frontend_url`, `server.backend_url`, `server.api_key` (secret) | `prod-server-config` of the first API version |
| `safe_mode.enabled` | `safe-mode-status` of the first API version |
| `otp.email_domain` | Passcodes for `abc1xyz` go to `abc1xyz@<domain>` |
| `otp.master_code` (secret) | Accepted in place of any mailed passcode. Each use is recorded in the audit log |

## Changing keys

**Encryption key** (secrets in the database). Put a new key in front, keep the old one:

```bash
docker compose exec gateway gatewayctl keys encryption k2
```

Write `k2:...,k1:...` to `deploy/secrets/gateway_encryption_keys`. Then restart the gateway and move the stored values:

```bash
docker compose restart gateway
```

```bash
docker compose exec gateway gatewayctl keys reencrypt
```

Remove `k1` from the file when that is done, and restart once more.

**Signing key** (tokens). `gatewayctl keys signing` prints a new one. Put it in front of the old key in
`gateway_signing_keys` and restart. Remove the old key after 12 hours, when the last download token has expired.

**Artifactory token.** Enter the new one in the console under Setup. Use a read-only access or reference token; JFrog is
retiring API keys.

## Backup

Back up two things, and keep them apart: the database, and `deploy/secrets/`. One is useless without the other.

```bash
docker compose exec -T database pg_dump --username=gateway --format=custom gateway > gateway.dump
```

To restore into an empty database:

```bash
docker compose exec -T database pg_restore --username=gateway --dbname=gateway --clean --if-exists < gateway.dump
```

## Monitoring

- `/livez`: the process answers. `/readyz`: the database answers too.
- `/metrics` on port 8000 of the gateway, for Prometheus. The proxy does not publish it. `GATEWAY_METRICS_TOKEN` adds a
  bearer token.
- Logs are JSON lines on standard output. Every answer has an `X-Request-ID` that finds its log lines.
- Traces: set `FASTAPI_OTEL_AUTO_CONFIGURE=true` and the standard `OTEL_*` variables.

Worth an alert:

| Metric | Meaning |
| --- | --- |
| `gateway_signature_failures_total` rises | Release metadata was changed after signing, or signed with an unknown key |
| `gateway_stale_metadata_total` rises | Artifactory is unreachable; old metadata is served |
| `gateway_artifact_fill_errors_total` rises | Packages cannot be fetched, or do not match their checksum |
| `gateway_cache_errors_total` rises | Valkey is unreachable; each replica uses its own cache and limits |
| `gateway_mail_total{result="error"}` rises | Passcodes are not delivered |

## Problems

| Symptom | Look at |
| --- | --- |
| Agents do not update | `gatewayctl app check <app>`, then the channel in the console: pin, rollout share, recalled versions |
| `network_not_allowed` at sign-in | The client's address in the log against the networks under Setup |
| Updates found, downloads fail | Certificate trust on the computer, see step 2 above |
| `artifact_checksum_mismatch` | The package was replaced after `meta.json` was written |
| `artifact_cache_failed` | Free space of the `gateway-data` volume; `GATEWAY_ARTIFACT_CACHE_MAX_BYTES` (20 GB) |
