# API for new clients

The complete reference is at `/docs` of a running gateway. This page shows the usual sequence.

Errors are [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problems. `code` is stable and meant for programs;
`detail` is for people; `request_id` finds the request in the logs.

## Enroll once, at installation

```http
POST /v2/auth/enroll
{"app": "lab-mango", "client": "PC-LAB-001", "enrollment_token": "gwe_..."}

201 {"client": "PC-LAB-001", "client_secret": "gws_...", "scope": "config:read package:read", "channel": "stable"}
```

The secret is shown once. Keep it in the credential store of the operating system.

## Sign in

```http
POST /v2/auth/token
{"grant_type": "client_secret", "app": "lab-mango", "client": "PC-LAB-001", "client_secret": "gws_..."}

200 {"access_token": "...", "refresh_token": "gwr_...", "expires_in": 3600, ...}
```

Renew with `{"grant_type": "refresh_token", "app": "lab-mango", "refresh_token": "gwr_..."}`. A refresh token works
once; store the new one. Using an old one again ends the session, because it looks like a stolen token. Repeats
within 30 seconds are accepted, so parallel requests and lost answers do no harm.

All following calls need `Authorization: Bearer <access_token>`.

## Configuration

`GET /v2/apps/{app}/config` returns all settings that are not secret, with an `ETag`. Send it back in
`If-None-Match`; the answer is `304` while nothing changed.

`GET /v2/apps/{app}/secrets/{key}` returns one secret and needs `secret:read`.

## Updates

```http
POST /v2/apps/lab-mango/updates/check
{"current_version": "2.9.0", "os": "windows", "arch": "AMD64"}

200 {
  "update_available": true, "mandatory": false, "reason": "update", "target_version": "3.0.0",
  "release": {"version": "3.0.0", "checksum": "...", "checksum_algorithm": "sha256", "size_bytes": 7000000, ...},
  "download": {"url": "https://.../v2/apps/lab-mango/releases/3.0.0/files/LabMango-3.0.0.zip", "token": "..."}
}
```

`reason` is `update`, `mandatory`, `recalled`, `rollout_pending`, `incompatible`, `up_to_date` or `no_release`.
With `recalled`, `target_version` can be older than the installed version. Install it.

Download with `Authorization: Bearer <download token>`. Once a file is cached, `Range` requests can resume a
broken download. Always compare the checksum before installing.

## One-time passcodes

`POST /v2/apps/{app}/otp/challenges` with `{"username": "abc1xyz"}` mails a code and returns a `challenge_id`.
`POST /v2/apps/{app}/otp/challenges/{challenge_id}/verify` with `{"code": "123456"}` answers `{"verified": true}` or
`false`. The code never passes through the client that asks for it. A challenge allows five attempts and works once.

## Services behind the proxy

A service that Traefik protects with `/v2/auth/verify?scope=service:reports` receives `X-Gateway-App`,
`X-Gateway-Client`, `X-Gateway-Client-Id` and `X-Gateway-Scopes`. See
`deploy/traefik/internal-service.example.yaml`.
