# API for deployed agents

`/api/{app}/...` keeps the contract of the previous gateway, for any application. Use the
[current API](api-v2.md) for new clients.

| Request | Answer | Scope |
| --- | --- | --- |
| `POST login` `{username, password?}` | `{username, access, refresh}` | |
| `POST token/refresh` `{refresh}` | `{access, refresh}` | |
| `GET prod-server-config` | `{frontend_url, backend_url, api_key}` | `config:read` |
| `GET otp-master-code` | `{otp_code}` | `secret:read` |
| `GET safe-mode-status` | `{safe_mode_enabled}` | `config:read` |
| `POST send-otp` `{username, otp}` | `{message}` | `otp:send` |
| `GET package/latest` | one package | `package:read` |
| `GET package/list` | packages, newest first | `package:read` |
| `GET`, `POST package/update` | update check | `package:read` |

`password` is the client secret. Without it, sign-in works only where the application allows passwordless sign-in,
and only from the listed networks. A computer that has a secret must use it.

`package/update` accepts `current_version`, `requested_version`, `min_version`, `allow_downgrade`, `force_refresh`,
`include_versions_list` and `compact`.

## What differs from the previous gateway

Differences the agent benefits from:

- `login` always answers 200. The first login of a computer used to answer 201, which the agent treats as a failure.
- `latest_version` is the release this computer should run. The agent installs whatever is newer than its own
  version, so a release that is held back is not reported at all.
- A recalled version is replaced by an older one: `update_available` is `true` and `update_type` is `downgrade`.
- Versions are sorted as numbers: 2.10.0 is newer than 2.9.0.

Differences that matter to other clients:

- `token/refresh` also returns a new `refresh`. The old one stops working after 30 seconds. The agent handles both.
- `login` with a password and an unknown name answers 401. It no longer creates the computer.
- `requested_version` that does not exist answers 404. It used to fall back to the latest version silently.
- `download_url` points at the gateway, and `download_token` opens only that file. With `delivery: direct` both refer
  to Artifactory, as before.
- `signature_valid` is the result of a real check, and is left out when the check is turned off. A failed check
  answers 400 with `signature_valid: false`.
- `api_key` is empty without the scope `secret:read`.
- A wrong Artifactory credential answers 502, and an outage 503 when nothing is cached. Both used to be 401 or 500.
- Missing configuration is returned as an empty string, not as an example value.
- Errors are `{"error": ..., "detail": ..., "code": ...}`.
- The field `cached` and the unauthenticated token list are gone.
