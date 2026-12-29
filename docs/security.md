# Security

## What protects what

| Threat | Protection |
| --- | --- |
| Someone claims to be a computer | One secret per device, stored as a hash. Passwordless sign-in is off by default and bound to networks |
| A stolen token | Access tokens last one hour; refresh tokens work once, and reuse ends the session |
| A lost or retired computer | Disabling it takes effect at the next request |
| A changed release in Artifactory | Signed index, checksum of the metadata in the index, checksum of the package |
| A leaked Artifactory credential | Devices never receive it. It is encrypted, and never shown again, not even to admins |
| A copy of the database | Secrets are encrypted with AES-256-GCM, bound to their application and name; tokens and passwords are hashed |
| Metadata that points elsewhere | Download addresses must stay on the configured host and path; redirects do not carry the credential |
| Guessing passwords and codes | Rate limits per name and address; five attempts per passcode |
| A bad release | Staged rollout, recall |
| Script injection in the console | Content policy without inline scripts; values are only ever inserted as text |
| An operator's mistake or misuse | Roles, and an audit log of every change |

## Known limits

- **Passwordless sign-in is weak by design.** While it is on, any device in the listed networks can sign in under any name
  that has no secret yet. With `secret:read` it can also read the OTP master code and the server API key. It exists
  because deployed agents have no secret. Turn it off as described in [operations](operations.md#moving-from-the-previous-gateway).
- **`send-otp` of the first API version** mails a code that the client chose. The gateway cannot verify it. New clients
  should use the challenges of the [current API](api-v2.md#one-time-passcodes).
- **Replay of an old index.** The index has no expiry or counter. Someone who can write to the repository can put back an
  older, correctly signed index and so hide a new release. Devices do not go back to an older version because of it.
- **Rate limits are counted per replica while Valkey is down.** Clients keep working; an attacker gets as many times the
  limit as there are replicas.
- **Without `metadata_sha256`** the signature does not cover package checksums. See [publishing](publishing.md).

## Rules for this repository

Secrets, certificates and real application manifests are ignored by git. Keep internal host names out of it as well.
