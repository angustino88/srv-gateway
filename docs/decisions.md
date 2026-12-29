# Design decisions

## 1. A service in Python with FastAPI, not a generic API gateway

Products such as Kong or Traefik route, authenticate and limit requests. They do not know releases, channels or device
enrollment, which is most of what this gateway does. So the logic is a service, and a standard proxy (Traefik) does the
generic part in front of it.

Python because the tools and the people who maintain them already use it, together with uv, ruff and Pydantic. The load is
small and waits mostly on the network, where asynchronous Python is sufficient (see
[capacity](architecture.md#capacity)). FastAPI validates every input and generates the API reference; its OpenTelemetry
support is built in.

## 2. The old contract stays, beside a new one

Agents update themselves *through* the gateway. A gateway they cannot talk to could never deliver the fix. `/api/{app}`
therefore keeps their contract and only adapts it to the same services `/v2` uses. It can be removed when
`gateway_http_request_duration_seconds` shows no more requests to it.

## 3. Downloads go through the gateway

The previous gateway gave every client the Artifactory credential. Now clients get a token for one file. This also allows
one check of each file before it reaches anyone, and one transfer from Artifactory per release and host. The price is
that the gateway carries the traffic. `delivery: direct` remains for clients that cannot verify its certificate yet.

## 4. Tokens are checked against the database

Signed tokens could be trusted until they expire. The gateway looks the client up anyway, so a revoked client loses access
at once. That costs one indexed query. Services behind the proxy get the same guarantee, because the proxy asks the
gateway. Refresh tokens rotate, as [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html) requires for clients that cannot
keep their tokens bound to a key.

## 5. The signed index is extended, not replaced

[The Update Framework](https://theupdateframework.io/) solves this problem completely, but would need new tools in every
build and new keys. `metadata_sha256` closes the largest gap with one optional field. Next steps in the same direction
would be a version counter and an expiry date in the index.

## 6. The console has no build step

It is one page, one script and one style sheet, served by the gateway. No Node.js, no dependencies to update, and a content
policy that forbids everything else.

## 7. Artifactory access tokens, not API keys

JFrog has [ended API keys](https://docs.jfrog.com/user-management/docs/api-key.md): new ones cannot be created since version
7.98. The gateway sends the credential as a bearer token, or with a user name as basic authentication.
