# OIDC Bridge

[简体中文](README.zh-CN.md) · [Builds](https://github.com/rxrw/oidc-bridge/actions/workflows/image.yml) · [Container](https://github.com/rxrw/oidc-bridge/pkgs/container/oidc-bridge)

Give browser users a single sign-on experience without forking the application.
Originally built for Pocket ID, the bridge uses standard OpenID Connect discovery.
It is a **trusted reverse proxy**: login adapters need access to local credentials.
Prefer native OIDC when available. Experimental; not independently audited.

    Browser → HTTPS reverse proxy → OIDC Bridge → private application
                                       ↕
                               OIDC identity provider

## Two integration points

1. **Identity**: configure one HTTPS issuer per deployment, with a confidential client per host.
   Requires discovery, authorization code, PKCE S256, openid scope, signed ID tokens,
   nonce and stable sub. Use the exact issuer including any realm path or trailing slash.
   Pocket ID was the original target. Keycloak and other compatible providers are
   candidates, not a tested compatibility list. OAuth-only providers are not supported.
2. **Application**: select a compiled adapter per host. No runtime code downloads.

| Mode | Behavior | Owner fields beyond the example |
|---|---|---|
| gate | OIDC access check only; no identity headers or app login | none |
| metabase | Creates and binds a Metabase session | Username, Password |
| dify | Console cookies and refresh rotation (1.20.0 protocol) | Username (email), Password |
| ragflow | User console, server-side token, requires JS/localStorage (v1.0.0 protocol) | Username (email), Password |
| skillhub | Hands off a verified native session; **not a perimeter gate** | Username, Password, UserID |

## Run one application

Register the exact callback **https://app.example.org/_pocket/callback**.
Keep the legacy path even when upgrading from Pocket Bridge. Restrict the client
at the IdP. Copy config.example.json outside the checkout; replace every placeholder.
Owner is the case-sensitive subject for this client, not an email. Site and Backend
are origins without paths or trailing slashes. Point Backend to the private web
frontend including API routes, not the public bridge URL. Use TLS or a trusted network.

```sh
export BRIDGE_CONFIG=/srv/oidc-bridge/app.json
export BRIDGE_NETWORK=private BRIDGE_ALIAS=oidc-bridge
# Existing Docker network shared with the proxy and backend.
# Make the file readable only by the container UID (default 65532, mode 0600).
docker compose -p oidc-bridge up -d
```

Route all paths to http://oidc-bridge:8080 on that network. Preserve Host and Origin,
terminate TLS, deny direct backend access and redact query strings, path secrets,
headers and bodies from logs. Check anonymous HTML redirects, denied callbacks,
real user identity, refresh and logout before removing the previous route.
Keep an emergency admin path on a restricted network. Pin image digests in production.

## One container with a management UI

Create admin.json as a separate gate client with its own Site, callback and Owner,
and Backend http://unused.invalid. Use identical Issuer, DNS and IssuerDial across
files. Route each distinct host to the same container. Example for Linux:
```sh
cd /srv/oidc-bridge
umask 077
mkdir -m 700 state
# First install only. Never overwrite an existing key.
( set -C; openssl rand 32 > bridge.key ) || exit 1
chown 65532:65532 bridge.key state admin.json app.json
docker run -d --name oidc-bridge --network private --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  -v "$PWD/admin.json:/run/admin.json:ro" -v "$PWD/app.json:/run/app.json:ro" \
  -v "$PWD/bridge.key:/run/bridge.key:ro" -v "$PWD/state:/state" \
  ghcr.io/rxrw/oidc-bridge:latest /run/admin.json /run/app.json
```
Append mounts and arguments for more apps. Only the admin owner manages grants.
The Tabler UI (Chinese) shows sessions and pauses new sign-ins. Map an exact app
sub to an existing local account; leave the password blank for first-use enrollment.
Never grant aliases of privileged accounts. Gate has no additional account bindings.
Owner secrets remain in private JSON; additional grants are encrypted in state/grants.enc.
Back up the key separately. Never reuse state across issuers, reassigned hosts or
changed client identities. Host, backend and client configuration is file-based.

## Security boundaries

- One process, one trust boundary. In-memory bridge sessions last up to two hours;
  restart clears them. No clustering or instant IdP revocation. Same-origin POST
  /_pocket/logout ends the bridge session only. Revocation cannot invalidate
  external tokens or native SkillHub sessions. SkillHub retains local login
  at /login?local=1 and native API/device routes.
- Gate preserves application authorization headers. Do not trust inbound identity headers.
  Keep machine endpoints separately protected. Selected non-browser Dify MCP and
  API-key requests and RAGFlow API-key requests pass through to upstream authentication;
  do not rely on browser checks to secure those paths. Protect MCP URLs as secrets.
- Verify ragflow-public.pem against your target frontend before use. Dify Base64
  is not encryption. Use dedicated least-privilege accounts and host-only cookies.
  Verify the upstream version and actual logged-in account before rollout.

## Development

Go version: see go.mod. Run `make test` (module verification, vet, race tests).
For local Docker builds run `make image CA=/etc/ssl/certs/ca-certificates.crt`
(on macOS omit CA), then set BRIDGE_IMAGE=oidc-bridge:local for Compose.
PRs test and cross-compile; main publishes latest and immutable-by-convention SHA
tags, and v-prefixed tags publish version tags to GHCR for linux/amd64 and linux/arm64.

Implement adapter in adapter.go and register a factory in connectors.go. Both
owner and delegated login use this registry. Review request routing, token rotation,
logout and special native paths in main.go and apps.go; add mocked tests for
wrong identity, session isolation and logout. Rebuild to install. Standard IdPs
need configuration only; identity discovery is separate in identity.discover.

MIT for project code. Embedded Tabler: see ui/LICENSE-Tabler. The RAGFlow public
key is interoperability data, not a private credential.
