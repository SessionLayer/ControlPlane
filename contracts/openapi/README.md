# OpenAPI contract

`openapi.yaml` is the **contract-first source of truth** for the SessionLayer
Control Plane REST surface. It is OpenAPI **3.1.0**.

## Contract-first, enforced

The spec is authored first; server and client code are **generated** from it,
and CI fails if the generated artifacts drift from the spec:

- **ControlPlane (Java):** `openapi-generator-maven-plugin` with the
  `spring` generator in reactive (`webflux`) mode produces API *interfaces* and
  *models*; controllers implement the interfaces. A drift between spec and code
  breaks the build.
- **Dashboard (TypeScript):** `openapi-typescript` produces types
  and `openapi-fetch` provides a typed client. `npm run generate:api` +
  `git diff --exit-code` is the CI drift check.

Error bodies are **RFC 9457** (`application/problem+json`, `ProblemDetails`),
`401`, `403`, `404` and `504` included. A problem's `type` is `about:blank`
unless the status code alone is ambiguous; [`problems.md`](problems.md) is the
catalog of the custom types, and the source of the pages their URIs resolve to
under `https://sessionlayer.github.io/problems/`. There are two documented
exceptions:

- `POST /v1/oauth2/token` answers `400` and `401` with the RFC 6749 §5.2 error
  object, because OAuth client libraries parse that shape.
- `POST /v1/bootstrap/claim`'s non-`200` responses are a plain
  `{"status": "..."}` object, matching `BootstrapService.ClaimOutcome` as
  actually implemented (`ControlPlane/.../bootstrap/BootstrapController.java`)
  rather than the platform's normal problem-document convention - a
  pre-existing inconsistency in that one handler, called out here rather than
  silently generalized away or silently left undocumented.

## Endpoints outside this contract (deliberate carve-outs)

Three `ControlPlane` routes are reachable but intentionally **not**
modeled here, so they never appear in the generated Java interfaces or the
TypeScript client:

- `GET /v1/auth/verify` and `GET /v1/auth/callback`
  (`web/AuthPagesController.java`) - server-rendered HTML pages (redirects
  and status pages) for the browser leg of the OIDC device/web-login flow.
  They return `text/html`, are navigated to directly by a browser (never
  called through `openapi-fetch`), and self-disable with a `404` page when
  OIDC is not configured (`!oidcProperties.isEnabled()`).
- `POST /v1/auth/backchannel-logout` (`web/BackchannelLogoutController.java`)
  - the OIDC Back-Channel Logout 1.0 IdP-to-RP webhook. Its request is
  `application/x-www-form-urlencoded` per that spec (not this contract's JSON
  convention), and its authentication is the signed `logout_token` JWT itself
  (verified via `idpJwtDecoder`), not a bearer scheme this contract
  declares.

These are protocol-mandated, unauthenticated-by-bearer-scheme endpoints whose
shape is fixed by OIDC/OIDC-BCL, not by this API - modeling them here would
either misrepresent them (forcing a JSON schema onto an HTML/form endpoint)
or add generated client code nothing consumes. Both are rate-limited
(`RateLimiter`) against enumeration/abuse. If either ever gains a JSON
response body or becomes something the Dashboard calls programmatically, it
belongs in `openapi.yaml` at that point.

`POST /v1/bootstrap/claim` is **not** a carve-out - it is a genuine JSON
operation and is documented in `openapi.yaml` like any other.

## Security schemes

The REST surface has two schemes, and every operation that is not public
accepts either:

- `oidcBearer` - OIDC/JWT bearer (the ID token is the authentication proof).
- `clientCredentials` - a bearer token from the OAuth 2.0 client-credentials
  token endpoint, `POST /v1/oauth2/token`, for machine consumers.

The token endpoint itself, its RFC 8414 metadata, the probes and the bootstrap
claim are public (`security: []`). A client authenticates to the token endpoint
the way OAuth defines, with `private_key_jwt`, `client_secret_basic` or
`client_secret_post`; that is OAuth client authentication on one endpoint, not
an API scheme.

REST does not accept client certificates. TLS terminates upstream of the
Control Plane, and mutual TLS is the scheme of the gRPC plane only
(`VERSIONING.md` §7).

HTTP Basic is not a scheme of this contract, and no operation declares it. The
Control Plane has an operator escape hatch that accepts Basic credentials for
the API: it is off unless a deployment enables it, it only admits requests
from an explicit source-CIDR allow-list, and the Control Plane logs a warning at
startup while it is on. Generated clients do not support it and nothing in the
platform depends on it.

## Linting

Linted by Redocly CLI via `contracts/lint.sh` (config: `contracts/redocly.yaml`).
