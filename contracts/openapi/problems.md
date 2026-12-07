# Problem types

Every error the Control Plane REST API returns is an RFC 9457 problem document
(`Content-Type: application/problem+json`) with these members:

| Member | Meaning |
|---|---|
| `type` | Identifies the kind of problem. Match on it together with `status`. |
| `status` | The HTTP status code, repeated. |
| `title` | A short summary of the type. Do not match on it. |
| `detail` | What went wrong with this request. Do not match on it. |

One `409` adds an extension member (RFC 9457 §3.2):

| Member | On | Meaning |
|---|---|---|
| `drainableAt` | `POST /v1/cas/{caId}/drain`, refusing an early drain | When the drain becomes allowed (RFC 3339 date-time). |

Two responses use another shape, because another specification or the operation
fixes it:

- `POST /v1/oauth2/token` answers `400` and `401` with the RFC 6749 §5.2 error
  object (`error`, `error_description`), which OAuth client libraries parse.
- `POST /v1/bootstrap/claim` answers with its own `{"status": "..."}` object.

## `about:blank`

`about:blank` is the RFC 9457 default type (RFC 9457 §4.2.1). It means the status
code is the whole story, and its `title` is the status code's reason phrase. It is
the type of every error except the two kinds of `422` below. Examples:

| Status | When |
|---|---|
| `400` | The request cannot be read: malformed JSON, a wrong type, a bad path or query parameter, an unrecognised cursor, an invalid lock target. |
| `401` | No credential, or one the Control Plane does not accept. |
| `403` | The credential is valid but its platform-RBAC bindings do not grant the operation. |
| `404` | The addressed resource does not exist. |
| `409` | The request conflicts with the resource's current state: a stale `version`, a duplicate name, a refused state transition. |
| `429` | Rate limited. |
| `503` | Not ready to serve. |
| `504` | The request did not finish within the Control Plane's request deadline. |

A client should treat any `type` it does not recognise as `about:blank`. New types
may be added in a minor release.

## Custom types

Custom types exist only where one status code covers different problems that a
client must tell apart. Both are `422`, and both URIs resolve to their section of
this catalog.

### validation-error

`https://sessionlayer.github.io/problems/validation-error`

| | |
|---|---|
| Status | `422` |
| Title | Invalid configuration |
| Meaning | The request is well-formed, but it breaks a rule of the resource: a value out of range, a field required by another field's value, a combination the backend cannot produce, private key material where only a reference is allowed, a decrease of a value that may only grow. |
| `detail` | Names the field and the rule it broke. |
| Retry | Not as is. Correct the request first. |

### idempotency-key-conflict

`https://sessionlayer.github.io/problems/idempotency-key-conflict`

| | |
|---|---|
| Status | `422` |
| Title | Idempotency-Key reuse conflict |
| Meaning | The `Idempotency-Key` header was already used, within its retention window, for the same method and path with a different request body. The first request's outcome stands and nothing was repeated. |
| `detail` | Says that the key was reused with a different request. |
| Retry | With a new key if this is a new request; with the original body if it is a retry of the first one. |
