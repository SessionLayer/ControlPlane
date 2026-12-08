# SessionLayer - Protocol & API Versioning Policy

This document is the authoritative statement of how the cross-repo contracts
are versioned and how compatibility is maintained.

> **Why this matters.** SessionLayer components are released independently
> (OSS; mixed-version fleets are normal). A CP upgrade MUST NOT force a
> simultaneous fleet-wide Gateway/Agent upgrade. Versioning + negotiation is
> what makes independent release safe.

---

## 1. The contracts

| Contract | Location | Versioning mechanism | Negotiated at runtime? |
|---|---|---|---|
| **Control Plane gRPC** (Gateway and Agent clients) | `contracts/proto/` | `ProtocolVersion{major,minor}` exchanged via the `Handshake` service | **Yes** - `Handshake.Negotiate` before the first call; `EnrollAgent` and `RenewAgentIdentity` check the range again |
| **Agent ↔ Gateway wire** | `contracts/wire/` | `ProtocolVersion{major,minor}` in the connection preface | **Yes** - wire handshake at connect (spec: `wire/agent-gateway-v1.md`) |
| **REST / OpenAPI** | `contracts/openapi/` | URI path version (`/v1`) | No - client selects the URI major version |
| **Session recording container** | `contracts/recording/` | Magic string at the start of every object (`SLREC2`) | No - a stored format; readers dispatch on the magic (spec: `recording/slrec-v2.md`) |

The three runtime contracts share the same **`ProtocolVersion`** notion of
`major.minor` (defined once in `proto/.../common.proto` and mirrored by the wire
preface and the OpenAPI `ProtocolVersionRange` schema).

The recording container is the exception. It is written once and read for as
long as retention lasts, by readers released years after the writer. The N-1
window in §4 therefore does not apply to it. Each format version has its own
magic, and a magic is never reused. A reader keeps reading every format version
a released Gateway has written, for as long as any object of that version can
still be within retention. Within a format version the byte layout is frozen, but
the rules by which a reader decides authenticity form a separate profile that may
gain verdicts additively. `recording/slrec-v2.md` §14 states the rules.

---

## 2. Semantics of a version number

`major.minor` (patch is deliberately **not** part of the protocol version - a
patch never changes the wire contract):

- **MAJOR** - an incompatible/breaking change (removed or renamed field, changed
  field number or semantics, removed RPC). Peers of different majors CANNOT
  interoperate; negotiation across a major gap fails closed.
- **MINOR** - a strictly **additive**, backward-compatible change within a major
  line (new optional field with a fresh field number, new RPC/message, new
  optional REST property). A newer minor speaking to an older minor within the
  window degrades to the older behaviour.

Protobuf field numbers are **never reused or renumbered**. Removed fields are
`reserved`. This is enforced mechanically by `buf breaking` in CI.
`contracts/lint.sh` runs it against the release tag pinned in the script (the
last published bundle), not against `main`, so a change is measured against
what was released. The pin moves when a new final release is cut. Consumers
run the same script on their vendored copy, so their gates check the same
baseline.

---

## 3. Version negotiation at connect

Both runtime protocols negotiate a common version before any application
traffic:

1. The initiator advertises its `[protocol_min, protocol_max]` range.
2. The responder computes the **highest common version**
   `v = min(client.max, server.max)` provided `v >= max(client.min, server.min)`.
3. If the interval is empty the peers share **no** common version → the
   responder **fails closed** (gRPC `FAILED_PRECONDITION` with a
   `NoCommonVersion` binary trailer, see `handshake.proto`; the wire protocol
   sends a typed `VersionReject` frame and closes).
4. The initiator checks the answer: a selected version outside its own range
   (or, on the wire, not the one this rule picks) is refused, fail closed.

A range whose bounds have different majors, or whose minimum is above its
maximum, shares no version with anything. So does an unset range, whose bounds
read as `0.0`.

The resolution is a **pure function of the two ranges** - order-independent and
deterministic - so any CP/Gateway replica answers identically (matches the
determinism property the RBAC engine also relies on).

Every component runs the same vectors through its own negotiation code in CI:
`conformance/grpc-negotiation-vectors.json` for the gRPC plane and
`wire/conformance/negotiation-vectors.json` for the wire.

---

## 4. The N-1 compatibility window

The platform commits to an **N-1 window**: a component supports peers **one
minor version back** within the same major line. Concretely, a component at
minor `N` keeps `protocol_min` at `max(baseline, N-1)`, so it can still talk to
peers that have not yet upgraded. The baseline is the first version of the GA
line: **gRPC 1.1** and **wire 1.0**. No version below a baseline is supported.

gRPC protocol 1.0 is **retired**. It was the pre-GA surface from before the
mTLS transport: a 1.0 peer holds no client certificate, so it could negotiate
1.0 and then call nothing. The number is never reused for anything else.

- Upgrading the CP from `1.N-1` to `1.N` does **not** require upgrading every
  Gateway/Agent the same day: a `1.N` CP still negotiates `1.(N-1)` with older
  peers.
- Breaking changes go through a **deprecate-then-remove** cycle spanning **at
  least one minor release**: a field/RPC is marked deprecated in release `1.N`,
  kept working through `1.(N+1)`, and only removed at a MAJOR bump.

## 5. Deprecation & removal procedure

1. **Add** the replacement (new field number / RPC / property) as a MINOR bump.
2. **Deprecate** the old element (protobuf `[deprecated = true]`, OpenAPI
   `deprecated: true`) - still fully functional. Announce in release notes.
3. **Keep** it working for at least one full minor release (the N-1 window).
4. **Remove** only at a MAJOR bump; the removed protobuf field number becomes
   `reserved`.

### 5.1 The REST contract

**`info.version`** is the version of the OpenAPI document, in SemVer. It is
`1.0.0` for the contract that ships with the 1.0 components (the `v2.0.0`
bundle), and from then on it moves with every released change:

- **MAJOR** for a change `oasdiff breaking` reports at ERR or WARN level against
  the previous release, such as a removed operation, property or enum value, a
  narrowed request, or a security scheme taken away. A MAJOR bump of
  `info.version` comes with a new URI major (`/v2`), served beside `/v1` for the
  deprecation window above.
- **MINOR** for an additive change: a new operation, an optional request
  property, a response property, a new enum value in a request.
- **PATCH** for a change to descriptions or examples only.

Until the first final release of the bundle that carries `1.0.0`, prereleases
may still change the contract incompatibly; each such change is accepted in
`BREAKING-CHANGES.md` like any other.

**The breaking-change gate.** `scripts/openapi-breaking.py` runs in the `gate`
job. It diffs the spec against the most recent release tag with a pinned
`oasdiff` and fails on every breaking change that `BREAKING-CHANGES.md` does
not accept in that tag's section. Accepting a break is therefore a reviewed
line in a pull request, and against a final release it also requires the MAJOR
bump above.

**Stability markers.** An operation, or a request or response property, may
carry `x-stability-level`. The values are oasdiff's; this contract uses two:

| Marker | Class | Promise |
|---|---|---|
| none, or `stable` | FROZEN | Covered by this policy: additive in a minor, removed only after deprecation at a major. |
| `alpha` | EXPERIMENTAL | Ships and works, but may change or disappear in any minor release. The gate does not check it. |

A marker may only move towards `stable`: the gate reports a stable operation or
property that gains `alpha` as a break. The OIDC sign-in pages (tag
`oidc-sign-in`) are in the spec for their paths, parameters and statuses; the
HTML they answer with is not part of the contract (`HtmlPage`), so changing a
page's markup is not a change to the spec.

**Problem types.** Errors are RFC 9457 problem documents. `type` is
`about:blank` unless the status code alone is ambiguous; the custom types live
under `https://sessionlayer.github.io/problems/<slug>`, each resolving to its
documentation, and `openapi/problems.md` is the catalog. A new type is a MINOR
change. A published type URI is never changed or reused, because clients match
on it.

**Audit actions.** The values of `AuditEventResource.action` are a closed list,
`audit/actions.md`. A new action is MINOR, and a listed action is never renamed
or given a new meaning.

## 6. Current versions

| Contract | Version |
|---|---|
| Control Plane gRPC `ProtocolVersion` | **1.1** (`protocol_min = protocol_max = 1.1`; 1.0 retired) |
| Agent ↔ Gateway wire `ProtocolVersion` | **1.0** |
| OpenAPI URI major | **v1** (spec `info.version: 1.0.0`) |

Every addition below is additive and `buf breaking`-clean: none of it moves the
gRPC minor past the 1.1 established by the mTLS transport (the first item
below) - a new RPC, message, or field within an already-bumped minor does not
move the number again. The protocol stays at **1.1**, within **major 1**, and
the Control Plane, the Gateway and the Agent all advertise `[1.1, 1.1]`.

**The protocol moved from 1.0 to 1.1 with the mTLS transport.** Three
additive services carry the mTLS-authenticated plane: `GatewayIdentity`
(`EnrollGateway`, `RenewGatewayIdentity`) and `SessionSigning`
(`SignSessionCertificate`). Adding an RPC/message is strictly additive and
therefore a **MINOR** change. The pre-GA releases advertised `[1.0, 1.1]`, but
that window was nominal (§4): a peer that speaks only 1.0 cannot authenticate
to anything past `Negotiate`. 1.1 is therefore the baseline of the GA line, and
the N-1 window first carries weight at 1.2, whose `protocol_min` is 1.1.
The version number is the compatibility contract, not the wire-shape gate
(`buf breaking` catches the latter separately).

**`Authorization` (`Authorize`)** is the connect-time data-plane RBAC
decision. It returns a **signed** decision context: the signature is
ECDSA-P256/SHA-256 (ASN.1 DER) over
`{"sessionlayer:decision-context:v1\n" || signed_context}`, where
`signed_context` is the CP's serialization of `DecisionContext`. The verifier
checks the signature over **the transmitted bytes** and decodes the context
from those same bytes; it never re-serializes a decoded context to verify it.
That rule is what makes a new `DecisionContext` field additive: a verifier
that does not know the field still verifies the bytes that carry it. The
golden in `conformance/decision-context.json` pins the encoding across Java
and prost, and carries a vector with a field no 1.x verifier knows. The
signer's leaf certificate (returned in `signer_certificate`) chains to the
internal mTLS CA the Gateway already pins and carries the URI SAN
`sessionlayer://decision-context-signer`, so the Gateway verifies the context
with no new trust distribution. The CP produces the signed context; the
Gateway is responsible for verification, caching, and the per-channel recheck.

**`OuterLegAuth`** carries the outer-leg **authentication** RPCs the Gateway
calls to resolve an SSH credential to a CP-owned identity: `ResolveUserCert`,
`ResolvePin`, `ResolveOtp`, `BeginDeviceFlow`, `PollDeviceFlow`. Every RPC is
on the identity/session (mTLS-required) tier - only an authenticated Gateway
may resolve credentials. These RPCs authenticate only (resolve credential →
`{identity, principals}`); the Gateway still calls `Authorization.Authorize`
for the target node afterwards - resolving a credential never authorizes a
target. Resolution failure is **generic** (`resolved = false`, no reason) so
the outer-leg auth surface discloses no existence. Source IP is a deny-only
reducer throughout.

**`NodeConnection`** (field 8 on `AuthorizeResponse`, plus the `ConnectorKind`
enum and the `NodeConnection`/`HostVerification` messages) tells the Gateway
how to reach the target node (connector kind + dial address) and how to verify
the node's host identity - host-CA trust keys + expected principals + the
enrollment host cert(s), or pinned host keys. It is returned **UNSIGNED** on
the ALLOW path (unlike the signed decision context): it travels over the
authenticated, integrity-protected mTLS channel from the trusted CP, and
forging it requires compromising the CP itself (which already holds the
decision-context signing key), so a separate signature would add no security.

**`Recording`** (`BeginRecording`, `RequestUpload`, `FinalizeRecording`)
registers and finalizes a session recording and issues short-lived,
single-object WORM upload credentials. `RequestUpload` issues that credential
at upload time (session end) rather than at `BeginRecording`, so its TTL need
only cover the PUT - never the whole session (no long-lived upload creds).
`recording_token` (field 9 on `AuthorizeResponse`) is a second single-use token
minted on ALLOW, bound to the same
`{gateway_id, session_id, node, principal, exp}` as `session_token`, that
authorises exactly one `BeginRecording` (session-bound authorization). The
`Recording` RPCs are on the identity/session (mTLS-required) tier;
`BeginRecording` additionally consumes the single-use `recording_token`. The
Gateway uploads the ENCRYPTED recording **directly** to the WORM store with the
issued credential - bytes never proxy through the CP - and the CP never sees
recording plaintext nor the per-recording data key (customer-held-key sealing).

**`LockFeed`** (`StreamLocks`, the CP's only **server-streaming** RPC)
actively pushes the lock deny-list to every Gateway. `DecisionContext` carries
`identity` (13), `identity_groups` (14), and `node_labels` (15), SIGNED into
the context so the Gateway matches identity-/group-/label-targeted locks
against trusted data locally, without a CP round-trip on the per-channel hot
path. `StreamLocks` is on the gateway-identity (mTLS-required) tier; the whole
fleet-wide lock set is delivered to every Gateway (no per-Gateway filtering)
and matching is a local Gateway decision. The feed is the datastore-independent
deny-list: a lock pushed once keeps denying on every Gateway even under total
datastore loss (the asymmetric-degradation invariant). Lock CRUD is REST
(`/v1/locks`, platform-RBAC gated) - the **push** is gRPC; the **CRUD** is
REST.

**`AgentIdentity`** (`EnrollAgent`, `RenewAgentIdentity`) is the CP↔Agent
bootstrap + renewable-mTLS-identity plane, paired with the REST join-token API
(`/v1/join-tokens`, platform-RBAC `node:enroll`). It mirrors `GatewayIdentity`:
the durable credential is ALWAYS a renewable internal mTLS X.509 identity
carrying a generation counter, regardless of which JoinMethod
(`TokenJoinProof`/`OidcJoinProof`/`MtlsJoinProof`) bootstrapped it - further
delegated methods, including a future `BoundKeypairJoin`, drop in as new
`proof` oneof variants without a breaking change. `EnrollAgent` is on the
bootstrap tier (the join proof is the credential - the documented bootstrap
exception, like `EnrollGateway`); `RenewAgentIdentity` is on the
mTLS-required (agent-identity) tier. Revocation for every join method is via
lock + generation counter (no join method is a standing bypass). Join-token
**issuance/CRUD is REST**; the enroll/renew plane is **gRPC**.

**The access-models surface** (JIT + break-glass) spans three changes:

1. **`OuterLegAuth` carries two break-glass RPCs** - `ResolveBreakglassKey` (a
   registered FIDO2 `sk-ecdsa` or `sk-ssh-ed25519` PUBLIC key) and
   `ResolveBreakglassCode` (a pre-issued single-use offline code) - the
   **IdP-independent** break-glass authentication path (FIDO2 primary, offline
   codes fallback). Both are on the identity/session (mTLS-required) tier,
   authenticate only (resolve credential → `{identity, principals}` + a
   single-use `breakglass_token`), and fail generically (`resolved = false`,
   no token) so the surface discloses no existence. The `code` is a secret
   (never logged).
2. **`AuthorizeRequest` carries `breakglass_token` (field 8).** Present only
   on a break-glass connect: the CP consumes it atomically, creates the
   `breakglass_activation`, fires the high-priority alert (on use), forces
   `access_model = BREAKGLASS` + strict recording, and evaluates a break-glass
   allow (the distinct always-available override of the standing dp_rule
   deny) **SUBJECT TO the top-tier Lock** - a matching Lock still denies (deny
   wins; a locked target refuses break-glass). JIT needs **no** request field:
   the CP resolves an ACTIVE `jit_request` grant for `{identity, node}`
   server-side and feeds it to the same evaluator as a time-boxed allow
   (subject to deny-overrides + Lock), so a JIT grant can never override an
   explicit deny or a Lock.
3. **`DecisionContext` carries `access_model` (field 16) + the `AccessModel`
   enum** (STANDING/JIT/BREAKGLASS), SIGNED into the context so the Gateway
   selects the per-model mid-session-expiry behaviour and forces strict
   recording for break-glass against trusted data. An older (N-1) Gateway
   ignores the field and treats the decision as STANDING - the safe default.
   JIT/break-glass revocation is expressed **as a Lock** (runtime), inheriting
   the same fail-closed teardown as any other lock - no new revocation RPC.
   The JIT/approval-chain/break-glass **admin CRUD is
   REST** (`/v1/jit-requests` + approve/deny/revoke, `/v1/breakglass/*`); only
   the break-glass **auth resolution** and the JIT/break-glass **grant
   flow-through** are gRPC.

**The Agent ↔ Gateway wire protocol is FROZEN at 1.0.**

1. **The wire protocol itself** (`wire/agent-gateway-v1.md` + the
   messages-only `proto/sessionlayer/agent/v1/wire.proto`) is a **separate
   contract with its own version line**, negotiated in its own connection
   preface under the same `major.minor` semantics. The CP is **not a party**
   to it: it is Agent↔Gateway only, and lives here because `contracts/` is
   the canonical cross-repo home. Its baseline is **1.0**
   (`protocol_min = protocol_max = 1.0`), so the N-1 window is trivially
   satisfied today and becomes load-bearing at 1.1. Adding message types is
   additive; **type numbers are stable and never reused** (the field-number
   rule).
2. **`NodeConnection` carries `node_name` (field 4)** - the join key between
   an authorized session and the Agent that owns the node. The Gateway
   identifies a connected Agent from its mTLS certificate, whose dNSName SAN
   **the CP itself stamps from `node.name`**, so the CP must name the node in
   its connectivity answer. Required (non-empty) for `OUTBOUND_AGENT`; the
   Gateway fails closed to "node offline" without it. An older (N-1) Gateway
   ignores the field and simply has no agent path.
3. **`GatewayIdentity.IssueGatewayServerCertificate`** issues a **serverAuth**
   leaf for the Gateway's agent-facing TLS listener. The Enroll/Renew identity
   leaf is `clientAuth` (exactly one EKU per leaf, by design), so it cannot
   serve TLS: an Agent validating it as a server certificate would correctly
   reject it. Agents must verify a Gateway against an anchor they already
   hold - the same internal mTLS CA - rather than trust it on first use, so
   the Gateway needs a real serverAuth leaf. **The CP, not the caller, chooses
   the SANs** (stamped from the `gateway_identity` row), so a compromised
   Gateway cannot obtain a certificate for a name it does not own. It carries
   **no generation counter** - it is not an identity, it is a TLS credential
   derived from one; revocation is by locking the `gateway_identity` (the CP
   then refuses to reissue and the leaf expires).

**High Availability** added one CP service, four `NodeConnection` fields, and
a new Gateway↔Gateway contract. The underlying `runtime.presence` columns and
`cp_runtime` grants predate this surface, so no migration is needed for it
specifically.

1. **`Presence` service** (`proto/sessionlayer/controlplane/v1/presence.proto`)
   - `Heartbeat` (claim/refresh/standby with a monotonic nonce) and
   `Release`. The Gateway has no database access, so ownership of
   `runtime.presence` is written through the CP (the CP is the sole Postgres
   owner), preserving the datastore boundary. The **owner is
   the authenticated mTLS peer** (`gateway_id`), never a request field.
   mTLS-required tier. Message names are package-unique
   (`PresenceHeartbeatRequest/Response`, not `Heartbeat` - that name is taken
   by `lock.proto`). An N-1 CP without the service simply cannot run HA;
   single-instance mode never calls it (the sole owner is always local).
2. **`NodeConnection` carries owner fields 5–8** (`owning_gateway_id`,
   `owning_gateway_addr`, `owner_nonce`, `owner_nonce_id`) - the routing READ
   path, folded into `Authorize` because the CP already does the authz
   round-trip there. Populated only when a **fresh** presence owner exists
   (agent nodes); empty ⇒ the Gateway fails closed to "node offline".
   UNSIGNED, like the rest of `NodeConnection` (it rides the trusted mTLS
   channel). An N-1 Gateway ignores the fields and has no HA routing
   (single-instance behaviour), so the window holds.
3. **A Gateway↔Gateway contract** (`wire/gateway-relay-v1.md` +
   `proto/sessionlayer/gateway/v1/coordination.proto`) carries the
   `CoordinationBackend` signal (`DialBackSignal`) and the direct peer-relay
   handshake (`RELAY_OPEN`/`ACCEPT`/`REJECT` = wire types `0x24`–`0x26`,
   additive to the shared registry) with the single-use **SLGW1** relay
   token. A **separate contract with its own 1.0 version line** (like the
   Agent↔Gateway wire); the CP is **not a party** (it lives here as the
   canonical cross-repo home; the CP generates unused Java). **Session bytes
   never traverse the coordination bus** - the bus is signalling only. It is
   **EXPERIMENTAL**: outside this policy, it may change or be removed in any
   minor release. Its wire type numbers stay allocated in the shared registry
   either way.

**Host addressing and node lifecycle** (gRPC stays `1.1`, OpenAPI stays `v1`,
wire stays `1.0`) build on the node lifecycle columns
(`node.status`/`health`/`status_*`) and the `agent_identity` generation guard
already in the schema.

1. **`AuthorizeRequest.node_name` (field 9)** - the target node's HUMAN NAME
   the Gateway forwards from its `TargetResolver`. When set, the CP resolves
   it to `runtime.node.id` via `findByName` - **server-side + authoritative**
   (a client-asserted `node_id` is ignored when a name is present) - and an
   unknown name yields the same generic deny as any no-match, disclosing no
   existence. Empty ⇒ the CP falls back to `node_id` (UUID) for direct-id
   callers. The platform is usable by human node name across all three
   OpenSSH addressing modes. An N-1 CP without the field falls back to the
   `node_id` UUID (unchanged behaviour), so the window holds.
2. **`HostCertSigning`** (`signing.proto`) - `SignGatewayHostCertificate`
   issues the Gateway's OUTER SSH host certificate (host CA) for the
   ProxyJump host-cert MITM path. Each certificate is signed against a
   single-use ProxyJump hop decision (`Authorize` with purpose
   `AUTHORIZE_PURPOSE_PROXY_JUMP_HOP`) that the same ACTIVE, UNLOCKED Gateway
   obtained a few seconds earlier, and certifies only the node's registered
   name and the CP's configured DNS aliases of it; the request chooses no
   principal. Key custody is unchanged: the Gateway sends only the public key
   and gets back only a certificate.
3. **OpenAPI `/v1/nodes`** - the `nodes` resource (register agentless / list /
   get / quarantine=Lock / release / remove=deregister+revoke) plus
   join-token issuance, so provisioning is an API flow, not hand-SQL.
   Platform-RBAC gated (`node:enroll`/`node:quarantine`/`node:remove`) +
   audited.

**The OpenAPI surface is COMPLETE** (gRPC stays `1.1`, wire stays `1.0`, URI
major stays `v1`, `info.version` stays `0.1.0`); nothing here touches
protobuf or wire.

1. **Full config-resource CRUD** - `rules`, `roles`, `role-bindings`, `cas`
   (+ `rotate`), `service-accounts`, `node-policies`, `capability-defs`,
   `jit-policies`, `breakglass-policies` - plus runtime `sessions` (list/get/
   terminate). Controllers implement the **generated** interfaces (the drift
   gate). Each is platform-RBAC gated + audited, invalid config rejected
   pre-commit (`422`). `cas` NEVER exposes private key material.
2. **The API conventions** are realised across the surface: cursor
   (keyset) pagination on collections (`cursor`/`limit` params + `*Page`
   envelopes with `nextCursor`), an `Idempotency-Key` header on mutating
   operations (retry-safe replay; a same-key-different-body reuse is a
   `422`), and RFC 9457 `application/problem+json` errors whose `type` is
   `about:blank` or one of the catalogued custom types (§5.1).
3. **`origin` provenance** (config `origin` CHECK constrained to
   `IN ('api','ui','default')`): external config automation is out of scope
   by design - config is UI + API over Postgres. The column and the
   config/runtime schema split are retained.
4. **Audit-event search / get** (`/v1/audit-events`) covers every search
   dimension: `capability`, `accessModel`, `nodeLabel` (repeatable),
   and `correlationId` are optional query params alongside the base set.
   `audit:read`-gated, results RBAC-scope-filtered, read-only (the
   append-only hash chain stays verifiable).
5. **Recording replay/export** (`/v1/recordings/{id}/replay|export`) is
   implemented as short-lived signed **GET** URLs to the still-encrypted
   object (bytes never through the CP; the CP cannot decrypt).
   `recording:replay`/`recording:export`-gated, scopable, itself audited.
6. **Recording retention/legal-hold/governance-delete**:
   `DELETE /v1/recordings/{id}` (governance erasure) and
   `PUT /v1/recordings/{id}/legal-hold`, both gated on `recording:delete`.
   `RecordingResource` carries `identity`, `nodeId`, `status`, `wormMode`,
   `prunedAt`. Compliance-mode = un-deletable (object-lock); legal hold
   blocks both prune and governance delete.

**Session-limit enforcement** (gRPC stays `1.1`, wire stays `1.0`,
URI major stays `v1`, `info.version` stays `0.1.0`):

1. **`DecisionContext.idle_timeout_seconds` (field 17)** - the resolved
   per-identity idle timeout, SIGNED into the decision context so it reaches
   the Gateway on trusted data (never client-suppliable). The Gateway applies
   it TIGHTEN-ONLY against its static `max_session_idle_secs` (the smaller
   wins). `0`/absent ⇒ no per-identity idle policy. The per-identity **max
   session duration** was at first folded into `grant_expiry_epoch_seconds`.
   That bounded nothing under the `run_to_ttl` expiry mode, which lets a live
   session outlive `grant_expiry`, and every re-authorization moved it. It is
   now `DecisionContext.session_deadline_epoch_seconds` (field 18, below).
2. **Two `Authorization` RPCs**:
   - **`NotifySessionEnd`** - the Gateway's reliable session-end signal:
     releases the concurrency lease (and stamps the session ended)
     promptly on EVERY teardown path, including the degraded ones where no
     recording exists and `Recording.FinalizeRecording` never fires.
     Idempotent; caller-bound to the session's brokering gateway (mTLS
     identity, never a request field) - a Gateway can never free another
     Gateway's slot. Lifecycle-only: the byte-bridge and recording seams are
     unchanged.
   - **`ExtendSessionLease`** - exact-accounting support for `RunToTtl`: a
     live session outliving `grant_expiry` still occupies its concurrency
     slot; the Gateway re-stamps the lease ahead of expiry. The extension
     window is server-authoritative (no duration on the wire). Caller-bound
     like `NotifySessionEnd`.

   An N-1 CP without these RPCs returns `UNIMPLEMENTED`; the Gateway treats
   that as best-effort and the lease self-heals via the reaper, so the window
   holds.
3. **OpenAPI `/v1/session-limit-policies`** - the session-limit write surface
   (`config.session_limit_policy` CRUD): cursor pagination, `Idempotency-Key`,
   RFC 9457, version-required optimistic concurrency, pre-commit
   selector/limit validation (`422`), `origin='api'`. Reads `rbac:read`;
   writes `settings:write` + audited.

**`FinalizeRecordingRequest.tunnel_audit` (field 8) + `TunnelAudit`** is the
admission side of the port-forward/X11 data plane. `TunnelAudit`
mirrors `FileTransferAudit`'s shape (metadata-only, no content capture -
forwarded bytes have no universal decode, unlike SFTP's known wire format)
and lands at `FinalizeRecording` time like `sftp_audit`, not live. An N-1 CP
without the field simply never sees tunnel audit rows (an older Gateway
correspondingly never populates it) - the window holds.

**`RegisterNodeRequest.connectorKind`** (gRPC stays `1.1`, wire stays `1.0`,
URI major stays `v1`, `info.version` stays `0.1.0`) lets an operator register an
**agent**-connected node, with its host anchor, before the Agent joins.
`hostCertificate`/`pinnedHostKey` govern both kinds: the Gateway runs the same
no-TOFU verification on the inner leg however it reached the node, so an
anchorless agent node aborts every session, and this request is what supplies
that anchor without a direct write to `runtime.node_host_key`. `address` moves
out of `required` because an agent node is reached through the Agent's outbound
channel and must not carry a dial address; a request that supplies one is
rejected. Optional, defaulting to `agentless`, so every existing caller is
unaffected.

**Decisions that were being taken outside the Control Plane** (gRPC stays `1.1`,
wire stays `1.0`, URI major stays `v1`, `info.version` stays `0.1.0`) come back
to it, and the two node fields that only ever claimed to be answers start being
derived from something.

1. **`AuthorizeRequest.credential_principals` (field 10)** - the logins the
   presented outer-leg credential is scoped to. The Gateway reduces on this
   locally BEFORE it calls `Authorize`, so a credential used for a login outside
   its scope was refused with no decision record written at all and the refusal
   was invisible to an auditor. Carrying the scope in the request lets the sole
   decision authority take the decision and log it. DENY-ONLY, like `source_ip`:
   it can suppress an allow, never widen one, and empty means unscoped. The
   Gateway keeps its local reduction as a backstop, so a Gateway that omits the
   field - an N-1 one, or a compromised one - cannot obtain an out-of-scope
   allow; it forfeits the audit record, which is today's behaviour anyway.
2. **OpenAPI `/v1/nodes/{nodeId}/host-anchors`** (`GET` + `PUT`) - the repair
   path for a node with no host-identity anchor. An Agent that joins under a name
   nobody registered has its node auto-created with neither a host certificate nor
   a pinned host key; the Gateway never TOFUs, so every session to that node
   aborts, and no API call could fix it - the only escape was to abandon the name.
   `PUT` replaces the anchor set atomically and refuses an empty one. Gated
   `node:enroll`, the permission that writes the same anchors at registration.
3. **`NodeResource.health` and `owningGateway` are derived at read time** from
   `runtime.presence` and the node's anchors, rather than stamped once and never
   updated. An anchorless node is `unhealthy` whatever else is true of it; an
   agent node is `healthy` / `unreachable` / `unknown` by how fresh its owner's
   heartbeat is; an agentless node is always `unknown`, because the Control Plane
   holds no liveness signal for a node it dials on demand. Descriptions only -
   no property, type or enum member moves.

**The gRPC and wire contracts that 1.0 freezes** (gRPC stays `1.1`, wire stays
`1.0`, URI major stays `v1`):

1. **Negotiation is real on every side.** Every component advertises gRPC
   `[1.1, 1.1]` (§4). The Agent now calls `Handshake.Negotiate` before every
   `EnrollAgent` and `RenewAgentIdentity`, as the Gateway does before its first
   call, and both refuse a `selected` version outside their own range. The CP
   also checks the `ComponentInfo` range in `EnrollAgent` and
   `RenewAgentIdentity`, because those calls change state: no common version
   is `FAILED_PRECONDITION` with a `NoCommonVersion` trailer, before anything
   is consumed or written. `handshake.proto` defines that trailer.
2. **`DecisionContext.session_deadline_epoch_seconds` (field 18)** - the hard
   end of a session: the moment the CP first allowed the `session_id`, plus
   the resolved maximum session duration. Every re-authorization of the same
   session carries the same value, and `grant_expiry` is never later than it.
   The Gateway ends the session at the deadline under every mid-session-expiry
   mode, `run_to_ttl` included, and keeps the earliest deadline it has
   verified for the session. `0` means no maximum duration applies. Signed,
   like the rest of the context, so it is additive under the
   verify-the-transmitted-bytes rule above.
3. **`AgentIdentityRefusal`** - the reason behind a refused `AgentIdentity`
   call, as a binary trailer. `RenewAgentIdentity` attaches it, with reason
   `GENERATION_MISMATCH`, to the `FAILED_PRECONDITION` that answers a cloned
   credential, and to no other refusal. That is how the Agent tells a clone
   detection (exit status 3) from the refusals that need repair (exit status
   4).
4. **`FinalizeRecordingRequest` has a size budget.** The CP accepts request
   messages of at least 4 MiB on this plane. The Gateway bounds `sftp_audit`
   (4096 entries, 1 MiB encoded) and `tunnel_audit` (4096 entries, 512 KiB
   encoded), keeps the first entries captured, and reports what it left out
   in `sftp_audit_omitted` (field 9) and `tunnel_audit_omitted` (field 10).
   The CP records a non-zero count with the recording's finalize event, so an
   incomplete audit stream is visible.
5. **The Agent↔Gateway wire spec** pins what was ambiguous: `max_frame_bytes`
   bounds `LENGTH`; each peer's bound before and after `HELLO_ACK`; what
   "without buffering" requires of a WebSocket implementation; that every
   protocol error, on either side, is `ERROR` + close; and that the Agent
   checks `HELLO_ACK.selected` against both advertised ranges. The
   negotiation vectors are JSON now, and both Rust consumers vendor and run
   them.
6. **`gateway-relay-v1` is EXPERIMENTAL** (High Availability, item 3).

**Auto-pin** (FR-AUTH-10; gRPC stays `1.1`, URI major stays `v1`):
`ResolveOtpResponse.pin_token` (field 2) and `PollDeviceFlowResponse.pin_token`
(field 3) carry a single-use token minted by the resolution that authenticated
the connection. `AuthorizeRequest.pin_public_key_fingerprint` (field 11) and
`pin_token` (field 12) ask for one pin in the connection's first Authorize.
- **Possession.** The fingerprint is that of a key whose signature the
  Gateway verified in this connection; a merely offered key never qualifies.
- **Who decides what.** On ALLOW the CP consumes the token, which is bound to
  the calling Gateway, the identity and the source address. It reissues the
  identity's unrevoked auto pin for the key, or creates a new pin if there is
  none. The CP, not the request, sets every term of the pin: the source as a
  /32 (/64 for IPv6), an expiry no later than the grant, and the decision's
  allowed logins as principals.
- **Revoked stays revoked.** No login reinstates a revoked pin. It stays
  revoked, as history, and the next qualifying login creates a new pin with a
  new id. An unrevoked admin pin for the same key and identity is left as it is,
  and no auto pin is created.
- **One key, one identity.** A key that was ever pinned to another identity,
  live, expired or revoked, is never auto-pinned. A client that can sign with
  someone else's key, through a forwarded agent for instance, cannot make it
  its own by completing its own OTP. An admin can still pin such a key.
- **Who can mint one.** The token is what limits pinning to OTP and
  device-flow logins. A pin, certificate or break-glass login has none.
- **What admins see.** `PinResource.origin` tells an admin pin from an auto
  pin.

---

## 7. CP ↔ Gateway mTLS trust model

The CP ↔ Gateway gRPC plane runs over **TLS 1.3, mutually authenticated**,
with no plaintext fallback. This section is the authoritative statement of
the trust model the two repos implement against.

- **Trust anchor.** A CP-operated **internal mTLS CA** (X.509, ECDSA P-256,
  distinct from the three SSH CAs) is the single trust anchor for the plane. The
  CP presents a **server certificate** issued by it; the Gateway presents a
  **client certificate** issued by it. Each peer verifies the other's chain
  against the internal CA, checks validity, and checks the SAN. No other trust
  anchor is accepted; plaintext and non-CA certs are refused (fail closed).
  TLS 1.3 only.

- **Bootstrap exception (the one asymmetry).** A Gateway that has not yet
  enrolled holds no CP-issued client certificate. `GatewayIdentity.EnrollGateway`
  is therefore reachable over the same TLS transport **without** a client
  certificate and is authenticated by a **single-use enrollment token** instead.
  `AgentIdentity.EnrollAgent` is the Agent's equivalent, authenticated by its
  join proof. `Handshake.Negotiate` (which carries no secrets) is likewise
  reachable without a client certificate, so a peer can resolve a common
  version before it has enrolled. **Every other RPC** - 21 of the 24 -
  **requires** a valid client certificate chained to the internal CA:
  `AgentIdentity.RenewAgentIdentity` one that resolves to an active, unlocked
  `agent_identity`, and every other one a certificate that resolves to an
  active, unlocked `gateway_identity`. Enforcement is per-RPC (a server
  interceptor independently re-validates the peer chain), so the requirement
  never depends on a single TLS-layer toggle.

- **Layered per-RPC authorization.** mTLS authenticates the
  *channel* (which Gateway). `SignSessionCertificate` additionally requires a
  single-use, CP-minted **session token** bound to
  `{gateway_id, session_id, node, principal, exp}`; the token authorizes the
  specific request. A Gateway can never obtain a certificate for a session it
  does not own. `Authorization.Authorize` is the producer of that token: it is
  on the same identity/session-required tier (a valid client cert resolving to
  an active, unlocked `gateway_identity`), and it mints the token **only on
  ALLOW**, bound to the AUTHENTICATED caller's gateway id (never a request
  field) plus `{session, node, principal, capabilities, source_address, exp}`.
  A DENY or a matching Lock mints nothing (fail closed).

- **Key custody.** Gateways generate their own keypairs (mTLS identity and
  inner-leg) and send only a CSR / public key. The CP returns certificates only
  and never receives or stores a Gateway private key.

- **Versioning interaction.** Version negotiation (`Handshake.Negotiate`) runs
  over the same TLS 1.3 channel as every other RPC; there is no plaintext mode.
  A version mismatch fails closed with gRPC `FAILED_PRECONDITION` and a
  `NoCommonVersion` trailer. It is independent of the mTLS outcome: `Negotiate`
  needs no client certificate, and a peer that fails mTLS never reaches the
  mTLS-required RPCs whatever version it negotiated.
