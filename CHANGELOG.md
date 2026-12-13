# Changelog

Notable changes to the SessionLayer Control Plane, by release. Versions follow
[Semantic Versioning](https://semver.org/); release tags are `vX.Y.Z`.

## Unreleased

- The first-boot bootstrap credential line, and the warning about a seeded admin role missing permissions, print their example JSON body and path with single braces (release#242). SLF4J needs no escaping for them.
- CI checks the shipped Prometheus rules, `deploy/observability/prometheus-slo-rules.yaml`, with `promtool check rules` (W-90).

## 1.0.0 (2026-12-13)

1.0.0 is the first stable release of the Control Plane. It serves the REST API
of OpenAPI `1.0.0` and speaks gRPC protocol `1.1` to Gateways and Agents, both
from Contracts `v2.0.0`.

It is a fresh install, on an empty database. There is no upgrade from 0.0.x:
no 0.0.x database, enrolment or identity is migrated, and a 0.0.x Gateway or
Agent cannot talk to it
([No upgrade from 0.0.x](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md#no-upgrade-from-00x)).
From 1.0.0 on, an upgrade is a rolling upgrade, and a Control Plane refuses to
start on a database that a newer release migrated
([Upgrades](https://github.com/SessionLayer/Documentation/blob/main/docs/operations/upgrades.md)).
What 1.0 does not do is listed in
[Known limitations](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md),
and which versions belong together in
[Compatibility and support](https://github.com/SessionLayer/Documentation/blob/main/docs/operations/compatibility.md).

One finding of the security review is accepted for 1.0.0 and fixed in 1.0.1:
the REST API ignores unknown fields in a request body (RT-007, Low), so a
mistyped field such as `source_cidr` for `sourceCidr` is dropped and the pin,
OTP or break-glass credential is created without that restriction. Read a
restricted credential back after creating it
([The REST API ignores unknown fields in a request body](https://github.com/SessionLayer/Documentation/blob/main/docs/known-limitations.md#the-rest-api-ignores-unknown-fields-in-a-request-body)).

### Summary

- **REST API.** The 1.0.0 contract (#61, #103): the token endpoint follows
  RFC 6749 with form bodies, `client_secret_basic` and RFC 8414 metadata;
  service-account credentials expire by default and a `private_key_jwt`
  credential is a public key (#88); REST client certificates and the REST
  device-flow endpoints are gone. Every error is an RFC 9457 problem document
  (#63). New: IdP group snapshots (#85, #98), revoking every pin of an identity
  in one call (#100), and the audit chain verification API (#97, #128). CI
  fails on an uncatalogued audit action or on routes that drift from the
  OpenAPI document (#82).
- **Sign-in.** The device verification page asks for the code and an explicit
  confirmation naming the SSH target (#51, #83). OIDC principals are keyed by a
  verified email, never `sub` (#53), and emails fold case and Unicode
  composition (#73). The OIDC state key is shared across replicas and at least
  32 bytes (#54, #65). An identity provider behind a private CA is trusted
  through a CA bundle (#145). Back-channel logout requires a `jti`, refuses
  replays, answers refusals with the OIDC `error` member, is never cached, and
  answers `404` when OIDC is off (#77, #99, #104, #143). The client address
  comes from trusted proxies only (#50).
- **Authorization and sessions.** SSH authorization reads the Control Plane's
  own IdP group snapshot (#57). A session has a hard deadline anchored at its
  start, and session-limit defaults ship (#79). A lock deny names its lock
  (#93). Sessions of a crashed Gateway end (#70). A ProxyJump host certificate
  is signed only against a hop decision (#132).
- **Keys and pins.** The key a user proved in an OTP or device-flow login is
  pinned automatically (#95), never once it has been pinned to another
  identity (#122). Break-glass accepts `sk-ssh-ed25519` keys (#92), and a
  break-glass key used without its PIN or touch is refused, audited and alerted
  on (#119).
- **Locks.** Every lock stream is resynced from the database, expired locks are
  pruned (#47), and a stream never replays deltas from before it subscribed
  (#74).
- **Recording and audit.** Legal holds are placed in the object store (#58);
  recordings no Gateway will finalize are marked failed (#60); a full
  `FinalizeRecording` is accepted with the audit entries it left out (#80). A
  WORM store behind a private CA is trusted through a CA bundle (#114). Audit
  events are forwarded only after the transaction commits (#56), and a decision
  or token refusal that cannot be audited fails (#81, #86, #90). The audit chain
  is verified from its oldest retained row, and every prune is recorded in it
  (#97). Security alerts are counted and a shipped rule pages on them (#75).
- **Certificate authorities.** The Vault and OpenBao SSH engines are a CA
  backend (#59, #89). A CA rotation is staged: rotate, distribute, promote,
  drain (#101). An external user CA, such as step-ca, is trusted without the
  Control Plane ever signing through it (#133). A key-service signature is
  bounded inside the RPC deadline (#105). The database keeps a signer for every
  CA kind (#144).
- **Agents.** The Agent identity RPCs negotiate at the gRPC `1.1` baseline and
  name a clone refusal (#78). An Agent-join workload issuer behind a private CA
  is trusted through a CA bundle, and an unreachable one is a retryable
  `UNAVAILABLE` (#147).
- **Operations.** The gRPC plane defaults to port 9443 (#64). Readiness covers
  the database and the gRPC listener (#52). The Control Plane refuses to start
  with the development database password, fewer than 16 bytes of OTP entropy,
  or a recording-store endpoint or credential outside development (#55, #76,
  #91), and on a database a newer release migrated (#149). Database statements
  and lock waits are bounded (#125). Every scheduled job has its own thread
  (#72). The V1 schema baseline is frozen; later schema changes are new
  migrations (#141).
- **Releases.** Releases go through a verified draft, and the chart is
  published to OCI (#49). The image carries the release jar as built, and the
  jar is built twice and must match (#127). CI fails a chart whose rendered
  workload loses its pod hardening (#129).

### Fixed in the release candidates

The security review, the documentation walk-through and the upgrade checks ran
against the installed release candidates. These changes came out of them:

- **Back-channel logout never answers `500`** (1.0.0-rc.2, #143; security
  review finding RT-001, Low). With OIDC off, `POST /v1/auth/backchannel-logout`
  answered a malformed token with `500` and logged a stack trace per request.
  It now answers `404`, as the other OIDC routes do when OIDC is off, and with
  OIDC on every malformed token is a `400` with the OIDC `error` member.
- **The active CA keeps its key** (1.0.0-rc.2, #144). Migration `V2` refuses
  deleting the active CA's key material, truncating
  `runtime.ca_key_material` or `config.ca_config`, and promoting an incoming
  CA whose key is gone. Before, the database owner role could leave a CA kind
  without a signer, and an mTLS CA in that state stopped the Control Plane at
  its next start.
- **An identity provider behind a private CA** (1.0.0-rc.2, #145, #147). OIDC
  discovery, the JWKS and the token endpoint trust a CA bundle of their own,
  and so does the Agent-join workload issuer's JWKS. An unreachable Agent-join
  issuer is a retryable `UNAVAILABLE` instead of `INTERNAL` or a terminal
  `UNAUTHENTICATED`.
- **A newer database is refused** (1.0.0-rc.3, #149). A Control Plane refuses
  to start on a database a newer release migrated. 1.0.0-rc.1 and rc.2 only
  logged a warning and served.
- **The example manifests install the release** they ship with, not `v0.0.2`
  (1.0.0-rc.2, #146).

The sections below describe the changes an operator acts on.

### A Control Plane refuses a database a newer release migrated

A Control Plane now refuses to start when the database's schema history holds
a migration newer than every migration it ships, which is how a database looks
after a newer release migrated it. It exits with status 1 before it serves,
logs one error naming both schema versions and the way back, and leaves the
database as it found it. Before, Flyway's default ignore pattern, `*:future`,
let it start with a warning on a schema it was not built for.
`spring.flyway.ignore-migration-patterns` is now empty, so Flyway's own
validation refuses such a database too. A newer Control Plane still migrates
an older schema.

**What this means for a rollback:** once a newer release has applied a
migration, rolling the Control Plane back means restoring the database backup
taken before the upgrade, then starting the previous release on it
([Rollback](https://github.com/SessionLayer/Documentation/blob/main/docs/operations/upgrades.md#rollback)).
During a rolling upgrade the old pods keep serving after the first new pod
migrates, but one that restarts then stays down until the rollout replaces it:
finish the rollout rather than restarting old pods.

### An identity provider or Agent-join issuer behind a private CA

`sessionlayer.oidc.tls.ca-file` names a PEM bundle of the CA certificates that
may issue the identity provider's TLS certificate. OIDC discovery, the JWKS and
the token endpoint then trust those certificates alone, with host name
verification on; nothing else in the process changes. The bundle must cover
every host the discovery document names. It is refused with an `http` issuer,
or when it is empty or unreadable. The chart mounts
`oidc.tls.caBundle.existingConfigMap` (key `oidc.tls.caBundle.key`) and sets
it while `oidc.enabled` is on. When the discovery document cannot be read, the
Control Plane logs a warning at most once a minute, naming the issuer and the
exception classes, such as `SSLHandshakeException`.

`sessionlayer.agent-join.oidc.tls.ca-file` does the same for the JWKS of an
Agent-join workload issuer, such as a self-managed Kubernetes API server that
serves it under the cluster CA. It is refused with an `http` JWKS URI. The chart
has no Agent-join values: set it through `extraEnv`. When the issuer's JWKS
cannot be fetched, the join answers gRPC `UNAVAILABLE`, which the Agent treats
as transient; a token the issuer's keys refuse is still `UNAUTHENTICATED`.

### The active CA's key material cannot be deleted

Migration `V2__ca_key_material_keep_active.sql` adds three database guards:

- Deleting the key material of a kind's active CA is refused. The key of an
  incoming, outgoing, expired or deleted CA stays deletable, so the rebuild in
  the disaster-recovery guide (retire, delete the key, delete the row, in one
  transaction) goes through.
- `TRUNCATE` of `runtime.ca_key_material` and of `config.ca_config` is refused.
- Promoting a CA to active is refused while it has no key material.
  `POST /v1/cas/{caId}/promote` answers that with a `409` naming the missing
  key: abandon the CA and rotate again.

### Back-channel logout answers `404` without OIDC

With `sessionlayer.oidc.enabled` off, `POST /v1/auth/backchannel-logout` answers
a `404` problem document, whatever is posted, as `/v1/auth/verify` and
`/v1/auth/callback` do. With OIDC on, a token that is blank, not a JWT,
undecodable, unsigned or signed by no key the IdP publishes is a `400` with the
OIDC `error` member, and revokes nothing. A malformed token no longer reaches a
`500`.

### Database statements and lock waits are bounded

Every pooled runtime connection now carries a Postgres `statement_timeout`
(`sessionlayer.database.statement-timeout`, default 10 seconds) and
`lock_timeout` (`sessionlayer.database.lock-timeout`, default 5 seconds).
Before, a statement wedged on a lock or a stalled scan held its pooled
connection until Postgres ended it, long after the request deadline had answered
the caller, and enough of them exhausted the pool. A statement ended by either
bound answers as the request deadline does, only sooner: gRPC
`DEADLINE_EXCEEDED`, REST `504`.

- The statement timeout must be shorter than `sessionlayer.mtls.rpc-timeout`
  and `sessionlayer.web.request-timeout`, and the lock timeout at most the
  statement timeout. The Control Plane refuses to start otherwise.
- Flyway's connection has its own, longer bounds:
  `sessionlayer.database.migration.statement-timeout` (default 30 minutes) and
  `sessionlayer.database.migration.lock-timeout` (default 30 seconds). A
  migration that cannot take its lock within that fails, and the next start
  retries it.
- An audit chain verification page is one long read, so it runs under its
  request deadline (`sessionlayer.web.request-timeout`) instead of the pool's
  statement timeout. A page that has used 80% of that deadline stops where it
  has got to and answers `complete: false`, with its `head` as the anchor of
  the next page, so a big page on a slow host pages instead of failing.
- `runtime.audit_prune_before` gives up any lock wait after 10 seconds. It
  holds the audit chain lock while it waits for the partitions, so a longer
  wait would hold up every audited action. Run it again if it fails.

### IdP groups now decide SSH access

Group selectors in data-plane rules, locks and session-limit policies now match
the IdP groups of a real SSH login. Before, SSH logins carried no groups, so a
group allow never matched and a group deny, lock or limit never applied.

The Control Plane keeps its own record of each identity's groups, captured from
validated tokens at every OIDC sign-in it sees: the sign-in on the device-flow
verification page and the Dashboard's sign-in.
Groups a Gateway sends are ignored. A record is fresh for
`sessionlayer.groups.snapshot-ttl` (default 12 hours) after the IdP asserted it.

**What to configure:**

- Configure the IdP to put the groups claim (`sessionlayer.oidc.groups-claim`,
  default `groups`) in every ID token it issues to SessionLayer's client, not
  only when an optional scope asks for it. If the claim needs a scope, add it to
  `sessionlayer.oidc.scopes` and to the Dashboard's `OIDC_SCOPE`. A token
  without the claim changes nothing; one whose claim is not a string or an
  array of strings makes the identity's membership unknown. A string claim is
  one group name.
- Unknown membership fails closed. An identity with no fresh record matches no
  group allow, and every group-targeted deny rule, lock and session limit
  applies to it. On a new deployment no identity has a record yet, so until each
  user signs in through OIDC, every group deny and group limit applies to
  everyone, and a group lock tears down the live sessions of every user who has
  not signed in. The Control Plane logs a warning at startup while that is the
  case. `sessionlayer.groups.stale-policy: last-known` applies them to
  last-known members only, at the cost of letting an identity that never signed
  in escape them.
- Users who reach SSH only with certificates or pins must sign in to the
  Dashboard, or complete a device-flow login, at least once per snapshot TTL to
  keep group-based access.
- A group change at the IdP reaches SSH at the user's next sign-in or when the
  record goes stale. Lock the identity to deny someone at once.

`GET /v1/group-snapshots` (`rbac:read`) lists the records: each identity's
groups, when the IdP asserted them, where they were captured, whether they are
fresh, and when they go stale. `?state=stale` lists the identities whose group
allows no longer match until they sign in again. `?identity=` finds an email
identity however it is capitalised, like the session and lease filters.

New settings: `sessionlayer.groups.snapshot-ttl`, `sessionlayer.groups.stale-policy`,
`sessionlayer.groups.max-lock-expansion`. New audit action
`groups.snapshot.capture`; new `authz.decision` detail keys `group_membership`,
`group_membership_unknown_deny`, `group_membership_unknown_limit` and, on
break-glass, `group_membership_unknown_ignored`. New metrics
`sessionlayer.authz.group_membership.unknown_denied`,
`sessionlayer.groups.snapshot.no_claim` and
`sessionlayer.groups.snapshot.capture_failed`.

### CA rotation is staged

`POST /v1/cas/{caId}/rotate` used to store a new key and make it the signing key
in one step, so a new session-CA key signed certificates before any node
trusted it, and every session was refused until nodes caught up. A rotation now
stops at `incoming`: the new key is trusted and exported, and signs nothing.

1. **Rotate.** `POST /v1/cas/{caId}/rotate` stores the new key as `incoming`. A
   kind has one incoming CA at a time; a second rotation is a `409` until the
   first is promoted, or abandoned with `DELETE /v1/cas/{caId}`.
2. **Distribute.** `GET /v1/cas/{caKind}/public-key` now carries `trusted`:
   every key the kind trusts, active first. Install every line in each node's
   `TrustedUserCAKeys` (session CA) or each client's `@cert-authority` entries
   (host CA). The Control Plane cannot see those files, and the Agent does not
   manage them: how long your configuration management takes to reach every
   node is the minimum wait before the next step. Each CA's `trustedSince`
   says when its key was first exported.
3. **Promote.** `POST /v1/cas/{caId}/promote` makes the incoming CA active and
   the active CA `outgoing`. The `ca.promote` audit detail records
   `incomingTrustedForSeconds`, how long the key had been exported.
4. **Drain.** `POST /v1/cas/{caId}/drain` moves the outgoing CA to `expired`,
   out of the trusted set. It waits until certificates the outgoing key signed
   have expired, counted from the promote: 5 minutes for the session CA,
   `sessionlayer.mtls.host-cert-ttl` (1 hour by default) for the host CA,
   because Gateways present host certificates the old key signed until they
   expire and ProxyJump clients need the old `@cert-authority` line until then,
   each plus `sessionlayer.ca.sign-timeout` for a signature still in flight at
   the promote, and no wait for the user-facing CA. An earlier drain is a `409`
   naming when it is allowed (`drainableAt`); `{"force": true}` drains at once,
   for a key believed compromised. Then remove the drained line from nodes and
   clients.

A trusted CA (incoming, active or outgoing) leaves the trusted set only through
a rotation step. `DELETE /v1/cas/{caId}` abandons an incoming CA's rotation and
needs `ca:rotate`; on an outgoing CA it is a `409` that names the drain; the
active CA stays undeletable, and the database refuses it too. `PUT` is a `409`
on any trusted CA: only an expired CA can be edited. An early drain's `409`
carries `drainableAt`, so a client can show when the drain is allowed.

**Scripts written for 0.0.x:** a script that rotated a CA and expected the new
key to be signing must now call `promote` after distributing the key, and `drain` after
the wait. New audit actions `ca.promote` and `ca.drain`; `ca.rotate` now means a
rotation began.

### A key-service signature fails inside the Gateway's deadline

A signature by Azure Key Vault, AWS KMS or Vault could take 45 to 60 seconds to
fail when the service stopped answering, because each client retried with
backoff, and Key Vault read the key before every first signature. Gateways
give up after 10 seconds, so the session had already failed while the Control
Plane kept waiting.

A signature now has a budget, `sessionlayer.ca.sign-timeout` (8 seconds by
default). Past it the signature fails as a retryable outage (gRPC
`UNAVAILABLE`), which a Gateway fails over and retries on. Each key service's
client makes at most two attempts, and Key Vault no longer reads the key before
signing.

**What to configure:**

- `sessionlayer.ca.azure.timeout`, `sessionlayer.ca.aws.timeout` and
  `sessionlayer.ca.vault.timeout` now default to 3 seconds, down from 10.
- The Control Plane refuses to start when `sessionlayer.ca.sign-timeout` is not
  shorter than `sessionlayer.mtls.rpc-timeout`, or when an enabled backend's
  timeout lets its attempts outlive the budget: two attempts and a 200 ms pause
  for Key Vault and KMS, an AppRole login and a sign for Vault. A timeout set
  above 3.9 seconds (Key Vault, KMS) or 4 seconds (Vault) needs a larger
  budget.
- Keep the budget shorter than the Gateways' `cp_rpc_timeout_secs`. The Control
  Plane cannot see that setting.
- A Key Vault key's role no longer needs the `get` permission for signing; the
  adoption still reads the key once.

### A break-glass key used without its PIN or touch is refused and alerted on

The Control Plane mints a break-glass token only when the Gateway reports
(`ResolveBreakglassKeyRequest.sk_flags`, Contracts v2.0.0-alpha.19) that the
key's signature asserted both user presence and user verification. A
registered key presented without them is refused, audited as
`breakglass.resolve` `denied` with reason `user_verification_missing` or
`user_presence_missing` (the detail names the credential and the flags), and
raises the new `breakglass_unverified` security alert, which the shipped
`SecurityAlertRaised` rule pages on: it is what a stolen authenticator looks
like. An unknown key gets the same answer as before, and every break-glass
resolution, refused or not, writes exactly one audit row. A Gateway that does
not report the flags gets no break-glass token: that is audited with reason
`flags_not_reported` and logged as a warning, not paged. Every 1.0.0 Gateway
reports the flags.

### Break-glass takes `sk-ssh-ed25519` keys

`POST /v1/breakglass/credentials` accepts an `sk-ssh-ed25519@openssh.com`
security key as well as `sk-ecdsa-sha2-nistp256@openssh.com`; any other key type
is still a 400. Generate a break-glass key with `ssh-keygen -O verify-required`
and without `-O no-touch-required`: the Gateway now refuses a break-glass
signature that does not assert both user presence and user verification, so a
key registered without user verification can no longer authenticate.
Register only keys generated that way.

## 0.0.2 (superseded)

The `v0.0.2` tag was moved after its first release run, so two different
builds were published under this one version. Treat `v0.0.2` as superseded and
install a later release. Release tags are now protected: they can no longer be
moved or deleted.
