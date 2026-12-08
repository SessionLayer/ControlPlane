# Changelog

Notable changes to the SessionLayer Control Plane, by release. Versions follow
[Semantic Versioning](https://semver.org/); release tags are `vX.Y.Z`.

## Unreleased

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

**Before you upgrade:**

- Configure the IdP to put the groups claim (`sessionlayer.oidc.groups-claim`,
  default `groups`) in every ID token it issues to SessionLayer's client, not
  only when an optional scope asks for it. If the claim needs a scope, add it to
  `sessionlayer.oidc.scopes` and to the Dashboard's `OIDC_SCOPE`. A token
  without the claim changes nothing; one whose claim is not a string or an
  array of strings makes the identity's membership unknown. A string claim is
  one group name.
- Unknown membership fails closed. An identity with no fresh record matches no
  group allow, and every group-targeted deny rule, lock and session limit
  applies to it. After the upgrade no identity has a record yet, so until each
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

**Before you upgrade:** a script that rotated a CA and expected the new key to be
signing must now call `promote` after distributing the key, and `drain` after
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

**Before you upgrade:**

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
`flags_not_reported` and logged as a warning, not paged. Upgrade Gateways
first.

### Break-glass takes `sk-ssh-ed25519` keys

`POST /v1/breakglass/credentials` accepts an `sk-ssh-ed25519@openssh.com`
security key as well as `sk-ecdsa-sha2-nistp256@openssh.com`; any other key type
is still a 400. Generate a break-glass key with `ssh-keygen -O verify-required`
and without `-O no-touch-required`: the Gateway now refuses a break-glass
signature that does not assert both user presence and user verification, so a
key registered without user verification can no longer authenticate.
Re-generate and re-register such a key before upgrading.

## 0.0.2 (superseded)

The `v0.0.2` tag was moved after its first release run, so two different
builds were published under this one version. Treat `v0.0.2` as superseded and
install a later release. Release tags are now protected: they can no longer be
moved or deleted.
