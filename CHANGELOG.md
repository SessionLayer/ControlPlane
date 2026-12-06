# Changelog

Notable changes to the SessionLayer Control Plane, by release. Versions follow
[Semantic Versioning](https://semver.org/); release tags are `vX.Y.Z`.

## Unreleased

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
