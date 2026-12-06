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

## 0.0.2 (superseded)

The `v0.0.2` tag was moved after its first release run, so two different
builds were published under this one version. Treat `v0.0.2` as superseded and
install a later release. Release tags are now protected: they can no longer be
moved or deleted.
