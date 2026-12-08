# Audit action catalog

This is the closed list of `action` values the Control Plane writes to its audit
stream: the `action` field of `AuditEventResource` in the OpenAPI contract, and the
value an audit search filters on. It is part of the contract.

- **Closed.** The Control Plane writes no action that is not listed here. Its CI
  checks that every action in its source is in this file, and that every action
  listed outside "Reserved" is still written somewhere.
- **Stable names.** A listed name is never renamed or given a new meaning, because
  SIEM rules match on it. A new action is a MINOR change; removing one follows the
  deprecation procedure in `contracts/VERSIONING.md`.
- **Exact match.** An audit search matches `action` exactly and does not validate
  it, so a misspelled name returns an empty page, not an error. Copy names from
  here.

Every event also carries an `outcome`, from the closed set `success`, `denied`,
`failure` and `error`. A refusal is `denied`, never `deny`.

Rows are machine-read: the first cell of every table row below is one action.

## Enrollment and component identity

| Action | Emitted when |
|---|---|
| `gateway.enroll` | A Gateway enrolled with an enrollment token and received its mTLS identity. |
| `gateway.renew` | A Gateway renewed its identity certificate. A denial carries its reason in the detail; `fingerprint_mismatch` is the one to alert on. |
| `gateway.renew.generation_mismatch` | A Gateway renewal presented a stale generation counter: a clone signal. |
| `gateway.server_cert.issue` | A Gateway's agent-facing TLS server certificate was issued. |
| `gateway.host_cert.sign` | A Gateway's outer SSH host certificate was signed (ProxyJump) against a hop decision, whose `hop_decision_id` and certified principals the detail carries. A refusal carries its `reason`. |
| `gateway.remove` | An operator removed an enrolled Gateway that owned no node presence and had no open sessions, freeing its name. |
| `gateway.remove_forced` | An operator removed a Gateway that still owned node presence or open sessions. Kept apart from `gateway.remove` so that "who took a live Gateway down" is one search. |
| `gateway_enrollment_token.issue` | A Gateway enrollment token was issued. |
| `gateway_enrollment_token.revoke` | An unconsumed Gateway enrollment token was revoked. |
| `agent.enroll` | An Agent joined and received its mTLS identity. |
| `agent.renew` | An Agent renewed its identity certificate. A denial carries its reason in the detail. |
| `agent.renew.generation_mismatch` | An Agent renewal presented a stale generation counter: a clone signal. |
| `agent.identity.clone_detected` | Clone detection fired and the Agent identity was locked. Not cleared automatically. |
| `agent.revoke` | An Agent credential was revoked (node removal). |
| `join_token.issue` | An Agent join token was issued. |
| `join_token.revoke` | An unconsumed join token was revoked. |
| `bootstrap.provision` | The config-named first admin was provisioned at startup. |
| `bootstrap.claim` | Someone presented the printed-once bootstrap credential; the outcome says whether the claim succeeded. |

## Authentication

| Action | Emitted when |
|---|---|
| `oidc.login` | A browser OIDC login completed (Dashboard, or a device-flow approval). |
| `device.begin` | An SSH device flow started. |
| `device.approve` | A user approved a device flow at the verification page. |
| `otp.issue` | An admin issued a single-use OTP. |
| `otp.verify` | An OTP was presented at SSH authentication. |
| `pin.create` | A key fingerprint was pinned to an identity, or an existing pin was reissued. The detail's `origin` is `admin` for `POST /v1/pins`, or `auto` for the pin the Control Plane creates after an OTP or device-flow login; an `auto` pin's actor is the Gateway that brokered the login. |
| `pin.resolve` | A pinned key authenticated an SSH connection. |
| `pin.revoke` | A pin was revoked. |
| `usercert.resolve` | A user SSH certificate was presented and resolved. |
| `groups.snapshot.capture` | A validated token's IdP groups for an identity were handled (a device-flow approval, a sign-in on the Control Plane's login page, or an IdP REST bearer). `success`: the stored snapshot changed; the detail carries the source, the groups and when the IdP asserted them. `failure` (reason `groups_claim_malformed` or `capture_error`) or `denied` (reason `subject_mismatch`): the groups could not be captured and the existing snapshot was invalidated, so the identity's membership is unknown. A token with no groups claim writes no event. |
| `machine.token.issue` | A machine consumer asked the token endpoint for a bearer token. |
| `machine.credential.issue` | A service-account credential was issued. The detail records the credential type, its expiry, and whether it was issued non-expiring. |
| `machine.credential.revoke` | A service-account credential was revoked. |

## Authorization and sessions

| Action | Emitted when |
|---|---|
| `authz.decision` | A connect-time data-plane decision was made: `success` on allow, `denied` on deny. An allow carries the full snapshot: node, labels, capabilities, access model, source IP and correlation id. A deny carries its `reason`; when the reason is `LOCKED`, the detail's `lock_id` is the id of the lock that denied it, its `id` in `GET /v1/locks`. The detail's `group_membership` says how current the identity's IdP groups were (`fresh`, `stale`, `missing` or `machine`), `group_membership_unknown_deny` is `true` on a deny that only unknown membership caused, `group_membership_unknown_limit` is `true` on an allow whose session limits applied only because membership was unknown, and `group_membership_unknown_ignored` is `true` on a break-glass decision made while membership was unknown. A ProxyJump hop decision carries `purpose: proxy_jump_hop` and, when allowed, its `hop_decision_id`; it opens no session. |
| `platform.authz` | A platform-RBAC permission check ran; the permission is the subject. |
| `session.sign` | A session certificate was signed for an allowed connection. |
| `session.end` | A session ended; the end reason is in the detail. |
| `session.terminate` | An operator terminated a session. |
| `session_lease.release` | An operator released a session-concurrency lease, freeing the slot it held. |

## JIT access

`jit.approve` and `jit.approved` are different events: the first is one approver's
decision at one level, the second is the request becoming approved.

| Action | Emitted when |
|---|---|
| `jit.requested` | A request was submitted (`denied` when no policy matches). |
| `jit.pending` | The request entered the approval chain. |
| `jit.approve` | One approval level was recorded (`denied` for a refused attempt, such as self-approval). |
| `jit.approved` | Every level approved; the grant clock started. |
| `jit.denied` | The request was denied. Terminal. |
| `jit.expired` | The request expired unapproved. |
| `jit.activated` | The grant was first used to connect. |
| `jit.revoked` | An active grant was revoked; a teardown lock is pushed too. |

## Break-glass

`breakglass.authenticated` is the high-priority alert event: it fires when the
emergency path is used, not after review. `breakglass.activation` is the record a
connect creates, and the one the mandatory review refers to.

| Action | Emitted when |
|---|---|
| `breakglass.credential.register` | A FIDO2 break-glass key was registered. |
| `breakglass.credential.revoke` | A break-glass credential was revoked. |
| `breakglass.offline_code.issue` | A batch of offline codes was issued. |
| `breakglass.resolve` | A break-glass credential was presented at SSH authentication. A refusal is `denied` with its reason in the detail. `user_verification_missing` and `user_presence_missing` mean a registered key signed without its PIN or its touch, what a stolen key looks like: those rows name the credential and its identity and raise a security alert. |
| `breakglass.authenticated` | Break-glass authentication succeeded. |
| `breakglass.activation` | The activation record was created on connect, with strict recording forced. The detail's `group_membership`, and `group_membership_unknown_ignored` when membership was unknown, tell the review that group locks were matched on last-known groups only. |
| `breakglass.review` | The mandatory post-hoc review was recorded. |

## Locks and nodes

| Action | Emitted when |
|---|---|
| `lock.create` | A lock was created and pushed to every Gateway. |
| `lock.release` | A lock was released. |
| `node.register` | An agentless node was registered. |
| `node.activate` | A pending node was activated. |
| `node.quarantine` | A node was quarantined (a lock; deny wins). |
| `node.quarantine.release` | A quarantine was lifted. |
| `node.remove` | A node was deregistered and its Agent credential revoked. |
| `node.host_anchors.replace` | An operator replaced the host keys or host CA the Gateway trusts for a node. An alert candidate: it changes what host identity is accepted. |

## Recordings

| Action | Emitted when |
|---|---|
| `recording.begin` | A Gateway registered a session recording. |
| `recording.upload` | An upload credential was issued at session end. |
| `recording.finalize` | The recording was finalized; the detail carries the content digest and hash-chain head. When the Gateway had to leave file-transfer or tunnel entries out of the finalize, the detail also carries `sftp_audit_omitted` or `tunnel_audit_omitted`: the session's `sftp.*` or tunnel events are then incomplete, though the recording still has a marker for each. |
| `recording.replay` | A replay signed URL was issued. Access to recordings is itself audited. |
| `recording.export` | An export signed URL was issued. |
| `recording.legal_hold` | A legal hold was placed or released. |
| `recording.delete` | A governance delete erased the encrypted object. |
| `recording.prune` | Retention pruned an expired recording. |
| `recording.reap` | A recording no Gateway will finalize was marked `failed`: its session ended without a finalize, or its Gateway stopped holding the session. The detail's `reason` is `session_ended_without_finalize` or `session_lost`. |

## In-session channel activity

The Gateway reports these with the recording finalization, so they land when the
session ends: `occurredAt` is the batch's arrival, not the moment of the operation.
They carry metadata only, never content.

One `sftp.<operation>` event per decoded file-transfer operation, with path,
direction, size and a content SHA-256 in the detail. The set of operations is
closed: an operation outside it is stored as `sftp.unknown`.

| Action | Emitted when |
|---|---|
| `sftp.open` | A file was opened and closed with no data transferred. |
| `sftp.opendir` | A directory was opened. |
| `sftp.read` | File content was downloaded. |
| `sftp.write` | File content was uploaded. |
| `sftp.close` | A handle was closed. |
| `sftp.rename` | A path was renamed. |
| `sftp.remove` | A file was removed. |
| `sftp.mkdir` | A directory was created. |
| `sftp.rmdir` | A directory was removed. |
| `sftp.setstat` | Attributes were set by path. |
| `sftp.fsetstat` | Attributes were set by handle. |
| `sftp.realpath` | A path was resolved. |
| `sftp.stat` | A path was examined. |
| `sftp.lstat` | A path was examined without following a symlink. |
| `sftp.readdir` | A directory was listed. |
| `sftp.symlink` | A symlink was created. |
| `sftp.put` | A file was uploaded over scp. |
| `sftp.get` | A file was downloaded over scp. |
| `sftp.audit_incomplete` | The Gateway lost track of the SFTP stream on a channel, so operations after this point on that channel are not in the audit stream. The recording still has the bytes. |
| `sftp.unknown` | The Gateway reported an operation outside this list. |

One `.closed` event per admitted tunnel, deliberately not an opened/closed pair:
the batch arrives at finalize, and an "opened" event stamped with its arrival time
would present a batch fact as a live signal.

| Action | Emitted when |
|---|---|
| `port_forward.closed` | A port-forward tunnel closed; the detail has `capability`, `direction`, `target`, `bytes_in`, `bytes_out` and `duration_seconds`. |
| `x11_forward.closed` | An X11 tunnel closed; the same detail without `target`. |
| `tunnel.unknown` | The Gateway reported a tunnel with an unrecognised capability. |

## Configuration changes

Every config write carries before and after state in the detail. Every prefix is
underscored, however its URL path is spelled.

| Action | Emitted when |
|---|---|
| `rule.create` | A data-plane rule was created. |
| `rule.update` | A data-plane rule was updated. |
| `rule.delete` | A data-plane rule was deleted. |
| `role.create` | A platform role was created. |
| `role.update` | A platform role was updated. |
| `role.delete` | A platform role was deleted. |
| `role_binding.create` | A platform role binding was created. |
| `role_binding.update` | A platform role binding was updated. |
| `role_binding.delete` | A platform role binding was deleted. |
| `ca.create` | A CA configuration was created. |
| `ca.update` | A CA configuration was updated. |
| `ca.delete` | A CA configuration was deleted. For an `incoming` CA, its rotation was abandoned. |
| `ca.rotate` | A CA rotation began: a new key was stored as `incoming`. |
| `ca.promote` | An incoming CA was promoted to `active`; the previous active CA became `outgoing`. The detail's `incomingTrustedForSeconds` is how long the promoted key had been listed by the public-key export, from its `trustedSince` to the promote. |
| `ca.drain` | An outgoing CA was drained to `expired` and left the trusted set. |
| `service_account.create` | A service account was created. |
| `service_account.update` | A service account was updated. |
| `service_account.delete` | A service account was deleted. |
| `node_policy.create` | A node policy was created. |
| `node_policy.update` | A node policy was updated. |
| `node_policy.delete` | A node policy was deleted. |
| `capability_def.create` | A capability definition was created. |
| `capability_def.update` | A capability definition was updated. |
| `capability_def.delete` | A capability definition was deleted. |
| `jit_policy.create` | A JIT policy was created. |
| `jit_policy.update` | A JIT policy was updated. |
| `jit_policy.delete` | A JIT policy was deleted. |
| `breakglass_policy.create` | A break-glass policy was created. |
| `breakglass_policy.delete` | A break-glass policy was deleted. |
| `session_limit_policy.create` | A session-limit policy was created. |
| `session_limit_policy.update` | A session-limit policy was updated. |
| `session_limit_policy.delete` | A session-limit policy was deleted. |
| `operator_settings.update` | The operator settings were updated (retention, WORM mode, OTP lifetime, session-limit defaults). |
| `operator_settings.recording_key.provision` | The customer recording key was set for the first time. |
| `operator_settings.recording_key.rotate` | The customer recording key was replaced. Recordings sealed under the old key stay readable only with the old private key. |

## Audit access

| Action | Emitted when |
|---|---|
| `audit.search` | Someone searched the audit stream; the query dimensions are in the detail. |
| `audit.get` | Someone read one audit event. |
| `audit.verify` | Someone verified the audit hash chain (`GET /v1/audit-chain/verification`). The outcome is `success` when every row walked verified and `failure` when the walk found a break; the detail carries the range walked and, on a failure, its reason and row. |

## Audit retention

| Action | Emitted when |
|---|---|
| `audit.prune` | Retention dropped audit partitions older than its cutoff. The database owner's prune function (`runtime.audit_prune_before`) writes this row into the chain itself, with actor `db:<role>` for the database role that ran it. The detail carries `cutoff`, `retention_days`, `dropped` (the partition names, comma-separated) and the boundary the oldest remaining row must match: `boundary_seq`, `boundary_prev_hash` and `boundary_record_hash`. All three are empty when no older row remains, and this row is then the oldest. A verification that starts at the oldest retained row checks it against the newest `audit.prune` row. |

## Reserved

Names set aside for a planned event. The Control Plane does not write them yet; a
later release may, with the meaning given here.

| Action | Meaning |
|---|---|
| `audit.checkpoint` | A signed checkpoint `{seq, record_hash, ts}` of the audit chain was written to external storage, anchoring the chain from that row on. |
