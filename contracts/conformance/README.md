# gRPC conformance vectors

Machine-readable vectors for the Control Plane's gRPC plane
(`proto/sessionlayer/controlplane/v1`), so each consumer's own CI catches
cross-repo drift without a peer binary. The Agent↔Gateway wire has its own
vectors in [`../wire/conformance/`](../wire/conformance/README.md).

| File | Pins | Asserted by |
|---|---|---|
| `grpc-negotiation-vectors.json` | the advertised gRPC range, the N-1 window rule, version resolution, and the client's check of `ServerHello.selected` | ControlPlane, Gateway, Agent |
| `decision-context.json` | the bytes of a signed `DecisionContext`, the signing input, and verification over the transmitted bytes | ControlPlane (signer), Gateway (verifier) |

The Control Plane vendors `contracts/` whole; the Gateway and the Agent list
these files in their `scripts/vendor-contracts.sh`.

## `grpc-negotiation-vectors.json`

Hand-written: these are truth tables of the rules in `VERSIONING.md` §3–§4
and `handshake.proto`, not encodings, so there is nothing to generate them
from. Versions are `"MAJOR.MINOR"`; an unset range or version is `"0.0"`.

- **`advertised`**: each component asserts that the range it puts in
  `ComponentInfo` equals `expect` for its own `endpoint`.
- **`window`**: a component whose protocol is at `current` keeps
  `protocol_min` at `expect_min`. The Control Plane computes its minimum, so
  it runs every row through that computation; the Gateway and the Agent hold
  constants, and assert the row for their own current version.
- **`resolve`**: run `a` and `b` through the repo's own negotiation code, in
  both orders, and assert the selected version or `"reject"`. A range that
  spans majors or is inverted rejects, whatever the other side advertises.
- **`client_checks`**: given the client's own range and a `ServerHello`
  `selected`, the client accepts or refuses. A refusal means the client makes
  no further call on that channel.

## `decision-context.json`

Generated, never hand-written: `ctxgen/` builds a `DecisionContext` with prost
from the protos in this repository, signs it with a test key derived from a
fixed label (RFC 6979, so the output is reproducible), and self-checks every
vector. The `gate` job regenerates the file and fails if the committed copy
differs, so an `authz.proto` change cannot leave the golden behind.

```
cd ctxgen && cargo run          # rewrites ../decision-context.json; commit it
```

Each vector has `expect` (`valid` or `bad_signature`), `canonical`, an
optional `context` (field values, named as in the proto, enums by name), and
the hex of `signed_context`, of the signing input (`domain_prefix` followed by
`signed_context`) and of the DER signature. `signer_public_key_spki_der_hex`
verifies every signature.

**Signer (Control Plane).** For each `canonical` vector, build the context
from `context` through the code path that builds a real one, and assert that
its serialization equals `signed_context_hex` and its signing input equals
`signing_input_hex`. Verifying `signature_der_hex` with the JDK against the
public key pins the signature encoding (ASN.1 DER, not raw `r‖s`).

**Verifier (Gateway).** For each vector, run the repo's signature check over
`signed_context_hex` exactly as given:

- `valid` vectors verify, and decoding the same bytes yields `context`.
- `bad_signature` vectors are refused.
- For `proxy_jump_hop`, also assert that the context is accepted as a
  ProxyJump hop decision and refused as a session decision, and that
  `jit_all_fields` is refused as a hop decision (`authz.proto`,
  `AuthorizePurpose`).
- For `field_from_a_newer_control_plane`, also assert that re-encoding the
  decoded context does *not* reproduce the transmitted bytes. That is the
  reason `authz.proto` requires verification over the transmitted bytes: a
  verifier that re-serialized would refuse a validly signed context from a
  newer Control Plane.
