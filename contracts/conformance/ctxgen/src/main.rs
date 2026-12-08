// Generates ../decision-context.json: the signed DecisionContext golden that the
// Control Plane (signer, Java) and the Gateway (verifier, Rust) both check
// themselves against. See ../README.md for what each repo asserts.

use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::EncodePublicKey;
use prost::Message;
use serde::Serialize;
use sha2::{Digest, Sha256};

mod sessionlayer {
    pub mod controlplane {
        pub mod v1 {
            include!(concat!(env!("OUT_DIR"), "/sessionlayer.controlplane.v1.rs"));
        }
    }
}
use sessionlayer::controlplane::v1 as cpb;

/// The domain-separation prefix the signature covers before the context bytes
/// (authz.proto, AuthorizeResponse.signature).
const DOMAIN_PREFIX: &[u8] = b"sessionlayer:decision-context:v1\n";

/// The test signing key is derived from this label, so the golden is
/// reproducible without a private key in the repository. It signs nothing but
/// this file.
const TEST_KEY_LABEL: &[u8] = b"sessionlayer conformance: decision-context test signer v1";

/// A field number no 1.x DecisionContext will ever use, standing in for a field
/// a newer Control Plane adds.
const FUTURE_FIELD: u32 = 1000;

#[derive(Serialize, Clone)]
struct Context {
    node_id: &'static str,
    node_name: &'static str,
    allowed_logins: Vec<&'static str>,
    capabilities: Vec<&'static str>,
    principal: &'static str,
    grant_expiry_epoch_seconds: i64,
    policy_epoch: u64,
    decision_ttl_seconds: i64,
    gateway_id: &'static str,
    session_id: &'static str,
    source_address: &'static str,
    issued_at_epoch_seconds: i64,
    identity: &'static str,
    identity_groups: Vec<&'static str>,
    node_labels: Vec<&'static str>,
    access_model: &'static str,
    idle_timeout_seconds: i64,
    session_deadline_epoch_seconds: i64,
    purpose: &'static str,
    hop_decision_id: &'static str,
}

#[derive(Serialize)]
struct Vector {
    name: &'static str,
    note: &'static str,
    expect: &'static str,
    canonical: bool,
    context: Option<Context>,
    signed_context_hex: String,
    signing_input_hex: String,
    signature_der_hex: String,
}

#[derive(Serialize)]
struct Golden {
    schema: &'static str,
    note: &'static str,
    domain_prefix: &'static str,
    domain_prefix_hex: String,
    signature_algorithm: &'static str,
    signer_public_key_spki_der_hex: String,
    vectors: Vec<Vector>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn capability(name: &str) -> i32 {
    cpb::Capability::from_str_name(name).unwrap_or_else(|| panic!("unknown capability {name}")) as i32
}

fn to_proto(c: &Context) -> cpb::DecisionContext {
    cpb::DecisionContext {
        node_id: c.node_id.into(),
        node_name: c.node_name.into(),
        allowed_logins: c.allowed_logins.iter().map(|s| s.to_string()).collect(),
        capabilities: c.capabilities.iter().map(|s| capability(s)).collect(),
        principal: c.principal.into(),
        grant_expiry_epoch_seconds: c.grant_expiry_epoch_seconds,
        policy_epoch: c.policy_epoch,
        decision_ttl_seconds: c.decision_ttl_seconds,
        gateway_id: c.gateway_id.into(),
        session_id: c.session_id.into(),
        source_address: c.source_address.into(),
        issued_at_epoch_seconds: c.issued_at_epoch_seconds,
        identity: c.identity.into(),
        identity_groups: c.identity_groups.iter().map(|s| s.to_string()).collect(),
        node_labels: c.node_labels.iter().map(|s| s.to_string()).collect(),
        access_model: cpb::AccessModel::from_str_name(c.access_model)
            .unwrap_or_else(|| panic!("unknown access model {}", c.access_model))
            as i32,
        idle_timeout_seconds: c.idle_timeout_seconds,
        session_deadline_epoch_seconds: c.session_deadline_epoch_seconds,
        purpose: cpb::AuthorizePurpose::from_str_name(c.purpose)
            .unwrap_or_else(|| panic!("unknown purpose {}", c.purpose))
            as i32,
        hop_decision_id: c.hop_decision_id.into(),
    }
}

fn signing_input(signed_context: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(DOMAIN_PREFIX.len() + signed_context.len());
    msg.extend_from_slice(DOMAIN_PREFIX);
    msg.extend_from_slice(signed_context);
    msg
}

/// Appends a varint field the 1.x schema does not know. Protobuf allows fields
/// in any order, so a 1.x decoder skips it and decodes everything else.
fn with_future_field(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    prost::encoding::uint64::encode(FUTURE_FIELD, &1, &mut out);
    out
}

fn main() {
    let scalar = Sha256::digest(TEST_KEY_LABEL);
    let signing_key = SigningKey::from_bytes(&scalar).expect("test key scalar is in range");
    let verifying_key = VerifyingKey::from(&signing_key);
    let spki = verifying_key
        .to_public_key_der()
        .expect("encode the test public key");

    let sign = |signed_context: &[u8]| -> (Vec<u8>, Vec<u8>) {
        let input = signing_input(signed_context);
        // RFC 6979 deterministic nonce, so regenerating reproduces the file.
        let sig: Signature = signing_key.sign(&input);
        verifying_key.verify(&input, &sig).expect("self-check: verify");
        (input, sig.to_der().as_bytes().to_vec())
    };

    let context = Context {
        node_id: "0190a6e5-7c1e-7d3a-9b2f-4c5d6e7f8a90",
        node_name: "db-prod-1",
        allowed_logins: vec!["deploy", "postgres"],
        capabilities: vec!["CAPABILITY_SHELL", "CAPABILITY_EXEC", "CAPABILITY_SFTP"],
        principal: "deploy",
        // issued 2026-01-01T00:00:00Z; grant one hour; hard end eight hours.
        grant_expiry_epoch_seconds: 1_767_229_200,
        policy_epoch: 42,
        decision_ttl_seconds: 30,
        gateway_id: "0190a6e5-0000-7000-8000-00000000a001",
        session_id: "0190a6e5-0000-7000-8000-00000000c001",
        source_address: "203.0.113.7",
        issued_at_epoch_seconds: 1_767_225_600,
        identity: "alice@example.com",
        identity_groups: vec!["dba", "oncall"],
        node_labels: vec!["env=prod", "role=db"],
        access_model: "ACCESS_MODEL_JIT",
        idle_timeout_seconds: 900,
        session_deadline_epoch_seconds: 1_767_254_400,
        purpose: "AUTHORIZE_PURPOSE_SESSION",
        // A session decision has no hop id; proxy_jump_hop sets it.
        hop_decision_id: "",
    };
    let proto = to_proto(&context);

    // Every field a session decision carries is set, and proxy_jump_hop sets
    // hop_decision_id, so a field an encoder skipped would show up in one of them.
    assert_eq!(
        proto.encoded_len(),
        proto.encode_to_vec().len(),
        "encoded_len agrees with encode"
    );
    let canonical = proto.encode_to_vec();
    assert_eq!(
        cpb::DecisionContext::decode(canonical.as_slice()).expect("self-check: decode"),
        proto,
        "self-check: round trip"
    );

    let (input, signature) = sign(&canonical);
    let all_fields = Vector {
        name: "jit_all_fields",
        note: "Every field of a session decision set (all but hop_decision_id). A signer MUST \
               produce exactly signed_context_hex from `context`; a verifier MUST accept the \
               signature and decode `context`.",
        expect: "valid",
        canonical: true,
        context: Some(context.clone()),
        signed_context_hex: hex(&canonical),
        signing_input_hex: hex(&input),
        signature_der_hex: hex(&signature),
    };

    let future = with_future_field(&canonical);
    let decoded = cpb::DecisionContext::decode(future.as_slice()).expect("self-check: decode");
    assert_eq!(decoded, proto, "self-check: the unknown field is skipped");
    assert_ne!(
        decoded.encode_to_vec(),
        future,
        "self-check: re-encoding the decode loses the unknown field"
    );
    let (future_input, future_signature) = sign(&future);
    let newer_field = Vector {
        name: "field_from_a_newer_control_plane",
        note: "jit_all_fields plus field 1000 (varint 1), which no 1.x schema defines. A verifier \
               that checks the signature over the transmitted bytes accepts it and decodes \
               `context`; one that re-serializes its decode before verifying drops field 1000 \
               and rejects a validly signed context.",
        expect: "valid",
        canonical: false,
        context: Some(context.clone()),
        signed_context_hex: hex(&future),
        signing_input_hex: hex(&future_input),
        signature_der_hex: hex(&future_signature),
    };

    // Same signature, one bit changed in the session deadline's last byte: the
    // signature must no longer verify. Fields encode in field-number order, so
    // that byte sits just before the purpose (field 19), the only later field set.
    let after_deadline = cpb::DecisionContext {
        purpose: proto.purpose,
        ..Default::default()
    }
    .encoded_len();
    assert_eq!(proto.hop_decision_id, "", "self-check: no field after the purpose");
    let mut tampered = canonical.clone();
    let last = tampered.len() - 1 - after_deadline;
    tampered[last] ^= 0x01;
    let tampered_input = signing_input(&tampered);
    let sig = Signature::from_der(&signature).expect("self-check: DER");
    assert!(
        verifying_key.verify(&tampered_input, &sig).is_err(),
        "self-check: tampering breaks the signature"
    );
    let tampered_vector = Vector {
        name: "tampered_session_deadline",
        note: "jit_all_fields with one bit flipped in the last byte of \
               session_deadline_epoch_seconds and the original signature. A verifier MUST \
               reject it and MUST NOT act on any field of it.",
        expect: "bad_signature",
        canonical: false,
        context: None,
        signed_context_hex: hex(&tampered),
        signing_input_hex: hex(&tampered_input),
        signature_der_hex: hex(&signature),
    };

    // A ProxyJump hop decision: purpose, the hop id, the node, and the bindings
    // a session also carries. Every session field is empty or zero.
    let hop = Context {
        node_id: "0190a6e5-7c1e-7d3a-9b2f-4c5d6e7f8a90",
        node_name: "db-prod-1",
        allowed_logins: vec![],
        capabilities: vec![],
        principal: "",
        // issued 2026-01-01T00:00:00Z; signable for ten seconds.
        grant_expiry_epoch_seconds: 1_767_225_610,
        policy_epoch: 42,
        decision_ttl_seconds: 0,
        gateway_id: "0190a6e5-0000-7000-8000-00000000a001",
        session_id: "",
        source_address: "203.0.113.7",
        issued_at_epoch_seconds: 1_767_225_600,
        identity: "alice@example.com",
        identity_groups: vec![],
        node_labels: vec![],
        access_model: "ACCESS_MODEL_UNSPECIFIED",
        idle_timeout_seconds: 0,
        session_deadline_epoch_seconds: 0,
        purpose: "AUTHORIZE_PURPOSE_PROXY_JUMP_HOP",
        hop_decision_id: "0190a6e5-0000-7000-8000-00000000d001",
    };
    let hop_proto = to_proto(&hop);
    let hop_bytes = hop_proto.encode_to_vec();
    assert_eq!(
        cpb::DecisionContext::decode(hop_bytes.as_slice()).expect("self-check: decode"),
        hop_proto,
        "self-check: round trip"
    );
    let (hop_input, hop_signature) = sign(&hop_bytes);
    let hop_vector = Vector {
        name: "proxy_jump_hop",
        note: "An allowed ProxyJump hop decision (authz.proto, AuthorizePurpose): purpose, \
               hop_decision_id, the node and the caller's bindings, every session field empty. \
               A signer MUST produce exactly signed_context_hex from `context`; a verifier MUST \
               accept the signature, and accepts it as a hop decision only, never as a \
               session decision.",
        expect: "valid",
        canonical: true,
        context: Some(hop),
        signed_context_hex: hex(&hop_bytes),
        signing_input_hex: hex(&hop_input),
        signature_der_hex: hex(&hop_signature),
    };

    let golden = Golden {
        schema: "sessionlayer.conformance.decision-context/v1",
        note: "Signed DecisionContext golden, generated by ctxgen from the protos in this \
               repository and self-checked. DO NOT hand-edit - regenerate with `cargo run` in \
               ctxgen/ when authz.proto changes. The signing key is a test key derived in \
               ctxgen/src/main.rs; it signs nothing else.",
        domain_prefix: "sessionlayer:decision-context:v1\n",
        domain_prefix_hex: hex(DOMAIN_PREFIX),
        signature_algorithm: "ECDSA P-256 with SHA-256, signature ASN.1 DER",
        signer_public_key_spki_der_hex: hex(spki.as_bytes()),
        vectors: vec![all_fields, newer_field, tampered_vector, hop_vector],
    };

    let json = serde_json::to_string_pretty(&golden).expect("serialize golden");
    let out = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("ctxgen/ has a parent (conformance/)")
        .join("decision-context.json");
    std::fs::write(&out, json + "\n").expect("write decision-context.json");
    eprintln!("wrote {} vectors to {}", golden.vectors.len(), out.display());
}
