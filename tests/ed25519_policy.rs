//! Shared Ed25519 key and signature policy vectors, copied verbatim from the
//! foundation repo at `VibeTensor/attestix:spec/verify/ed25519-policy/` (see
//! `testdata/ed25519-policy/README.md` for format, sources and licences).
//!
//! Every vector runs; failures are collected and reported together.

use attestix::{decode_did_key, parse_rfc3339, verify_credential};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

/// Raw verify, the same steps as the private `credential::verify_proof`.
fn verify_raw(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), Signature::from_slice(sig)) else {
        return false;
    };
    match VerifyingKey::from_bytes(&pk) {
        Ok(key) => key.verify_strict(msg, &sig).is_ok(),
        Err(_) => false,
    }
}

fn check(v: &Value, now: time::OffsetDateTime) -> Result<(), String> {
    let (input, exp) = (&v["input"], &v["expected"]);
    match v["kind"].as_str().unwrap_or("") {
        "verify_credential" => {
            // A refused issuer did:key is an error: the signature is not valid.
            let (sig_ok, verify) = match verify_credential(input, now) {
                Ok(r) => (r.signature_valid, r.verify()),
                Err(_) => (false, false),
            };
            let want = (
                exp["signature_valid"].as_bool().unwrap(),
                exp["verify"].as_bool().unwrap(),
            );
            if (sig_ok, verify) != want {
                return Err(format!(
                    "(signature_valid, verify) = {:?}, want {want:?}",
                    (sig_ok, verify)
                ));
            }
        }
        "did_key_refused" => {
            let reason = exp["reason"].as_str().unwrap();
            match decode_did_key(input["did"].as_str().unwrap()) {
                Ok(k) => {
                    return Err(format!(
                        "decoded to {}, want refusal ({reason})",
                        hex::encode(k)
                    ))
                }
                Err(e) if !e.to_string().contains(reason) => {
                    return Err(format!("refused with '{e}', want reason '{reason}'"))
                }
                Err(_) => {}
            }
        }
        "did_key_decode" => {
            let got = decode_did_key(input["did"].as_str().unwrap()).map(hex::encode);
            let want = exp["pubkey_raw_hex"].as_str().unwrap();
            if got.as_deref() != Ok(want) {
                return Err(format!("decode = {got:?}, want {want}"));
            }
        }
        "ed25519_verify" => {
            let h = |k: &str| hex::decode(input[k].as_str().unwrap()).unwrap();
            let got = verify_raw(&h("pubkey_hex"), &h("msg_hex"), &h("sig_hex"));
            if got != exp["valid"].as_bool().unwrap() {
                return Err(format!("verify = {got}, want {}", !got));
            }
        }
        other => return Err(format!("unknown vector kind {other}")),
    }
    Ok(())
}

#[test]
fn ed25519_policy_vectors() {
    let doc: Value =
        serde_json::from_str(include_str!("../testdata/ed25519-policy/vectors.json")).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert_eq!(vectors.len() as u64, doc["vector_count"].as_u64().unwrap());
    let now = parse_rfc3339(doc["now_reference"].as_str().unwrap()).unwrap();

    let failures: Vec<String> = vectors
        .iter()
        .filter_map(|v| {
            check(v, now)
                .err()
                .map(|e| format!("{}: {e}", v["id"].as_str().unwrap()))
        })
        .collect();
    eprintln!(
        "ed25519-policy: {}/{} vectors passed",
        vectors.len() - failures.len(),
        vectors.len()
    );
    assert!(
        failures.is_empty(),
        "failing vectors:\n{}",
        failures.join("\n")
    );
}
