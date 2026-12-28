//! Not-before checks allow 60 s of clock tolerance: a delegation `nbf` and a
//! credential `issuanceDate` / `validFrom` up to 60 s ahead of the verifier
//! clock pass, anything further ahead is rejected. `exp` gets no tolerance.

use attestix::{parse_rfc3339, verify_credential, verify_delegation_chain};
use serde_json::Value;
use time::{Duration, OffsetDateTime};

fn vector(id: &str) -> Value {
    let doc: Value = serde_json::from_str(include_str!("../testdata/vectors.json")).unwrap();
    doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("vector {id} missing"))
        .clone()
}

fn chain_valid_at(now_unix: i64) -> bool {
    let v = vector("ucan-chain-valid-001");
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&hex::decode(v["pubkey_raw_hex"].as_str().unwrap()).unwrap());
    verify_delegation_chain(
        v["input"]["parent_token"].as_str().unwrap(),
        v["input"]["token"].as_str().unwrap(),
        &pubkey,
        Some(now_unix),
    )
    .unwrap()
    .verify()
}

// Both fixture tokens carry nbf = 1767225600 (2026-01-01T00:00:00Z).
const NBF: i64 = 1_767_225_600;

fn issued() -> OffsetDateTime {
    parse_rfc3339("2026-01-01T00:00:00+00:00").unwrap()
}

#[test]
fn nbf_30s_ahead_is_accepted() {
    assert!(chain_valid_at(NBF - 30));
}

#[test]
fn nbf_120s_ahead_is_rejected() {
    assert!(!chain_valid_at(NBF - 120));
}

#[test]
fn issuance_date_30s_ahead_is_accepted() {
    let vc = vector("vc-valid-001")["input"].clone();
    let r = verify_credential(&vc, issued() - Duration::seconds(30)).unwrap();
    assert!(r.not_before);
    assert!(r.verify());
}

#[test]
fn issuance_date_120s_ahead_is_rejected() {
    let vc = vector("vc-valid-001")["input"].clone();
    let r = verify_credential(&vc, issued() - Duration::seconds(120)).unwrap();
    assert!(!r.not_before);
    assert!(!r.verify());
}

fn not_before_with_valid_from(valid_from: &str) -> bool {
    let mut vc = vector("vc-valid-001")["input"].clone();
    vc["validFrom"] = Value::String(valid_from.into());
    // The signature no longer covers the edited credential; only the
    // not-before flag is under test here.
    verify_credential(&vc, issued()).unwrap().not_before
}

#[test]
fn valid_from_30s_ahead_is_accepted() {
    assert!(not_before_with_valid_from("2026-01-01T00:00:30+00:00"));
}

#[test]
fn valid_from_120s_ahead_is_rejected() {
    assert!(!not_before_with_valid_from("2026-01-01T00:02:00+00:00"));
}
