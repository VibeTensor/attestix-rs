use attestix::{verify_delegation_chain, DelegationResult, VerifyError};
use serde_json::Value;

type Verdict = Result<DelegationResult, VerifyError>;

/// Run every chain of one section and list the cases that `check` refuses.
fn run(section: &str, check: fn(&Value, &Verdict) -> bool) {
    let doc: Value = serde_json::from_str(include_str!("../testdata/chain-links.json")).unwrap();
    let key: [u8; 32] = hex::decode(doc["pubkey_raw_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut failures = Vec::new();
    for case in doc[section].as_array().unwrap() {
        let chain: Vec<&str> = case["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        let [.., parent, child] = chain[..] else {
            panic!("a chain needs two tokens")
        };
        let got = verify_delegation_chain(parent, child, &key, doc["now"].as_i64());
        if !check(case, &got) {
            failures.push(format!("{}: {got:?}", case["name"]));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn delegation_chain_links() {
    run("cases", |case, got| match case["reason"].as_str() {
        None => matches!(got, Ok(r) if r.verify()),
        Some(reason) => matches!(got, Err(e) if e.to_string().contains(reason)),
    });
}

#[test]
fn malformed_delegation_tokens() {
    run("malformed", |case, got| {
        matches!(got, Ok(r) if r.verify()) == case["valid"].as_bool().unwrap()
    });
}
