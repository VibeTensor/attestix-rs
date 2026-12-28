//! UCAN delegation-chain verification (EdDSA JWTs).
//!
//! Matches `attestix/services/delegation_service.py`. Delegations are **NOT**
//! JCS-signed: each is a compact EdDSA JWT. The signed message is
//! `base64url(header).base64url(payload)` (unpadded, per the JWT spec - distinct
//! from the *padded* base64url of the VC `proofValue`). Only `alg=EdDSA` is
//! accepted (`alg:none` is rejected).
//!
//! Chain verification (recursive over `prf[]`):
//!  1. each JWT signature verifies under the server key;
//!  2. each JWT is not expired (`exp`) and not used before `nbf` - checked
//!     when `now` is supplied, for every token up to the root. `nbf` may be up
//!     to [`CLOCK_TOLERANCE_SECONDS`] ahead of `now`; `exp` has no tolerance;
//!  3. cycles (a repeated `jti`) are rejected;
//!  4. capability attenuation: a child's `att` MUST be a subset of its parent's,
//!     at every link up to the root;
//!  5. the parent MUST be in the child's `prf`, and at every link the child's
//!     `delegator` MUST be the parent's `aud`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;

use crate::error::VerifyError;

/// Clock tolerance, in seconds, for every not-before check: a delegation `nbf`
/// and a credential `issuanceDate` / `validFrom` may be this far ahead of the
/// verifier clock. Expiry (`exp`, `expirationDate`) has no tolerance.
pub const CLOCK_TOLERANCE_SECONDS: i64 = 60;

/// Structured result of verifying a two-link delegation chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegationResult {
    /// The parent (root) JWT signature verifies under the server key.
    pub parent_signature_valid: bool,
    /// The child JWT signature verifies under the server key.
    pub child_signature_valid: bool,
    /// At every link of the chain, the child's `att` is a subset of its parent's.
    pub attenuation_is_subset: bool,
    /// No token in the chain, up to the root, is expired or before its `nbf`
    /// (only meaningful when `now` is given).
    pub not_expired: bool,
}

impl DelegationResult {
    /// `verify` = both signatures valid AND attenuation is a subset AND not expired.
    pub fn verify(&self) -> bool {
        self.parent_signature_valid
            && self.child_signature_valid
            && self.attenuation_is_subset
            && self.not_expired
    }
}

/// A decoded JWT: its header/payload JSON plus the exact signed bytes.
struct DecodedJwt {
    header: Value,
    payload: Value,
    signing_input: Vec<u8>,
    signature: Vec<u8>,
}

/// Accepts any JSON value in which no object repeats a key.
struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeys)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = UniqueKeys;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E: Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E: Error>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_unit<E: Error>(self) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<UniqueKeys>()?.is_some() {}
        Ok(self)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(A::Error::custom("repeated key"));
            }
            map.next_value::<UniqueKeys>()?;
        }
        Ok(self)
    }
}

fn parse_object(bytes: &[u8], error: VerifyError) -> Result<Value, VerifyError> {
    serde_json::from_slice::<UniqueKeys>(bytes)
        .and_then(|_| serde_json::from_slice::<Value>(bytes))
        .ok()
        .filter(Value::is_object)
        .ok_or(error)
}

/// The time claims, read as numbers from the text. `Value` cannot tell a number
/// from an object that uses serde_json's private number key.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct Times {
    exp: Option<f64>,
    nbf: Option<f64>,
    iat: Option<f64>,
}

/// Refuse claims of the wrong type, which would otherwise read as absent.
fn check_claims(payload: &Value) -> Result<(), VerifyError> {
    let all = |names: &[&str], ok: fn(&Value) -> bool| {
        names.iter().all(|name| payload.get(name).is_none_or(ok))
    };
    if !all(&["iss", "aud", "sub", "delegator", "jti"], Value::is_string) {
        return Err(VerifyError::Jwt("a text claim is not a string"));
    }
    if !all(&["exp", "nbf", "iat"], |v| {
        v.as_f64().is_some_and(f64::is_finite)
    }) {
        return Err(VerifyError::Jwt("a time claim is not a number"));
    }
    if !all(&["att", "prf"], |v| {
        v.as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
    }) {
        return Err(VerifyError::Jwt("att or prf is not a list of strings"));
    }
    Ok(())
}

/// Split a compact JWT into header / payload / signature and recover the signed
/// bytes (`b64url(header).b64url(payload)`).
fn decode_jwt(token: &str) -> Result<DecodedJwt, VerifyError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(VerifyError::Jwt("compact JWT must have 3 segments"));
    }
    let header_bytes = b64url_decode(parts[0])?;
    let payload_bytes = b64url_decode(parts[1])?;
    let signature = b64url_decode(parts[2])?;
    let header = parse_object(&header_bytes, VerifyError::Jwt("bad header JSON"))?;
    let payload = parse_object(&payload_bytes, VerifyError::Jwt("bad payload JSON"))?;
    serde_json::from_slice::<Times>(&payload_bytes)
        .map_err(|_| VerifyError::Jwt("a time claim is not a number"))?;
    check_claims(&payload)?;

    let mut signing_input = Vec::with_capacity(parts[0].len() + 1 + parts[1].len());
    signing_input.extend_from_slice(parts[0].as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(parts[1].as_bytes());

    Ok(DecodedJwt {
        header,
        payload,
        signing_input,
        signature,
    })
}

/// Verify a single JWT's EdDSA signature under `server_pubkey`.
///
/// Rejects any `alg` other than `EdDSA` (notably `none`).
fn verify_jwt_signature(jwt: &DecodedJwt, server_pubkey: &[u8; 32]) -> bool {
    match jwt.header.get("alg").and_then(Value::as_str) {
        Some("EdDSA") => {}
        _ => return false, // reject alg:none and anything else
    }
    let sig = match Signature::from_slice(&jwt.signature) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let key = match VerifyingKey::from_bytes(server_pubkey) {
        Ok(k) => k,
        Err(_) => return false,
    };
    key.verify_strict(&jwt.signing_input, &sig).is_ok()
}

/// `att` claim as a set of capability strings.
fn att_set(payload: &Value) -> BTreeSet<String> {
    payload
        .get("att")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// `exp` claim (Unix seconds, fraction dropped) if present. `check_claims` has
/// already refused every value that is not a number.
fn exp_seconds(payload: &Value) -> Option<f64> {
    payload
        .get("exp")
        .and_then(Value::as_f64)
        .map(|exp| exp.trunc())
}

/// Whether `now` is inside the token's `exp` and `nbf` window. `nbf` may be up
/// to [`CLOCK_TOLERANCE_SECONDS`] ahead of `now`; `exp` has no tolerance.
fn in_time(payload: &Value, now_unix: Option<i64>) -> bool {
    let Some(now) = now_unix.map(|n| n as f64) else {
        return true;
    };
    let nbf = payload.get("nbf").and_then(Value::as_f64);
    exp_seconds(payload).is_none_or(|e| now < e)
        && nbf.is_none_or(|n| n <= now + CLOCK_TOLERANCE_SECONDS as f64)
}

/// Entries of the `prf` claim.
fn proofs(payload: &Value) -> impl Iterator<Item = &Value> {
    payload
        .get("prf")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// Require every token embedded above `child` to have been delegated on by the
/// agent that received it. Returns whether every link narrows the capabilities
/// and whether every ancestor is in its time window.
fn check_links(
    child: &Value,
    server_pubkey: &[u8; 32],
    now_unix: Option<i64>,
) -> Result<(bool, bool), VerifyError> {
    let (mut narrows, mut in_window) = (true, true);
    for proof in proofs(child) {
        let parent = decode_jwt(proof.as_str().ok_or(VerifyError::Structure(
            "Malformed parent token in proof chain",
        ))?)?;
        if !verify_jwt_signature(&parent, server_pubkey) {
            return Err(VerifyError::Structure(
                "Broken chain: invalid parent signature",
            ));
        }
        let delegator = child.get("delegator").and_then(Value::as_str);
        if delegator.unwrap_or("").is_empty()
            || delegator != parent.payload.get("aud").and_then(Value::as_str)
        {
            return Err(VerifyError::Structure(
                "Broken chain: delegator is not the parent's audience",
            ));
        }
        narrows &= att_set(child).is_subset(&att_set(&parent.payload));
        in_window &= in_time(&parent.payload, now_unix);
        let (n, w) = check_links(&parent.payload, server_pubkey, now_unix)?;
        narrows &= n;
        in_window &= w;
    }
    Ok((narrows, in_window))
}

/// Verify a parent→child delegation chain.
///
/// - `parent_token`, `token` are the compact EdDSA JWTs.
/// - `server_pubkey` is the single server key that signs every token.
/// - `now_unix` is the current time in Unix seconds for expiry checks; pass
///   `None` to skip the expiry check.
///
/// When both signatures are valid, a broken link between a child and its parent
/// is returned as [`VerifyError::Structure`].
pub fn verify_delegation_chain(
    parent_token: &str,
    token: &str,
    server_pubkey: &[u8; 32],
    now_unix: Option<i64>,
) -> Result<DelegationResult, VerifyError> {
    let parent = decode_jwt(parent_token)?;
    let child = decode_jwt(token)?;

    let parent_signature_valid = verify_jwt_signature(&parent, server_pubkey);
    let child_signature_valid = verify_jwt_signature(&child, server_pubkey);

    let (mut ancestors_narrow, mut ancestors_in_time) = (true, true);
    if parent_signature_valid && child_signature_valid {
        if !proofs(&child.payload).any(|p| p.as_str() == Some(parent_token)) {
            return Err(VerifyError::Structure(
                "Broken chain: a listed parent is not in the child proof chain",
            ));
        }
        (ancestors_narrow, ancestors_in_time) =
            check_links(&child.payload, server_pubkey, now_unix)?;
    }

    // Cycle detection over jti across the chain.
    let parent_jti = parent.payload.get("jti").and_then(Value::as_str);
    let child_jti = child.payload.get("jti").and_then(Value::as_str);
    let cycle = match (parent_jti, child_jti) {
        (Some(p), Some(c)) => p == c,
        _ => false,
    };

    // Attenuation: child att MUST be a subset of parent att.
    let parent_att = att_set(&parent.payload);
    let child_att = att_set(&child.payload);
    let attenuation_is_subset = child_att.is_subset(&parent_att);

    // Time: every token up to the root must satisfy nbf <= now + tolerance and now < exp.
    let not_expired = in_time(&parent.payload, now_unix)
        && in_time(&child.payload, now_unix)
        && ancestors_in_time;

    Ok(DelegationResult {
        parent_signature_valid,
        child_signature_valid,
        attenuation_is_subset: attenuation_is_subset && ancestors_narrow && !cycle,
        not_expired,
    })
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, VerifyError> {
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|_| VerifyError::Base64("invalid unpadded base64url"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn subset_attenuation() {
        let parent = json!({"att": ["read", "write", "delete"]});
        let child = json!({"att": ["read", "write"]});
        assert!(att_set(&child).is_subset(&att_set(&parent)));
    }

    #[test]
    fn escalation_not_subset() {
        let parent = json!({"att": ["read", "write", "delete"]});
        let child = json!({"att": ["read", "admin"]});
        assert!(!att_set(&child).is_subset(&att_set(&parent)));
    }
}
