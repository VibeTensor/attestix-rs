# Changelog

## [0.4.5] - RELEASE_DATE

### Security

- `decode_did_key` and `decode_multibase` refuse small-order and non-canonical Ed25519 keys, as the strict policy shared by all Attestix SDKs requires.

## [0.4.4] - 2026-12-28

- Delegation chains: check `exp` and capability attenuation for every token above the given parent, up to the root, as documented for `not_expired` and `attenuation_is_subset`. Before, only the given pair was checked for both.
- Delegation chains: a token whose `nbf` is more than 60 seconds later than `now_unix` is rejected (`not_expired` is false). The tolerance is `CLOCK_TOLERANCE_SECONDS`; `exp` has none.
- Credentials: a credential whose `issuanceDate` or `validFrom` is more than 60 seconds after `now` is rejected (new `not_before` field, part of `verify()`). Before, a credential dated in the future was accepted. A missing date is not a failure; a malformed one returns `VerifyError::Time`.

## [0.4.3] - 2026-12-27

- Delegation chains: reject a child whose `delegator` is not the audience of its parent, at every link of the proof chain.
- Delegation chains: reject a parent token that is not in the child's `prf`. Both cases return `VerifyError::Structure`.
- Delegation tokens: check a fractional `exp`, which was read as no expiry. Reject tokens that repeat a JSON key or have a claim of the wrong type with `VerifyError::Jwt`.
- Upgrade ed25519-dalek 2 to 3, which pulls curve25519-dalek 5.1.0 and clears RUSTSEC-2026-0620 (AVX-512 backend scalar multiplication bug). The public API of this crate is unchanged; the `std` feature no longer forwards to ed25519-dalek, which has no `std` feature in 3.x.

## [0.4.2] - 2026-10-12

- Use checked canonicalization for untrusted credentials and reject normalized-key collisions.
- Require Rust 1.88 or later.

- Clarify the Rust verifier capabilities currently present on main and source-install requirements.
- Document caller trust, expiry/revocation, canonicalization or capture boundaries without legal-assurance claims.
- Refresh development examples and remove unverified publication/readiness statements.

- Include the verifier hardening merged after 0.4.1; previous artifacts remain unchanged.
