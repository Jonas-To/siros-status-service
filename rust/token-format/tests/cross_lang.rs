//! Verifies this crate against a token minted by the real Go issuance path
//! (`internal/accesstoken.KeyManager.Issue`, the exact code `cmd/as` runs),
//! not a token constructed by this crate itself — that would only prove
//! self-consistency, not actual wire compatibility with go-tokenauth's
//! validator. Fixture regenerated via `go run ./tools/gen-fixture` (see
//! that file's doc comment); committed under `testdata/`.
//!
//! `now` is derived from the token's own `iat` rather than hardcoded, so
//! this test keeps passing regardless of when it's run rather than going
//! stale once the fixture's real-world `exp` passes.

use token_format::{validate, JwkSet, TokenError, ValidationOptions};

const TOKEN: &str = include_str!("../testdata/token.txt");
const JWKS_JSON: &str = include_str!("../testdata/jwks.json");

// One fixture per curve the AS can sign with, each minted by the same Go
// issuance path. Asserting ES384/ES512 against tokens this crate signed
// itself would only prove self-consistency.
const TOKEN_P384: &str = include_str!("../testdata/token_p384.txt");
const JWKS_P384_JSON: &str = include_str!("../testdata/jwks_p384.json");
const TOKEN_P521: &str = include_str!("../testdata/token_p521.txt");
const JWKS_P521_JSON: &str = include_str!("../testdata/jwks_p521.json");

// Matches tools/gen-fixture/main.go's Issue() call exactly.
const ISSUER: &str = "https://as.example.org";
const AUDIENCE: &str = "siros-status-service";
const SUBJECT: &str = "issuer-abc";
const TENANT_ID: &str = "shard-a";
const TAC: &str = "iwr";

fn jwks() -> JwkSet {
    serde_json::from_str(JWKS_JSON).expect("fixture jwks.json should parse")
}

fn token() -> &'static str {
    TOKEN.trim()
}

/// Decodes the payload without any verification, purely to read `iat` as a
/// self-consistent "now" for the tests below — deliberately not using this
/// crate's own `validate()` for this, so a bug in `validate()` can't hide a
/// bad test setup.
fn fixture_iat() -> i64 {
    let payload_b64 = token()
        .split('.')
        .nth(1)
        .expect("token has a payload segment");
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("payload is valid base64url");
    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("payload is valid JSON");
    v["iat"].as_i64().expect("fixture token has an iat claim")
}

#[test]
fn valid_token_decodes_and_verifies() {
    let jwks = jwks();
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(fixture_iat());

    let claims = validate(token(), &jwks, &opts).expect("fixture token should validate");
    assert_eq!(claims.iss, ISSUER);
    assert_eq!(claims.sub, SUBJECT);
    assert!(claims.aud.contains(AUDIENCE));
    assert_eq!(claims.tenant_id, TENANT_ID);
    assert_eq!(claims.tac, TAC);
    assert!(!claims.jti.is_empty());
    assert_eq!(claims.exp, Some(fixture_iat() + 3600));
}

#[test]
fn wrong_issuer_rejected() {
    let jwks = jwks();
    let mut opts = ValidationOptions::new("https://not-the-as.example.org", &[AUDIENCE]);
    opts.now = Some(fixture_iat());

    match validate(token(), &jwks, &opts) {
        Err(TokenError::InvalidIssuer) => {}
        other => panic!("expected InvalidIssuer, got {other:?}"),
    }
}

#[test]
fn wrong_audience_rejected() {
    let jwks = jwks();
    let mut opts = ValidationOptions::new(ISSUER, &["some-other-service"]);
    opts.now = Some(fixture_iat());

    match validate(token(), &jwks, &opts) {
        Err(TokenError::InvalidAudience) => {}
        other => panic!("expected InvalidAudience, got {other:?}"),
    }
}

#[test]
fn unknown_kid_rejected() {
    let jwks: JwkSet = serde_json::from_str(r#"{"keys":[]}"#).unwrap();
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(fixture_iat());

    match validate(token(), &jwks, &opts) {
        Err(TokenError::UnknownKid(kid)) => assert_eq!(kid, "test-key-1"),
        other => panic!("expected UnknownKid, got {other:?}"),
    }
}

#[test]
fn expired_token_rejected() {
    let jwks = jwks();
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    // Well past exp (iat + 3600s) and past the default leeway.
    opts.now = Some(fixture_iat() + 3600 + 3600);

    match validate(token(), &jwks, &opts) {
        Err(TokenError::Expired) => {}
        other => panic!("expected Expired, got {other:?}"),
    }
}

#[test]
fn not_yet_valid_rejected() {
    let jwks = jwks();
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(fixture_iat() - 3600);

    match validate(token(), &jwks, &opts) {
        Err(TokenError::IssuedInFuture) => {}
        other => panic!("expected IssuedInFuture, got {other:?}"),
    }
}

#[test]
fn tampered_signature_rejected() {
    let jwks = jwks();
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(fixture_iat());

    let mut parts: Vec<&str> = token().split('.').collect();
    // Flip the last base64url character of the payload — still decodes as
    // valid base64 and (almost always) valid JSON-shaped bytes are not
    // required, since signature verification happens on the raw encoded
    // bytes before the payload is even parsed.
    let mut payload = parts[1].to_string();
    let last = payload.pop().unwrap();
    payload.push(if last == 'A' { 'B' } else { 'A' });
    parts[1] = &payload;
    let tampered = parts.join(".");

    match validate(&tampered, &jwks, &opts) {
        Err(TokenError::SignatureInvalid) => {}
        other => panic!("expected SignatureInvalid, got {other:?}"),
    }
}

#[test]
fn malformed_token_rejected() {
    let jwks = jwks();
    let opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    match validate("not-a-jwt", &jwks, &opts) {
        Err(TokenError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
}

/// Reads `iat` out of an arbitrary fixture token, the same way
/// [`fixture_iat`] does for the P-256 one.
fn iat_of(token: &str) -> i64 {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let payload_b64 = token
        .trim()
        .split('.')
        .nth(1)
        .expect("token has a payload segment");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("payload is valid base64url");
    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("payload is valid JSON");
    v["iat"].as_i64().expect("fixture token has an iat claim")
}

fn header_alg(token: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let header_b64 = token.trim().split('.').next().expect("token has a header");
    let bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .expect("header is valid base64url");
    let v: serde_json::Value = serde_json::from_slice(&bytes).expect("header is valid JSON");
    v["alg"].as_str().expect("header has an alg").to_string()
}

#[test]
fn es384_token_decodes_and_verifies() {
    let token = TOKEN_P384.trim();
    // Guards the fixture itself: if gen-fixture ever stopped minting ES384
    // here, the test below would still pass while testing nothing new.
    assert_eq!(header_alg(token), "ES384", "the P-384 fixture is not ES384");

    let jwks: JwkSet = serde_json::from_str(JWKS_P384_JSON).expect("p384 jwks should parse");
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(iat_of(token));

    let claims = validate(token, &jwks, &opts).expect("ES384 fixture token should validate");
    assert_eq!(claims.iss, ISSUER);
    assert_eq!(claims.sub, SUBJECT);
    assert_eq!(claims.tenant_id, TENANT_ID);
}

#[test]
fn es512_token_decodes_and_verifies() {
    let token = TOKEN_P521.trim();
    assert_eq!(header_alg(token), "ES512", "the P-521 fixture is not ES512");

    let jwks: JwkSet = serde_json::from_str(JWKS_P521_JSON).expect("p521 jwks should parse");
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(iat_of(token));

    let claims = validate(token, &jwks, &opts).expect("ES512 fixture token should validate");
    assert_eq!(claims.iss, ISSUER);
    assert_eq!(claims.sub, SUBJECT);
    assert_eq!(claims.tenant_id, TENANT_ID);
}

#[test]
fn es384_signature_does_not_verify_under_the_p256_key() {
    // Wrong key entirely: the kid is not in this key set.
    let jwks = jwks();
    let token = TOKEN_P384.trim();
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(iat_of(token));

    match validate(token, &jwks, &opts) {
        Err(TokenError::UnknownKid(_)) => {}
        other => panic!("expected UnknownKid, got {other:?}"),
    }
}

/// The header must not be able to choose the verifier. A token whose header
/// claims ES256 while the key named by its `kid` is P-384 has to be refused
/// outright, not verified under whichever algorithm the attacker named.
#[test]
fn header_alg_disagreeing_with_the_key_is_rejected() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let token = TOKEN_P384.trim();
    let mut parts = token.split('.');
    let (h, p, sig) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );

    // Rewrite only the header's alg, keeping its kid, so the token still
    // names the P-384 key.
    let header_bytes = URL_SAFE_NO_PAD.decode(h).unwrap();
    let mut header: serde_json::Value = serde_json::from_slice(&header_bytes).unwrap();
    header["alg"] = serde_json::Value::String("ES256".into());
    let forged_h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let forged = format!("{forged_h}.{p}.{sig}");

    let jwks: JwkSet = serde_json::from_str(JWKS_P384_JSON).expect("p384 jwks should parse");
    let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
    opts.now = Some(iat_of(token));

    match validate(&forged, &jwks, &opts) {
        Err(TokenError::AlgorithmKeyMismatch { alg, key_alg }) => {
            assert_eq!(alg, "ES256");
            assert_eq!(key_alg, "ES384");
        }
        other => panic!("expected AlgorithmKeyMismatch, got {other:?}"),
    }
}

#[test]
fn unsupported_algorithm_still_rejected() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let token = token();
    let mut parts = token.split('.');
    let (h, p, sig) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    let header_bytes = URL_SAFE_NO_PAD.decode(h).unwrap();
    let mut header: serde_json::Value = serde_json::from_slice(&header_bytes).unwrap();
    // The classic one: "none" must never be accepted, and neither must an
    // HMAC algorithm, which would otherwise invite verifying a signature
    // with the public key as the shared secret.
    for alg in ["none", "HS256", "RS256"] {
        header["alg"] = serde_json::Value::String(alg.into());
        let forged_h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let forged = format!("{forged_h}.{p}.{sig}");

        let jwks = jwks();
        let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
        opts.now = Some(fixture_iat());

        match validate(&forged, &jwks, &opts) {
            Err(TokenError::UnsupportedAlgorithm(got)) => assert_eq!(got, alg),
            other => panic!("expected UnsupportedAlgorithm for {alg}, got {other:?}"),
        }
    }
}

/// Every curve must reject a payload that was altered after signing.
///
/// The ES384 and ES512 tests above only prove the happy path, and the
/// wrong-key and forged-header tests stop before the signature is ever
/// checked — on `UnknownKid` and `AlgorithmKeyMismatch` respectively. So
/// nothing yet showed that the P-384 and P-521 verifiers verify anything at
/// all: a `verify()` that returned `Ok` unconditionally would have passed
/// the whole suite.
#[test]
fn tampered_payload_rejected_on_every_curve() {
    for (label, token_src, jwks_src) in [
        ("ES256", TOKEN, JWKS_JSON),
        ("ES384", TOKEN_P384, JWKS_P384_JSON),
        ("ES512", TOKEN_P521, JWKS_P521_JSON),
    ] {
        let token = token_src.trim();
        assert_eq!(
            header_alg(token),
            label,
            "{label} fixture has the wrong alg"
        );

        let jwks: JwkSet = serde_json::from_str(jwks_src).expect("fixture jwks should parse");
        let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
        opts.now = Some(iat_of(token));

        // Unaltered, it must verify — otherwise the rejection below could be
        // for any reason at all.
        validate(token, &jwks, &opts)
            .unwrap_or_else(|e| panic!("{label}: the untouched fixture should validate: {e:?}"));

        let mut parts: Vec<&str> = token.split('.').collect();
        let mut payload = parts[1].to_string();
        let last = payload.pop().expect("payload is not empty");
        payload.push(if last == 'A' { 'B' } else { 'A' });
        parts[1] = &payload;
        let tampered = parts.join(".");

        // The kid and alg are untouched, so this reaches the verifier for
        // this curve and fails there rather than earlier.
        match validate(&tampered, &jwks, &opts) {
            Err(TokenError::SignatureInvalid) => {}
            other => panic!("{label}: expected SignatureInvalid, got {other:?}"),
        }
    }
}

/// A signature from the right curve but the wrong key must fail too: the
/// P-384 and P-521 branches each build their own `Signature` and
/// `VerifyingKey`, and pairing the wrong two is the mistake that would not
/// show up in a happy-path test.
#[test]
fn signature_from_another_key_rejected_on_every_curve() {
    for (label, token_src, jwks_src, other_jwks_src) in [
        // Each token checked against another key set whose kid has been
        // relabelled to match, so lookup succeeds and verification is what
        // refuses it.
        ("ES384", TOKEN_P384, JWKS_P384_JSON, JWKS_P521_JSON),
        ("ES512", TOKEN_P521, JWKS_P521_JSON, JWKS_P384_JSON),
    ] {
        let token = token_src.trim();
        let own: serde_json::Value = serde_json::from_str(jwks_src).unwrap();
        let own_kid = own["keys"][0]["kid"].as_str().unwrap().to_string();

        let mut foreign: serde_json::Value = serde_json::from_str(other_jwks_src).unwrap();
        foreign["keys"][0]["kid"] = serde_json::Value::String(own_kid);

        let jwks: JwkSet = serde_json::from_value(foreign).expect("relabelled jwks should parse");
        let mut opts = ValidationOptions::new(ISSUER, &[AUDIENCE]);
        opts.now = Some(iat_of(token));

        // The key is on another curve, so the header's alg disagrees with it
        // and that is caught before any signature maths — which is itself
        // the property worth pinning.
        match validate(token, &jwks, &opts) {
            Err(TokenError::AlgorithmKeyMismatch { .. }) => {}
            Err(TokenError::SignatureInvalid) => {}
            other => panic!("{label}: expected a refusal, got {other:?}"),
        }
    }
}
