//! Portable client proof fixtures, verified by the canonical Rust `DPoP` authority.
//! Reference signatures must verify, but platform ECDSA signatures need not match byte-for-byte.

use std::{collections::HashSet, error::Error, io};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keylix_dpop::{
    Clock, DpopError, DpopNonce, DpopPortError, DpopRequest, DpopVerifier, EffectiveRequestTarget,
    InMemoryReplayStore, UnverifiedDpopProof, VerificationPolicy,
};
use serde_json::Value;

const FIXTURES: &str = include_str!("fixtures/client-proof-vectors.json");

#[derive(Clone, Copy)]
struct FixtureClock;

impl Clock for FixtureClock {
    fn unix_seconds(&self) -> Result<i64, DpopPortError> {
        Ok(1_700_000_000)
    }
}

fn required_text<'a>(object: &'a Value, field: &str) -> Result<&'a str, Box<dyn Error>> {
    Ok(object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::other(format!("missing string field {field}")))?)
}

// The canonical public-conformance tree contains the authoritative test input.
// The private client-consumption mirror is optional in the projected community
// tree, but if present in canonical development it must remain byte-identical.
#[test]
fn kx_client_90_private_consumer_fixture_cannot_drift() -> Result<(), Box<dyn Error>> {
    let mirror = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../client/tests/consumed/proof-vectors.json");
    if mirror.is_file() {
        assert_eq!(std::fs::read_to_string(mirror)?, FIXTURES);
    }
    Ok(())
}

fn check_reference_claims(
    vector: &Value,
    proof: &str,
    target: &EffectiveRequestTarget,
) -> Result<(), Box<dyn Error>> {
    let id = required_text(vector, "id")?;
    let request = &vector["request"];
    let method = required_text(request, "method")?;
    let token = request.get("accessToken").and_then(Value::as_str);
    let nonce = request.get("nonce").and_then(Value::as_str);
    let segments: Vec<&str> = proof.split('.').collect();
    assert_eq!(segments.len(), 3, "invalid compact JWS: {id}");
    assert_eq!(
        vector["expectedProofSegments"]
            .as_object()
            .map(serde_json::Map::len),
        Some(3),
        "unexpected compact-JWS segments: {id}"
    );
    assert_eq!(
        URL_SAFE_NO_PAD.decode(segments[2])?.len(),
        64,
        "wrong ES256 R||S length: {id}"
    );
    let protected: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segments[0])?)?;
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segments[1])?)?;
    assert_eq!(protected["typ"], "dpop+jwt", "wrong typ: {id}");
    assert_eq!(protected["alg"], "ES256", "wrong alg: {id}");
    assert_eq!(protected["jwk"], vector["key"], "public key mismatch: {id}");
    assert!(
        protected["jwk"].get("d").is_none(),
        "private key leaked: {id}"
    );
    assert!(
        vector["key"].get("d").is_none(),
        "fixture key must be public: {id}"
    );
    assert_eq!(required_text(&claims, "htm")?, method, "method claim: {id}");
    assert_eq!(
        required_text(&claims, "htu")?,
        target.as_str(),
        "target claim: {id}"
    );
    assert_eq!(
        required_text(&claims, "jti")?,
        required_text(vector, "fixedJti")?
    );
    assert_eq!(claims["iat"], vector["fixedIat"], "issued-at claim: {id}");
    assert_eq!(
        claims.get("ath").is_some(),
        token.is_some(),
        "ath presence: {id}"
    );
    assert_eq!(
        claims.get("nonce").is_some(),
        nonce.is_some(),
        "nonce presence: {id}"
    );
    if let Some(value) = nonce {
        assert_eq!(required_text(&claims, "nonce")?, value);
    }
    Ok(())
}

fn check_reference_verifier(
    vector: &Value,
    proof: &str,
    target: &EffectiveRequestTarget,
) -> Result<(), Box<dyn Error>> {
    let id = required_text(vector, "id")?;
    let request_data = &vector["request"];
    let method = required_text(request_data, "method")?;
    let token = request_data.get("accessToken").and_then(Value::as_str);
    let nonce_value = request_data.get("nonce").and_then(Value::as_str);
    let nonce = nonce_value.map(DpopNonce::new).transpose()?;
    let mut request = DpopRequest::new(method, target)?;
    if let Some(value) = token {
        request = request.with_access_token(value.as_bytes());
    }
    if let Some(ref value) = nonce {
        request = request.with_nonce(value);
    }
    let parsed = UnverifiedDpopProof::parse(proof)?;
    let replay = InMemoryReplayStore::new(FixtureClock, 8)?;
    let verifier = DpopVerifier::new(&FixtureClock, VerificationPolicy::default());
    let accepted = verifier.verify(&parsed, &request, &replay)?;
    assert!(accepted.replay_checked(), "replay check missing: {id}");
    assert_eq!(accepted.issued_at_unix(), 1_700_000_000);
    assert_eq!(accepted.nonce_enforced(), nonce.is_some());
    assert_eq!(accepted.access_token_hash_verified(), token.is_some());

    assert!(
        matches!(
            verifier.verify(&parsed, &request, &replay),
            Err(DpopError::ReplayDetected)
        ),
        "reference proof replay was accepted: {id}"
    );
    let alternate_method = if method == "GET" { "POST" } else { "GET" };
    let method_request = DpopRequest::new(alternate_method, target)?;
    assert!(
        matches!(
            verifier.verify(&parsed, &method_request, &replay),
            Err(DpopError::MethodMismatch)
        ),
        "wrong method was accepted: {id}"
    );
    let other_target = EffectiveRequestTarget::parse("https://wrong.example.com/")?;
    let target_request = DpopRequest::new(method, &other_target)?;
    assert!(
        matches!(
            verifier.verify(&parsed, &target_request, &replay),
            Err(DpopError::TargetMismatch)
        ),
        "wrong target was accepted: {id}"
    );
    if token.is_some() {
        let token_request =
            DpopRequest::new(method, target)?.with_access_token(b"tampered-access-token");
        assert!(
            matches!(
                verifier.verify(&parsed, &token_request, &replay),
                Err(DpopError::AccessTokenHashMismatch)
            ),
            "wrong access token was accepted: {id}"
        );
    }
    let wrong_nonce = DpopNonce::new("wrong-server-nonce")?;
    let nonce_request = DpopRequest::new(method, target)?.with_nonce(&wrong_nonce);
    let expected_nonce_error = if nonce.is_some() {
        DpopError::NonceMismatch
    } else {
        DpopError::NonceRequired
    };
    assert_eq!(
        verifier.verify(&parsed, &nonce_request, &replay).err(),
        Some(expected_nonce_error),
        "wrong or missing server nonce was accepted: {id}"
    );

    // A syntactically valid but modified signature must never verify.
    let segments: Vec<&str> = proof.split('.').collect();
    let mut modified_signature = segments[2].as_bytes().to_vec();
    modified_signature[0] = if modified_signature[0] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let changed = String::from_utf8(modified_signature)?;
    let tampered = format!("{}.{}.{}", segments[0], segments[1], changed);
    let unverified = UnverifiedDpopProof::parse(&tampered)?;
    assert!(
        matches!(
            verifier.verify(&unverified, &request, &replay),
            Err(DpopError::InvalidSignature)
        ),
        "tampered signature was accepted: {id}"
    );
    Ok(())
}

#[test]
fn kx_client_90_real_portable_reference_proofs_verify() -> Result<(), Box<dyn Error>> {
    let corpus: Value = serde_json::from_str(FIXTURES)?;
    assert_eq!(required_text(&corpus, "profile")?, "v1");
    assert_eq!(required_text(&corpus, "algorithm")?, "ES256");
    assert!(
        !FIXTURES.contains("TEST_SIGNATURE"),
        "placeholder signature in corpus"
    );
    let vectors = corpus
        .get("vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("missing vector array"))?;
    assert!(
        vectors.len() >= 10,
        "Phase 0 requires at least ten genuine proofs"
    );
    let mut identifiers = HashSet::new();
    let mut methods = HashSet::new();
    let mut token_cases = 0;
    let mut nonce_cases = 0;
    for vector in vectors {
        let id = required_text(vector, "id")?;
        assert!(identifiers.insert(id), "duplicate vector id: {id}");
        assert_eq!(
            vector["valid"], true,
            "reference proof must be positive: {id}"
        );
        assert_eq!(vector["fixedIat"], 1_700_000_000);
        let request = &vector["request"];
        let method = required_text(request, "method")?;
        methods.insert(method);
        let raw_url = required_text(request, "url")?;
        let target = EffectiveRequestTarget::parse(raw_url)?;
        let reference = &vector["expectedProofSegments"];
        let proof = format!(
            "{}.{}.{}",
            required_text(reference, "protected")?,
            required_text(reference, "payload")?,
            required_text(reference, "signature")?
        );
        check_reference_claims(vector, &proof, &target)?;
        check_reference_verifier(vector, &proof, &target)?;
        if request.get("accessToken").is_some() {
            token_cases += 1;
        }
        if request.get("nonce").is_some() {
            nonce_cases += 1;
        }
    }
    assert!(
        ["GET", "POST", "PUT", "DELETE", "PATCH"]
            .iter()
            .all(|m| methods.contains(m))
    );
    assert!(token_cases >= 4, "missing access-token-bound cases");
    assert!(nonce_cases >= 4, "missing nonce-bound cases");
    Ok(())
}
