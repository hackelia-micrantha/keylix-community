# Conformance Vector Schema (Keylix Client)

**Status:** proposed, unqualified and not yet machine-validated (canonical #90 under #60).
**Owner:** all SDK owners.

This document records the **proposed** portable conformance contract. The canonical,
publicly projectable reference-proof corpus lives at
`crates/keylix-conformance/tests/fixtures/client-proof-vectors.json` and is mirrored
byte-for-byte for private KMP consumption at `client/tests/consumed/proof-vectors.json`.
Rust integration tests bind genuine synthetic reference signatures to the
canonical `keylix-dpop` verifier, without claiming that a mobile proof composer
exists. This prose is **not yet a machine-validated schema**. Canonical #90 still
owns a versioned validator, negative corpus, thumbprint known answers, and
cross-language SDK consumption before platform acceptance.

## Common envelope

Every vector file shares this shape:

| Field           | Type   | Required | Notes                                            |
|-----------------|--------|----------|--------------------------------------------------|
| `_description`  | string | yes      | Human note.                                      |
| `profile`       | string | yes      | MUST be `"v1"`.                                  |
| `algorithm`     | string | yes      | MUST be `"ES256"`.                               |
| `vectors`       | array  | yes      | Objects; see per-file schema below.              |

## `proof-vectors.json`

Each vector:

| Field         | Type    | Required | Notes                                                                 |
|---------------|---------|----------|-----------------------------------------------------------------------|
| `id`          | string  | yes      | Unique within the file.                                              |
| `description` | string  | yes      | What this case exercises.                                            |
| `valid`       | boolean | yes      | MUST be `true` in this file.                                         |
| `request`     | object  | yes      | `{ "method": string, "url": string }`. `method` is an uppercase HTTP method; `url` is an absolute `http`/`https` URL. |
| `key`         | object  | yes      | **Public** JWK only: `kty:"EC"`, `crv:"P-256"`, `x`, `y` (base64url, 32 bytes each); `d` is prohibited here and in the signed proof header. |
| `fixedJti`    | string  | no       | Testing override for `jti`.                                          |
| `fixedIat`    | integer | no       | Testing override for `iat` (Unix seconds).                          |
| `expectedProofSegments` | object | yes | Genuine reference verification fixture with exactly three unpadded base64url strings: `protected`, `payload`, `signature`. Reassemble them as `protected.payload.signature` before verifying the 64-byte raw ES256 R||S signature with canonical Keylix. These are reference verification inputs, **not** native signer byte-exact expected outputs. |

**Verification:** each SDK-produced proof MUST be accepted by the canonical Rust verifier
under the declared method, effective URI, public key, freshness, token binding and
nonce policy. Its decoded JOSE header and payload MUST match the expected **semantics**
(`typ`, `alg`, public JWK, `htm`, normalized `htu`, `jti`, `iat`, optional `ath` and
`nonce`). JWS signatures MUST be valid ES256 using raw 64-byte R||S encoding.
Do **not** require complete compact-JWS byte equality from AndroidKeyStore,
Secure Enclave or other ECDSA signers: ECDSA signatures can differ across valid
signing attempts. Byte-exact known-answer tests MAY be used for an explicitly
specified deterministic reference signer only (RFC 6979), not as a portable SDK gate.

**Private-key handling:** public proof fixtures and JOSE `jwk` members MUST NOT contain
`d`. A separate fixed-key **synthetic-only** test fixture MAY contain private scalar
material for controlled reference generation; it must never originate from a real
installation or enter the runtime SDK, logging, diagnostics or published keys.

## DPoP interoperability invariants

For access-token-bound resource requests, `ath` is base64url(SHA-256(ASCII token
bytes)) and must match the exact presented access token. The signed `htu`
excludes query and fragment, under the canonical effective-target normalization
policy. `jti` must be fresh per proof, including retries after AS/RS nonce
challenges; the nonce must come from the trusted server/credential session,
not an untrusted response or caller-selected scope. Signing-key JWK thumbprint
and credential `cnf.jkt` binding are checked by the verifier/host composition;
Keylix client success never grants an API permission. Reference: RFC 9449
Sections 4.2–4.3, https://www.rfc-editor.org/rfc/rfc9449.html.

## `invalid-proofs.json`

Each vector:

| Field          | Type    | Required | Notes                                                                 |
|----------------|---------|----------|-----------------------------------------------------------------------|
| `id`           | string  | yes      | Unique.                                                              |
| `description`  | string  | yes      | What is being rejected.                                              |
| `valid`        | boolean | yes      | MUST be `false`.                                                     |
| `request`      | object  | yes      | Same shape as proof-vector `request`.                                |
| `expectedError`| string  | yes      | MUST be one of the API_CONTRACT `ProofReason` values: `invalidTarget`, `nonceRequired`, `clockSkewExceeded`, `invalidAccessToken` (or the platform `ProofError` equivalent). Dot-notation such as `proof.invalidTarget` is NOT allowed. |

**Verification:** the SDK MUST reject unsupported or invalid proof-construction input
with the documented client `ProofReason`. For malformed or tampered **already-signed**
proofs, the canonical verifier must deny with its own typed verifier error; do not
force verifier-only errors into the client proof-builder taxonomy.

## `thumbprint-vectors.json`

Each vector:

| Field                | Type    | Required | Notes                                                                 |
|----------------------|---------|----------|-----------------------------------------------------------------------|
| `id`                 | string  | yes      | Unique.                                                              |
| `description`        | string  | yes      |                                                                      |
| `jwk`                | object  | yes      | `{ kty, crv, x, y }` with 32-byte coordinates.                      |
| `expectedThumbprint` | string  | yes      | `base64url(SHA-256(canonical JWK))` per RFC 7638.                   |

Canonical JWK = `{"crv":...,"kty":...,"x":...,"y":...}` with keys sorted lexicographically
(`crv`, `kty`, `x`, `y`), no whitespace. The SDK MUST compute the RFC 7638 thumbprint and it
MUST equal `expectedThumbprint`.

## Volume targets (Phase 0 exit criteria)

- `proof-vectors.json`: **>= 10** valid vectors — cover GET/POST/PUT/DELETE/PATCH, with/without
  access token, with/without nonce, `ath` present/absent.
- `invalid-proofs.json`: **>= 10** vectors — invalid scheme, empty URL, relative URL, wrong `ath`,
  stale `iat`, missing nonce (when required), algorithm mismatch, malformed URL, etc.
- `thumbprint-vectors.json`: **>= 3** vectors, including at least one RFC 7638 Appendix A known answer.

## Generation

**Planned, not yet qualified:** #90 must supply a reproducible offline generator
and semantic/schema verifier rooted in canonical Keylix conformance APIs. Preserve
independent public ES256 known-answer fixtures for cross-implementation checking.
Do not hand-edit signed `expectedProof` fixtures or thumbprint known answers.
Document the generator and exact source SHA; use synthetic keys only. The prior synthetic stub has been replaced in the #90 candidate with ten
independently signed synthetic ES256 reference proofs, stored as separate
`protected`/`payload`/`signature` segments rather than preassembled JWT strings.
The verifier reconstructs the compact proof at test runtime; this preserves
unmodified full-tree Gitleaks rules and prevents known-public test JWT fixtures
from triggering the broad `jwt` detector. Each candidate proof is checked
against the canonical verifier only when exact-head Rust tests pass. Until
merge qualification, these candidate fixtures are not a released conformance corpus.

## CI contract

**Required before Phase 0 acceptance:** CI must validate a real versioned schema,
reject placeholders/duplicate vector IDs/invalid claim shapes and verify genuine
positive and adversarial proofs using canonical Rust semantics. A JSON parse-only
check or KMP JVM contract test does **not** qualify the corpus. Native signers
must be tested for signature validity and semantic equivalence, not byte identity.
Implement the remaining gate under #90, then separately qualify any changed
public source projection and SDK release boundary under #29/#52. The reference
fixture under `crates/` is already in the public projection allowlist; no new
`client/tests` path has been authorized for public publication.
