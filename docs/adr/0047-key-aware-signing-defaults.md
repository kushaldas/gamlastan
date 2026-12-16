# ADR 0047 - Derive default signature method from the active signing key

- **Status:** Accepted
- **Date:** 2026-12-16
- **Deciders:** gamlastan maintainers
- **Amends:** [ADR 0045](0045-idp-response-orchestration.md) (signing defaults when no per-SP `SigningPreference` is configured)
- **Implementation:** `crates/gamlastan/src/crypto/signer.rs`, `crates/gamlastan/src/idp/orchestrator/respond.rs`, `crates/gamlastan-actix/src/idp.rs`, `crates/gamlastan-actix/src/sp.rs`

## Context

[ADR 0045](0045-idp-response-orchestration.md) specified that when an IdP has
no per-SP `SigningPreference` configured, signing falls back to the signer's
defaults: `RSA-SHA256` for the signature method and `SHA-256` for the
reference digest.

That hardcoded `RSA-SHA256` default breaks once `gamlastan` supports ECDSA and
post-quantum (`ML-DSA-44/65/87`, `SLH-DSA/SHA-2-*`) software keys and injected
HSM signers:

- A signer holding an ECDSA or PQ private key would default to `RSA-SHA256`
  and fail at signing time instead of using its own key's algorithm.
- An empty software `SamlSigner` (no private signing key in its `KeysManager`)
  would claim `RSA-SHA256` during preflight instead of failing closed.
- A `KeysManager` carrying multiple private keys could silently switch signing
  identities if algorithm negotiation picked a different key than the active
  signing identity.

## Decision

1. **Single active signing identity.** For a software `SamlSigner`, the first
   private key with `KeyUsage::Sign | KeyUsage::Any` in its `KeysManager` is
   the active signing identity for every operation. Algorithm negotiation and
   overrides never select a different key from the manager.
2. **Key-aware default signature method.** `SamlSigner::signature_method_uri()`
   derives the default signature method from the active signing identity:
   - Injected HSM signers map directly from `kryptering::Signer::algorithm()`.
   - Software keys map `RSA -> RsaSha256`, `P-256 -> EcdsaSha256`,
     `P-384 -> EcdsaSha384`, `P-521 -> EcdsaSha512`, and post-quantum keys to
     their matching W3C draft URI spelling (`ML-DSA-*`, `SLH-DSA-*`).
   - Empty software signers or unsupported key algorithms return an error
     rather than claiming `RSA-SHA256`.
3. **Fail-closed override validation.** `SamlSigner::signature_method_uri_for()`
   and `SamlSigner::validate_signature_method()` verify that any explicit
   override (including equivalent PQ URI aliases) is compatible with the active
   signing identity before cryptographic signing runs.
4. **Unchanged reference digest default.** The default reference digest when
   no `SigningPreference` is configured remains `SHA-256`.

## Consequences

- Deployments with RSA keys retain the exact `RSA-SHA256` / `SHA-256` defaults
  from ADR 0045.
- Deployments with ECDSA, ML-DSA, SLH-DSA, or HSM keys work without redundant
  per-SP `SigningPreference` configuration, while misconfigured overrides and
  empty signers fail closed before signing.
- Callers that previously constructed an empty software `SamlSigner` and
  queried its default signature method now receive `CryptoError::KeyNotFound`.
