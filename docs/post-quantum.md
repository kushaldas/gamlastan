# Post-quantum signatures

Gamlastan 0.12 supports pure ML-DSA-44/65/87 and SLH-DSA/SHA-2
128s/128f/192s/192f/256s/256f for software signing, injected signers, XML
verification, Redirect binding, and certificate trust. Encryption stays
classical. SHAKE, composite signatures, non-empty contexts, PQ PKCS#11
mechanisms, ML-KEM encryption, and PQ TLS are outside this release.

## Configure a signing identity

Load a private key with `crypto::keys::loader::load_pem_auto` or
`load_key_file`, put it in a `KeysManager`, and construct `SamlSigner`.
The first private key with `Sign` or `Any` usage is the active identity for
all operations. Negotiation cannot switch to another identity. Unsupported
keys and incompatible method overrides fail before signing.

Defaults are RSA-SHA256, ECDSA-SHA256/384/512 for P-256/384/521 respectively,
or the exact PQ parameter set. SHA-256 remains the reference digest default.
SHA3-256/384/512 are available through `DigestMethod`; the reference digest
is independent of the signature algorithm's internal hashing.

Use `IdpSigningContext::try_new(signer, cert_b64)` to check a certificate
before registering an Actix IdP. Software keys are compared by public SPKI;
injected signers sign a domain-specific challenge to prove possession.
`SpSigningContext::try_new(signer, method)` derives or validates the Redirect
method. Existing constructors and public fields remain available for source
compatibility; the checked constructors are recommended for new deployments.

Provision an unencrypted PKCS#8 private key and PEM/DER X.509 certificate
with a PQ-capable CA/toolchain (for example OpenSSL with the selected
algorithm enabled). Keep private keys out of metadata. The committed test
credentials are public and must never be deployed. Existing PKCS#12 loading
is also supported. Signing and encryption credentials remain separate;
a PQ signing certificate is not an encryption credential.

## URI selection and policy

`SignatureMethod::MlDsa44` and the other default PQ variants emit the
W3C-style draft URI under `http://www.w3.org/2026/08/xmldsig-more#`.
The explicit `Xmlsec` variants emit the same algorithm name under
`http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#`.
`uri()` and `from_uri()` preserve spelling. Injected signers accept aliases
for their configured algorithm, but reject other parameter sets.

The W3C-style URIs are existing interoperability choices based on evolving
XML-security drafts, not a claim of a final XML Signature standard. See
[draft-eastlake-rfc9231bis-xmlsec-uris-11](https://datatracker.ietf.org/doc/html/draft-eastlake-rfc9231bis-xmlsec-uris-11).
Signers emit no context parameters. Verification accepts absent contexts or
one empty `MLDSAContextString`/`SLHDSAContextString` in the xmlsec PQ namespace
for the correct family. Unknown namespaces, nested elements, attributes,
duplicates, non-empty contexts, and malformed encodings are rejected.

The default verification policy remains classical SHA-2 RSA/ECDSA.
Explicitly select `AlgorithmPolicy::post_quantum_only()` or
`AlgorithmPolicy::classical_and_post_quantum()` for migration. Both allow
SHA-2 and SHA-3 reference digests. Custom allowlists compare exact URIs;
allowing one spelling does not implicitly allow the other. HMAC rejection
remains independent. SPID and Sweden Connect allowlists are unchanged.

`SigningPreference` negotiates only among locally configured entries and
retains its first-entry fallback. Use `metadata_extensions()` to advertise
exactly those configured entries as `alg:SigningMethod` and
`alg:DigestMethod`. An empty list makes no capability claim. Check that the
active signer can produce each configured method before deployment.

## Trust and rollover

Explicitly trusted certificate public keys and CA-validated chains remain
distinct trust modes. Configure real trust anchors for CA validation; do not
enable permissive inline key trust to make a PQ certificate work.
Bergshamra 0.12.3 propagates tsp-ltv's `post-quantum` feature. The shared
certificate/CRL verifier enforces exact pure-signature parameter sets and
absent AlgorithmIdentifier parameters, including in issuer SPKI, as required
by [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) and
[RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html). Existing validity,
key-usage, CA constraints, and revocation checks remain in force.

Redirect verification tries all compatible configured verification keys,
including rollover keys. Only place credentials for the same trusted peer
in a manager. Mixed classical/PQ rollover requires the combined policy.
Configure the MDQ client's algorithm policy before loading static metadata;
changing dynamic policy invalidates its verification cache.

## Transport size and performance

Raw signature lengths are 2420/3309/4627 bytes for ML-DSA-44/65/87;
7856/17088/16224/35664/29792/49856 bytes for SLH-DSA/SHA-2
128s/128f/192s/192f/256s/256f respectively. Base64 grows these by about
one third; Redirect percent encoding adds further overhead. Certificates
and reference data make XML messages larger still.

A successful Redirect codec roundtrip is not evidence that a proxy or
browser will accept the URL. Common 8 KiB request-line/header configurations
cannot carry the larger variants. Measure actual ingress, proxy, browser,
and response Location-header limits. Prefer POST or Artifact when those
limits are insufficient. Gamlastan does not silently change bindings or
remove XML, body, or cache resource limits. SLH-DSA's small-signature variants
trade signing speed for size; benchmark the selected key and infrastructure.

### Measured sample

A release-mode run on an 8-vCPU KVM guest (Intel Core Ultra 7 155H) produced
these single observations using the W3C aliases. Times include API overhead:
XML parsing and certificate/key checks, or Redirect encoding. The host was
shared with other work; these are illustrative measurements, not percentile
latency guarantees. ML-DSA signing also has per-operation variability.

| Method | Signature bytes | Redirect URL bytes | XML sign (ms) | Redirect encode/sign (ms) |
|---|---:|---:|---:|---:|
| MlDsa44 | 2420 | 3589 | 2.74 | 1.57 |
| MlDsa65 | 3309 | 4839 | 8.21 | 10.05 |
| MlDsa87 | 4627 | 6683 | 13.70 | 2.65 |
| SlhDsaSha2_128s | 7856 | 11335 | 609.76 | 495.07 |
| SlhDsaSha2_128f | 17088 | 24323 | 24.22 | 22.94 |
| SlhDsaSha2_192s | 16224 | 23129 | 1050.52 | 976.32 |
| SlhDsaSha2_192f | 35664 | 50815 | 44.08 | 41.26 |
| SlhDsaSha2_256s | 29792 | 42437 | 958.82 | 888.26 |
| SlhDsaSha2_256f | 49856 | 70771 | 90.33 | 85.54 |

[Raw measurements](validation/pqc-costs-0.12.0.json) include both aliases,
compiler version, and the validation lockfile hash. The
[pyFF interoperability report](validation/pyff-pqc-0.12.0.json) records all
36 entity/aggregate combinations, each passing in both directions on
Python 3.15.2, including dynamic and static MDQ verification.

## Reproduce validation

Public fixture provenance and hashes are in
`crates/gamlastan/tests/fixtures/pqc/README.md`. Routine Rust tests need no
sibling checkout or PQ-capable OpenSSL. Run `cargo test --release --workspace`
for the complete suite; optimized builds substantially reduce SLH-DSA test
cost. `cargo test --release -p gamlastan --test pqc -- --nocapture` reports
signature sizes, Redirect URL sizes, individual signing API costs, and
aggregate test costs (including verification and negative cases).

The bidirectional interoperability harness is `scripts/interop/run_pyff.py`.
It checks a pinned pyFF revision, uses its frozen `uv.lock`, and records the
Python version and lock hash. Create a separate detached checkout at the
revision in the script, run `uv sync --frozen --python 3.15` there, build
`cargo build --release -p gamlastan-mdq --example pqc_interop`, then run:

```sh
CHECKOUT/.venv/bin/python scripts/interop/run_pyff.py --pyff CHECKOUT \
  --binary target/release/examples/pqc_interop
```

This covers both URI spellings, both signature families, signed entities and
aggregates in both directions, and dynamic MDQ plus static file/URL modes.
It never changes pyFF code or dependencies.
