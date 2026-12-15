// gamlastan crypto configuration types.
//
// Defines algorithm preferences and security policy for SAML crypto operations.

/// Algorithm preferences and security policy for SAML operations.
///
/// These defaults follow SAML errata recommendations:
/// - E81: algorithm support is extensible, while verification applies a local policy
/// - E91: reject signatures containing ds:Object elements
/// - E93: prefer GCM modes over CBC for built-in integrity protection
#[derive(Debug, Clone)]
pub struct CryptoConfig {
    /// Preferred signature algorithm URI for signing operations.
    /// Default: RSA-SHA256.
    pub preferred_signature_algorithm: String,

    /// Preferred digest algorithm URI.
    /// Default: SHA-256.
    pub preferred_digest_algorithm: String,

    /// Preferred encryption algorithm URI for data encryption.
    /// Default: AES-256-GCM (per E93: prefer GCM for integrity).
    pub preferred_encryption_algorithm: String,

    /// Preferred key wrap algorithm URI.
    /// Default: AES-256-KW.
    pub preferred_key_wrap_algorithm: String,

    /// Whether to reject signatures containing ds:Object elements (per E91).
    /// Default: true.
    pub reject_ds_object: bool,

    /// Minimum HMAC output length (in bits) to prevent truncation attacks
    /// (CVE-2009-0217). Default: 160 bits.
    pub hmac_min_output_length: usize,

    /// Require every XML-DSig reference digest to be verified locally.
    /// Default: true.
    pub require_reference_digests: bool,

    /// Allow raw inline KeyValue / DEREncodedKeyValue signatures even when
    /// trust anchors are configured. Default: false.
    pub allow_raw_inline_keyinfo_with_trust_anchors: bool,

    /// Maximum XML Encryption PBKDF2 iterations accepted from XML-controlled
    /// parameters. Default matches bergshamra.
    pub max_pbkdf2_iterations: u32,
}

/// Local allowlist for algorithms accepted while verifying SAML signatures.
///
/// The default permits RSA and ECDSA signatures with SHA-256, SHA-384, or
/// SHA-512, and reference digests with SHA-256, SHA-384, or SHA-512. This is a
/// SAML policy layered above bergshamra: the lower-level XML-DSig library keeps
/// its broader algorithm support for xmlsec interoperability tests.
///
/// Use [`AlgorithmPolicy::permissive`] only for explicit legacy or non-SAML
/// interoperability. HMAC remains independently prohibited by
/// [`SamlVerifier`](crate::crypto::SamlVerifier) unless its HMAC guard is also
/// disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmPolicy {
    // None means backend-compatible/unrestricted. Some(empty) intentionally
    // denies every algorithm rather than acting as an accidental opt-out.
    allowed_signature_algorithms: Option<Vec<String>>,
    allowed_digest_algorithms: Option<Vec<String>>,
}

fn normalized_algorithms<I, T>(algorithms: I) -> Vec<String>
where
    I: IntoIterator<Item = T>,
    T: Into<String>,
{
    let mut algorithms: Vec<String> = algorithms.into_iter().map(Into::into).collect();
    algorithms.sort_unstable();
    algorithms.dedup();
    algorithms
}

impl Default for AlgorithmPolicy {
    fn default() -> Self {
        use bergshamra_core::algorithm;

        Self::allow_only(
            [
                algorithm::RSA_SHA256,
                algorithm::RSA_SHA384,
                algorithm::RSA_SHA512,
                algorithm::ECDSA_SHA256,
                algorithm::ECDSA_SHA384,
                algorithm::ECDSA_SHA512,
            ],
            [algorithm::SHA256, algorithm::SHA384, algorithm::SHA512],
        )
    }
}

impl AlgorithmPolicy {
    /// Accept only the nine supported PQ signatures under either URI spelling.
    /// Reference digests may use SHA-256/384/512 or SHA3-256/384/512.
    pub fn post_quantum_only() -> Self {
        use super::algorithms::{DigestMethod, SignatureMethod};
        Self::allow_only(
            SignatureMethod::all()
                .iter()
                .copied()
                .filter(|m| m.is_post_quantum())
                .map(SignatureMethod::uri),
            DigestMethod::all().iter().copied().map(DigestMethod::uri),
        )
    }

    /// Explicit migration policy permitting strong classical and PQ signatures.
    /// The default policy remains classical-only.
    pub fn classical_and_post_quantum() -> Self {
        use super::algorithms::{DigestMethod, SignatureMethod};
        Self::allow_only(
            SignatureMethod::all()
                .iter()
                .copied()
                .map(SignatureMethod::uri),
            DigestMethod::all().iter().copied().map(DigestMethod::uri),
        )
    }

    /// Construct the secure default SAML algorithm policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept any signature and digest algorithm supported by bergshamra.
    ///
    /// This preserves the old verification behavior for legacy XML security
    /// interoperability. It is not recommended for production SAML deployments.
    pub fn permissive() -> Self {
        Self {
            allowed_signature_algorithms: None,
            allowed_digest_algorithms: None,
        }
    }

    /// Construct a policy containing exactly the supplied allowlists.
    ///
    /// Empty iterators deny all algorithms of the corresponding kind. Order and
    /// duplicate entries are ignored when policies are compared.
    pub fn allow_only<S, D, SI, DI>(signature_algorithms: S, digest_algorithms: D) -> Self
    where
        S: IntoIterator<Item = SI>,
        D: IntoIterator<Item = DI>,
        SI: Into<String>,
        DI: Into<String>,
    {
        Self {
            allowed_signature_algorithms: Some(normalized_algorithms(signature_algorithms)),
            allowed_digest_algorithms: Some(normalized_algorithms(digest_algorithms)),
        }
    }

    /// Replace the signature algorithm allowlist.
    ///
    /// An empty iterator denies every signature algorithm.
    pub fn with_signature_algorithms<I, T>(mut self, algorithms: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.allowed_signature_algorithms = Some(normalized_algorithms(algorithms));
        self
    }

    /// Replace the reference digest algorithm allowlist.
    ///
    /// An empty iterator denies every reference digest algorithm.
    pub fn with_digest_algorithms<I, T>(mut self, algorithms: I) -> Self
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        self.allowed_digest_algorithms = Some(normalized_algorithms(algorithms));
        self
    }

    /// Return the signature allowlist, or `None` for backend-compatible mode.
    pub fn allowed_signature_algorithms(&self) -> Option<&[String]> {
        self.allowed_signature_algorithms.as_deref()
    }

    /// Return the reference digest allowlist, or `None` for backend-compatible mode.
    pub fn allowed_digest_algorithms(&self) -> Option<&[String]> {
        self.allowed_digest_algorithms.as_deref()
    }

    /// Return whether a signature method URI is accepted by this policy.
    pub fn allows_signature_algorithm(&self, uri: &str) -> bool {
        self.allowed_signature_algorithms
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|candidate| candidate == uri))
    }

    /// Return whether a reference digest method URI is accepted by this policy.
    pub fn allows_digest_algorithm(&self, uri: &str) -> bool {
        self.allowed_digest_algorithms
            .as_ref()
            .is_none_or(|allowed| allowed.iter().any(|candidate| candidate == uri))
    }

    pub(crate) fn is_permissive(&self) -> bool {
        self.allowed_signature_algorithms.is_none() && self.allowed_digest_algorithms.is_none()
    }
}

impl Default for CryptoConfig {
    fn default() -> Self {
        CryptoConfig {
            preferred_signature_algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
                .to_string(),
            preferred_digest_algorithm: "http://www.w3.org/2001/04/xmlenc#sha256".to_string(),
            preferred_encryption_algorithm: "http://www.w3.org/2009/xmlenc11#aes256-gcm"
                .to_string(),
            preferred_key_wrap_algorithm: "http://www.w3.org/2001/04/xmlenc#kw-aes256".to_string(),
            reject_ds_object: true,
            hmac_min_output_length: 160,
            require_reference_digests: true,
            allow_raw_inline_keyinfo_with_trust_anchors: false,
            max_pbkdf2_iterations: bergshamra_enc::context::DEFAULT_MAX_PBKDF2_ITERATIONS,
        }
    }
}

impl CryptoConfig {
    /// Create a new CryptoConfig with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a configuration that prefers RSA-SHA256 signing.
    pub fn rsa_sha256() -> Self {
        Self::default()
    }

    /// Create a configuration that prefers ECDSA-P256-SHA256 signing.
    pub fn ecdsa_p256_sha256() -> Self {
        CryptoConfig {
            preferred_signature_algorithm: "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
                .to_string(),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AlgorithmPolicy;

    #[test]
    fn algorithm_policy_equality_ignores_order_and_duplicates() {
        let left = AlgorithmPolicy::allow_only(
            ["urn:signature:b", "urn:signature:a", "urn:signature:a"],
            ["urn:digest:b", "urn:digest:a", "urn:digest:a"],
        );
        let right = AlgorithmPolicy::allow_only(
            ["urn:signature:a", "urn:signature:b"],
            ["urn:digest:a", "urn:digest:b"],
        );

        assert_eq!(left, right);
        assert_eq!(
            left.allowed_signature_algorithms(),
            Some(["urn:signature:a".to_string(), "urn:signature:b".to_string()].as_slice())
        );
        assert_eq!(
            left.allowed_digest_algorithms(),
            Some(["urn:digest:a".to_string(), "urn:digest:b".to_string()].as_slice())
        );
    }

    #[test]
    fn algorithm_policy_builders_normalize_replacement_lists() {
        let left = AlgorithmPolicy::permissive()
            .with_signature_algorithms(["urn:signature:b", "urn:signature:a", "urn:signature:a"])
            .with_digest_algorithms(["urn:digest:b", "urn:digest:a", "urn:digest:a"]);
        let right = AlgorithmPolicy::allow_only(
            ["urn:signature:a", "urn:signature:b"],
            ["urn:digest:a", "urn:digest:b"],
        );

        assert_eq!(left, right);
    }
}
