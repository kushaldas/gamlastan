// XML-DSig algorithm choices for signing a response, and the per-SP preference
// that resolves to one.
//
// An IdP derives its signature method from its active key, with a SHA-256
// reference digest unless told otherwise. An
// SP can advertise the algorithms it supports in its metadata
// (`alg:SigningMethod` / `alg:DigestMethod`), and an IdP often wants to honour
// that - but only within a set it already considers acceptable. These types
// keep that set closed: the enums below are the only algorithms gamlastan will
// put into a signature template, and `SigningPreference::resolve` never picks
// something outside the IdP's own list.

/// A signature algorithm gamlastan will emit in a `<ds:SignatureMethod>`.
///
/// Supports strong classical and pure post-quantum signatures. SHA-1, MD5,
/// RIPEMD-160 and the rest are not representable, so no configuration or peer
/// advertisement can select them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureMethod {
    /// `rsa-sha256`
    RsaSha256,
    /// `rsa-sha384`
    RsaSha384,
    /// `rsa-sha512`
    RsaSha512,
    /// `ecdsa-sha256`
    EcdsaSha256,
    /// `ecdsa-sha384`
    EcdsaSha384,
    /// `ecdsa-sha512`
    EcdsaSha512,
    /// MlDsa44 signature (W3C draft URI).
    MlDsa44,
    /// MlDsa65 signature (W3C draft URI).
    MlDsa65,
    /// MlDsa87 signature (W3C draft URI).
    MlDsa87,
    /// SlhDsaSha2_128s signature (W3C draft URI).
    SlhDsaSha2_128s,
    /// SlhDsaSha2_128f signature (W3C draft URI).
    SlhDsaSha2_128f,
    /// SlhDsaSha2_192s signature (W3C draft URI).
    SlhDsaSha2_192s,
    /// SlhDsaSha2_192f signature (W3C draft URI).
    SlhDsaSha2_192f,
    /// SlhDsaSha2_256s signature (W3C draft URI).
    SlhDsaSha2_256s,
    /// SlhDsaSha2_256f signature (W3C draft URI).
    SlhDsaSha2_256f,
    /// MlDsa44Xmlsec signature (xmlsec URI).
    MlDsa44Xmlsec,
    /// MlDsa65Xmlsec signature (xmlsec URI).
    MlDsa65Xmlsec,
    /// MlDsa87Xmlsec signature (xmlsec URI).
    MlDsa87Xmlsec,
    /// SlhDsaSha2_128sXmlsec signature (xmlsec URI).
    SlhDsaSha2_128sXmlsec,
    /// SlhDsaSha2_128fXmlsec signature (xmlsec URI).
    SlhDsaSha2_128fXmlsec,
    /// SlhDsaSha2_192sXmlsec signature (xmlsec URI).
    SlhDsaSha2_192sXmlsec,
    /// SlhDsaSha2_192fXmlsec signature (xmlsec URI).
    SlhDsaSha2_192fXmlsec,
    /// SlhDsaSha2_256sXmlsec signature (xmlsec URI).
    SlhDsaSha2_256sXmlsec,
    /// SlhDsaSha2_256fXmlsec signature (xmlsec URI).
    SlhDsaSha2_256fXmlsec,
}

impl SignatureMethod {
    /// Finite inventory of supported signing methods, including both PQ URI spellings.
    pub fn all() -> &'static [Self] {
        &[
            Self::RsaSha256,
            Self::RsaSha384,
            Self::RsaSha512,
            Self::EcdsaSha256,
            Self::EcdsaSha384,
            Self::EcdsaSha512,
            Self::MlDsa44,
            Self::MlDsa65,
            Self::MlDsa87,
            Self::SlhDsaSha2_128s,
            Self::SlhDsaSha2_128f,
            Self::SlhDsaSha2_192s,
            Self::SlhDsaSha2_192f,
            Self::SlhDsaSha2_256s,
            Self::SlhDsaSha2_256f,
            Self::MlDsa44Xmlsec,
            Self::MlDsa65Xmlsec,
            Self::MlDsa87Xmlsec,
            Self::SlhDsaSha2_128sXmlsec,
            Self::SlhDsaSha2_128fXmlsec,
            Self::SlhDsaSha2_192sXmlsec,
            Self::SlhDsaSha2_192fXmlsec,
            Self::SlhDsaSha2_256sXmlsec,
            Self::SlhDsaSha2_256fXmlsec,
        ]
    }

    /// Whether this method is one of the supported pure PQ signatures.
    pub fn is_post_quantum(self) -> bool {
        bergshamra_crypto::sign::is_pq_algorithm(self.uri())
    }

    /// The XML-DSig algorithm URI.
    pub fn uri(self) -> &'static str {
        match self {
            SignatureMethod::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            SignatureMethod::RsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
            SignatureMethod::RsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
            SignatureMethod::EcdsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            SignatureMethod::EcdsaSha384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
            SignatureMethod::EcdsaSha512 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
            Self::MlDsa44 => bergshamra_core::algorithm::ML_DSA_44_W3C,
            Self::MlDsa65 => bergshamra_core::algorithm::ML_DSA_65_W3C,
            Self::MlDsa87 => bergshamra_core::algorithm::ML_DSA_87_W3C,
            Self::SlhDsaSha2_128s => bergshamra_core::algorithm::SLH_DSA_SHA2_128S_W3C,
            Self::SlhDsaSha2_128f => bergshamra_core::algorithm::SLH_DSA_SHA2_128F_W3C,
            Self::SlhDsaSha2_192s => bergshamra_core::algorithm::SLH_DSA_SHA2_192S_W3C,
            Self::SlhDsaSha2_192f => bergshamra_core::algorithm::SLH_DSA_SHA2_192F_W3C,
            Self::SlhDsaSha2_256s => bergshamra_core::algorithm::SLH_DSA_SHA2_256S_W3C,
            Self::SlhDsaSha2_256f => bergshamra_core::algorithm::SLH_DSA_SHA2_256F_W3C,
            Self::MlDsa44Xmlsec => bergshamra_core::algorithm::ML_DSA_44,
            Self::MlDsa65Xmlsec => bergshamra_core::algorithm::ML_DSA_65,
            Self::MlDsa87Xmlsec => bergshamra_core::algorithm::ML_DSA_87,
            Self::SlhDsaSha2_128sXmlsec => bergshamra_core::algorithm::SLH_DSA_SHA2_128S,
            Self::SlhDsaSha2_128fXmlsec => bergshamra_core::algorithm::SLH_DSA_SHA2_128F,
            Self::SlhDsaSha2_192sXmlsec => bergshamra_core::algorithm::SLH_DSA_SHA2_192S,
            Self::SlhDsaSha2_192fXmlsec => bergshamra_core::algorithm::SLH_DSA_SHA2_192F,
            Self::SlhDsaSha2_256sXmlsec => bergshamra_core::algorithm::SLH_DSA_SHA2_256S,
            Self::SlhDsaSha2_256fXmlsec => bergshamra_core::algorithm::SLH_DSA_SHA2_256F,
        }
    }

    /// The method for an algorithm URI, or `None` if gamlastan does not emit it
    /// (including every weak or unknown algorithm).
    pub fn from_uri(uri: &str) -> Option<Self> {
        Self::all().iter().copied().find(|m| m.uri() == uri)
    }
}

/// A digest algorithm gamlastan will emit in a `<ds:DigestMethod>`. SHA-2 and SHA-3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DigestMethod {
    /// SHA-256
    Sha256,
    /// SHA-384
    Sha384,
    /// SHA-512
    Sha512,
    /// SHA3-256
    Sha3_256,
    /// SHA3-384
    Sha3_384,
    /// SHA3-512
    Sha3_512,
}

impl DigestMethod {
    /// Strong reference digest inventory, independent of signature-internal hashing.
    pub fn all() -> &'static [Self] {
        &[
            Self::Sha256,
            Self::Sha384,
            Self::Sha512,
            Self::Sha3_256,
            Self::Sha3_384,
            Self::Sha3_512,
        ]
    }

    /// The XML-DSig algorithm URI.
    pub fn uri(self) -> &'static str {
        match self {
            DigestMethod::Sha256 => "http://www.w3.org/2001/04/xmlenc#sha256",
            DigestMethod::Sha384 => "http://www.w3.org/2001/04/xmldsig-more#sha384",
            DigestMethod::Sha512 => "http://www.w3.org/2001/04/xmlenc#sha512",
            Self::Sha3_256 => bergshamra_core::algorithm::SHA3_256,
            Self::Sha3_384 => bergshamra_core::algorithm::SHA3_384,
            Self::Sha3_512 => bergshamra_core::algorithm::SHA3_512,
        }
    }

    /// The method for an algorithm URI, or `None` if gamlastan does not emit it
    /// (including SHA-1 and every unknown algorithm).
    pub fn from_uri(uri: &str) -> Option<Self> {
        Self::all().iter().copied().find(|m| m.uri() == uri)
    }
}

/// The algorithms for one signing operation. `None` means "the signer's
/// default" (derived from the active private key, the token's algorithm for an
/// HSM signer; SHA-256 for the digest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SigningAlgorithms {
    /// Signature method override.
    pub signature: Option<SignatureMethod>,
    /// Digest method override.
    pub digest: Option<DigestMethod>,
}

/// An IdP's ordered preference for signature and digest algorithms, resolved
/// per response against what the SP advertises.
///
/// For each kind the first entry the SP also advertises wins; if the SP
/// advertises none of them (or nothing at all), the first entry wins. An empty
/// list leaves that kind at the signer's default.
///
/// # HSM-backed signers
///
/// An HSM token can sign with only its own algorithm, and a response resolved to
/// any other signature method fails with an error (denials included), for
/// that SP only. So with an HSM list **only the token's signature method**, or
/// leave the signature list empty: an entry the token cannot produce breaks
/// every SP that advertises nothing if it is listed first, and every SP that
/// advertises it otherwise. Digest methods are not affected. The check happens
/// when a response is signed, not at startup.
///
/// # Security
///
/// The SP's advertisement is an **untrusted** claim copied from its metadata.
/// It only ever chooses *among the IdP's own entries*: it can never add an
/// algorithm, and an SP that advertises only weak algorithms just gets the
/// IdP's first choice. Because the lists hold [`SignatureMethod`] and
/// [`DigestMethod`], weak algorithms cannot be configured either.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SigningPreference {
    signature: Vec<SignatureMethod>,
    digest: Vec<DigestMethod>,
}

impl SigningPreference {
    /// An empty preference: signer defaults for both.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signature methods, most preferred first.
    pub fn with_signature_methods(mut self, methods: Vec<SignatureMethod>) -> Self {
        self.signature = methods;
        self
    }

    /// Digest methods, most preferred first.
    pub fn with_digest_methods(mut self, methods: Vec<DigestMethod>) -> Self {
        self.digest = methods;
        self
    }

    /// Advertise only explicitly configured methods through SAML metadata extensions.
    /// Empty preferences emit no capability claim; callers may resolve key-aware
    /// defaults and configure them explicitly before generating metadata.
    pub fn metadata_extensions(&self) -> crate::metadata::Extensions {
        let mut xml = String::new();
        for method in &self.signature {
            xml.push_str(&format!(r#"<alg:SigningMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="{}"/>"#, method.uri()));
        }
        for method in &self.digest {
            xml.push_str(&format!(r#"<alg:DigestMethod xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" Algorithm="{}"/>"#, method.uri()));
        }
        crate::metadata::Extensions::new(xml)
    }

    /// Resolve against the algorithm URIs an SP advertises in its metadata:
    /// `alg:SigningMethod` URIs for the signature, `alg:DigestMethod` URIs for
    /// the digest. Each kind is matched only against its own list, so a URI
    /// the SP placed under the wrong element does not count.
    pub fn resolve(
        &self,
        sp_signature_methods: &[String],
        sp_digest_methods: &[String],
    ) -> SigningAlgorithms {
        fn pick<T: Copy>(
            preferred: &[T],
            uri: impl Fn(T) -> &'static str,
            advertised: &[String],
        ) -> Option<T> {
            preferred
                .iter()
                .copied()
                .find(|m| advertised.iter().any(|a| a == uri(*m)))
                .or_else(|| preferred.first().copied())
        }
        SigningAlgorithms {
            signature: pick(&self.signature, SignatureMethod::uri, sp_signature_methods),
            digest: pick(&self.digest, DigestMethod::uri, sp_digest_methods),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl SigningPreference {
        /// Resolve against one mixed list, standing in for both kinds.
        fn resolve_flat(&self, all: &[String]) -> SigningAlgorithms {
            self.resolve(all, all)
        }
    }

    fn adv(uris: &[&str]) -> Vec<String> {
        uris.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn uris_round_trip() {
        for m in [
            SignatureMethod::RsaSha256,
            SignatureMethod::RsaSha384,
            SignatureMethod::RsaSha512,
            SignatureMethod::EcdsaSha256,
            SignatureMethod::EcdsaSha384,
            SignatureMethod::EcdsaSha512,
        ] {
            assert_eq!(SignatureMethod::from_uri(m.uri()), Some(m));
        }
        for m in [
            DigestMethod::Sha256,
            DigestMethod::Sha384,
            DigestMethod::Sha512,
        ] {
            assert_eq!(DigestMethod::from_uri(m.uri()), Some(m));
        }
    }

    #[test]
    fn weak_and_unknown_algorithms_are_not_representable() {
        for uri in [
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-md5",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224",
            "urn:evil",
            "",
        ] {
            assert_eq!(SignatureMethod::from_uri(uri), None, "{uri}");
        }
        for uri in [
            "http://www.w3.org/2000/09/xmldsig#sha1",
            "http://www.w3.org/2001/04/xmldsig-more#sha224",
            "urn:evil",
            "",
        ] {
            assert_eq!(DigestMethod::from_uri(uri), None, "{uri}");
        }
    }

    #[test]
    fn an_empty_preference_leaves_the_signer_default() {
        let resolved =
            SigningPreference::new().resolve_flat(&adv(&[SignatureMethod::RsaSha512.uri()]));
        assert_eq!(resolved, SigningAlgorithms::default());
    }

    #[test]
    fn the_first_preference_the_sp_also_advertises_wins() {
        let pref = SigningPreference::new()
            .with_signature_methods(vec![
                SignatureMethod::RsaSha512,
                SignatureMethod::RsaSha384,
                SignatureMethod::RsaSha256,
            ])
            .with_digest_methods(vec![DigestMethod::Sha512, DigestMethod::Sha256]);
        let resolved = pref.resolve_flat(&adv(&[
            SignatureMethod::RsaSha256.uri(),
            SignatureMethod::RsaSha384.uri(),
            DigestMethod::Sha256.uri(),
        ]));
        assert_eq!(resolved.signature, Some(SignatureMethod::RsaSha384));
        assert_eq!(resolved.digest, Some(DigestMethod::Sha256));
    }

    #[test]
    fn an_sp_advertising_nothing_usable_gets_the_idps_first_choice() {
        let pref = SigningPreference::new()
            .with_signature_methods(vec![SignatureMethod::RsaSha512, SignatureMethod::RsaSha256])
            .with_digest_methods(vec![DigestMethod::Sha512]);
        for advertised in [
            adv(&[]),
            adv(&["http://www.w3.org/2000/09/xmldsig#rsa-sha1"]),
            adv(&["urn:evil"]),
        ] {
            let resolved = pref.resolve_flat(&advertised);
            assert_eq!(resolved.signature, Some(SignatureMethod::RsaSha512));
            assert_eq!(resolved.digest, Some(DigestMethod::Sha512));
        }
    }

    #[test]
    fn the_sp_cannot_add_an_algorithm_the_idp_did_not_list() {
        // The IdP only accepts SHA-256; the SP advertises SHA-512 (and weak
        // SHA-1). The advertisement picks among the IdP's entries only.
        let pref = SigningPreference::new()
            .with_signature_methods(vec![SignatureMethod::RsaSha256])
            .with_digest_methods(vec![DigestMethod::Sha256]);
        let resolved = pref.resolve_flat(&adv(&[
            SignatureMethod::RsaSha512.uri(),
            DigestMethod::Sha512.uri(),
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
        ]));
        assert_eq!(resolved.signature, Some(SignatureMethod::RsaSha256));
        assert_eq!(resolved.digest, Some(DigestMethod::Sha256));
    }

    #[test]
    fn a_uri_under_the_wrong_advertisement_does_not_count() {
        let pref = SigningPreference::new()
            .with_signature_methods(vec![SignatureMethod::RsaSha512, SignatureMethod::RsaSha256])
            .with_digest_methods(vec![DigestMethod::Sha512, DigestMethod::Sha256]);
        // The SP lists the signature URIs only as digest methods and vice
        // versa: neither kind has a usable advertisement, so each falls back
        // to the IdP's first choice rather than the swapped entries.
        let resolved = pref.resolve(
            &adv(&[DigestMethod::Sha256.uri()]),
            &adv(&[SignatureMethod::RsaSha256.uri()]),
        );
        assert_eq!(resolved.signature, Some(SignatureMethod::RsaSha512));
        assert_eq!(resolved.digest, Some(DigestMethod::Sha512));
        // Correctly placed, they are honoured.
        let resolved = pref.resolve(
            &adv(&[SignatureMethod::RsaSha256.uri()]),
            &adv(&[DigestMethod::Sha256.uri()]),
        );
        assert_eq!(resolved.signature, Some(SignatureMethod::RsaSha256));
        assert_eq!(resolved.digest, Some(DigestMethod::Sha256));
    }
}
