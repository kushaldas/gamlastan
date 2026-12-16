// gamlastan crypto signer - SAML signing operations wrapping bergshamra::dsig.

use std::sync::Arc;

use bergshamra_dsig::{sign::sign, DsigContext};
use bergshamra_keys::{KeyUsage, KeysManager};
use kryptering::{SignatureAlgorithm, Signer};

use crate::crypto::algorithms::SignatureMethod;
use crate::crypto::error::CryptoError;

/// SAML-specific signer that wraps bergshamra's XML Digital Signature support.
///
/// Provides two signing modes:
/// - Enveloped signature: for signing assertions, responses, and metadata
/// - Redirect query signature: detached signature for HTTP Redirect binding
///
/// ## File-based vs HSM-backed signing
///
/// By default ([`new`](Self::new)) the private key lives in the [`KeysManager`]
/// (loaded from a PEM file). For HSM / PKCS#11 deployments, construct the signer
/// with [`with_hsm_signer`](Self::with_hsm_signer): the private key then never
/// leaves the token and every signing operation is delegated to the HSM.
///
/// When an HSM signer is set:
/// - **Enveloped path** — bergshamra-dsig bypasses the `KeysManager` for the
///   signature and, crucially, also skips populating `<ds:KeyInfo>`. The X.509
///   certificate that lands in `<KeyInfo>` therefore has to be carried by the
///   signature *template* (which is how `gamlastan-actix::signature_template`
///   already works — it embeds `cert_b64`). The `KeysManager` passed here may be
///   empty in that case.
/// - **Redirect path** — the detached signature is produced by calling the HSM
///   signer directly over the raw query-string bytes; the `KeysManager` is not
///   consulted.
pub struct SamlSigner {
    keys_manager: KeysManager,
    /// Optional HSM/PKCS#11-backed signer. When present, all signing is
    /// delegated to it and `keys_manager` is used only as a fallback container
    /// (it is not consulted for the cryptographic operation itself).
    hsm_signer: Option<Arc<dyn Signer>>,
}

/// Adapter that lets a shared `Arc<dyn Signer>` be handed to bergshamra-dsig,
/// whose [`DsigContext::with_hsm_signer`] consumes a fresh `Box<dyn Signer>` per
/// call. Cloning the `Arc` is cheap and keeps a single token session alive.
struct SharedSigner(Arc<dyn Signer>);

impl Signer for SharedSigner {
    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }

    fn sign(&self, data: &[u8]) -> kryptering::Result<Vec<u8>> {
        self.0.sign(data)
    }
}

impl SamlSigner {
    /// Create a new file-based SAML signer with the given key manager.
    pub fn new(keys_manager: KeysManager) -> Self {
        Self {
            keys_manager,
            hsm_signer: None,
        }
    }

    /// Create an HSM-backed SAML signer.
    ///
    /// The `signer` is any [`kryptering::Signer`] — typically a
    /// `kryptering::pkcs11::Pkcs11Signer` bound to a private key on a PKCS#11
    /// token (SoftHSM2, a network HSM, Kryoptic, etc.). The private key never
    /// leaves the token.
    ///
    /// `keys_manager` may be empty when the signature template already carries
    /// the certificate (the common case — see the type-level docs); pass a
    /// cert-bearing manager only if you rely on dsig auto-populating an empty
    /// `<ds:X509Certificate/>`, which it does **not** do on the HSM path.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use std::path::Path;
    /// use gamlastan::crypto::{KeysManager, SamlSigner};
    /// use kryptering::pkcs11::{Pkcs11Provider, Pkcs11Signer};
    /// use kryptering::SignatureAlgorithm;
    ///
    /// let provider = Pkcs11Provider::new(Path::new("/usr/lib/softhsm/libsofthsm2.so"))?;
    /// let session = provider.open_session("1234")?;
    /// let pkcs11_signer = Pkcs11Signer::new(
    ///     &session,
    ///     "saml-signing-key",
    ///     SignatureAlgorithm::RsaPkcs1v15(kryptering::HashAlgorithm::Sha256),
    /// )?;
    ///
    /// // The KeysManager can be empty: the cert comes from the signature template.
    /// let signer = SamlSigner::with_hsm_signer(KeysManager::new(), Arc::new(pkcs11_signer));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn with_hsm_signer(keys_manager: KeysManager, signer: Arc<dyn Signer>) -> Self {
        Self {
            keys_manager,
            hsm_signer: Some(signer),
        }
    }

    /// Returns `true` if this signer delegates to an HSM/PKCS#11 backend.
    pub fn is_hsm_backed(&self) -> bool {
        self.hsm_signer.is_some()
    }

    /// The first private signing key is the active identity for every operation.
    /// Algorithm negotiation must never select another identity from the manager.
    fn active_key(&self) -> Result<&bergshamra_keys::Key, CryptoError> {
        self.keys_manager
            .keys()
            .find(|key| {
                matches!(key.usage, KeyUsage::Sign | KeyUsage::Any) && key.has_private_key()
            })
            .ok_or_else(|| CryptoError::KeyNotFound("No private signing key found".into()))
    }

    /// Derive the default method from the active key or injected signer.
    /// PQ software keys use the W3C draft spelling by default.
    pub fn signature_method_uri(&self) -> Result<&'static str, CryptoError> {
        use kryptering::{EcCurve as C, KeyAlgorithm as K};
        if let Some(signer) = &self.hsm_signer {
            return bergshamra_crypto::sign::kryptering_algorithm_uri(signer.algorithm())
                .ok_or_else(|| {
                    CryptoError::UnsupportedAlgorithm("Unmapped injected signer algorithm".into())
                });
        }
        let algorithm = self.active_key()?.data.algorithm();
        let method = match algorithm {
            K::Rsa => SignatureMethod::RsaSha256,
            K::Ec(C::P256) => SignatureMethod::EcdsaSha256,
            K::Ec(C::P384) => SignatureMethod::EcdsaSha384,
            K::Ec(C::P521) => SignatureMethod::EcdsaSha512,
            K::PostQuantum(_) => *SignatureMethod::all()
                .iter()
                .find(|method| {
                    method.is_post_quantum()
                        && bergshamra_crypto::sign::key_algorithm_matches_signature_uri(
                            method.uri(),
                            algorithm,
                        )
                })
                .ok_or_else(|| {
                    CryptoError::UnsupportedAlgorithm(format!(
                        "Unsupported signing key: {algorithm:?}"
                    ))
                })?,
            _ => {
                return Err(CryptoError::UnsupportedAlgorithm(format!(
                    "Unsupported signing key: {algorithm:?}"
                )))
            }
        };
        Ok(method.uri())
    }

    /// Resolve a method without changing the active signing identity.
    pub fn signature_method_uri_for(
        &self,
        requested: Option<SignatureMethod>,
    ) -> Result<&'static str, CryptoError> {
        let uri = match requested {
            Some(method) => method.uri(),
            None => self.signature_method_uri()?,
        };
        self.validate_signature_method(uri)?;
        Ok(uri)
    }

    /// Check method/key compatibility before any cryptographic signing operation.
    /// Equivalent PQ URI aliases are accepted; different parameter sets are not.
    pub fn validate_signature_method(&self, uri: &str) -> Result<(), CryptoError> {
        let compatible = if let Some(signer) = &self.hsm_signer {
            bergshamra_crypto::sign::uri_matches_algorithm(uri, signer.algorithm())
        } else {
            let key = self.active_key()?;
            // Enforce the supported software signing families even for a raw URI.
            self.signature_method_uri()?;
            bergshamra_crypto::sign::key_algorithm_matches_signature_uri(uri, key.data.algorithm())
        };
        if !compatible {
            return Err(CryptoError::UnsupportedAlgorithm(format!(
                "Signature method {uri} is incompatible with the active signer"
            )));
        }
        Ok(())
    }

    /// Validate the advertised certificate against the active signing identity.
    /// Injected signers prove possession by signing a fixed, domain-specific challenge.
    pub fn validate_certificate(&self, cert_der: &[u8]) -> Result<(), CryptoError> {
        let cert = bergshamra_keys::loader::load_x509_cert_der(cert_der)?;
        let uri = self.signature_method_uri()?;
        self.validate_signature_method(uri)?;
        if !bergshamra_crypto::sign::key_algorithm_matches_signature_uri(uri, cert.data.algorithm())
        {
            return Err(CryptoError::UnsupportedAlgorithm(
                "Certificate algorithm does not match signer".into(),
            ));
        }
        if self.hsm_signer.is_none() {
            let active = self
                .active_key()?
                .to_spki_der()
                .ok_or_else(|| CryptoError::KeyNotFound("Active key has no SPKI".into()))?;
            if cert.to_spki_der().as_deref() != Some(active.as_slice()) {
                return Err(CryptoError::VerificationFailed(
                    "Certificate does not match active signing key".into(),
                ));
            }
        } else {
            let challenge = b"gamlastan signing context certificate possession check v1";
            let signature = self.sign_redirect_query(challenge, uri)?;
            let key = cert.to_signing_key()?.ok_or_else(|| {
                CryptoError::KeyNotFound("Certificate has no verification key".into())
            })?;
            if !bergshamra_crypto::sign::from_uri(uri)?.verify(&key, challenge, &signature)? {
                return Err(CryptoError::VerificationFailed(
                    "Certificate does not match injected signer".into(),
                ));
            }
        }
        Ok(())
    }

    /// Sign a SAML message with an enveloped signature.
    ///
    /// The input XML must contain an empty `<ds:Signature>` template element
    /// specifying the desired signature algorithm and canonicalization method.
    /// Returns the signed XML string with the populated signature.
    ///
    /// Used for: assertion signing, response signing, metadata signing.
    ///
    /// When this signer is HSM-backed, the template must also already contain
    /// the `<ds:X509Certificate>` content, because bergshamra-dsig does not
    /// populate `<ds:KeyInfo>` from the `KeysManager` on the HSM path.
    pub fn sign_enveloped(&self, xml_with_template: &str) -> Result<String, CryptoError> {
        let doc = uppsala::parse(xml_with_template)
            .map_err(|e| CryptoError::VerificationFailed(e.to_string()))?;
        let root = doc
            .document_element()
            .ok_or_else(|| CryptoError::VerificationFailed("Missing XML root".into()))?;
        let is_dsig = |node, local_name| {
            doc.element(node).is_some_and(|element| {
                element.name.local_name == local_name
                    && element.name.namespace_uri.as_deref()
                        == Some("http://www.w3.org/2000/09/xmldsig#")
            })
        };
        if let Some(signature) = std::iter::once(root)
            .chain(doc.descendants(root))
            .find(|&node| is_dsig(node, "Signature"))
        {
            let mut method = signature;
            for local_name in ["SignedInfo", "SignatureMethod"] {
                let mut children = doc
                    .children_iter(method)
                    .filter(|&child| is_dsig(child, local_name));
                let child = children.next().ok_or_else(|| {
                    CryptoError::VerificationFailed(format!(
                        "Expected exactly one direct ds:{local_name} child"
                    ))
                })?;
                if children.next().is_some() {
                    return Err(CryptoError::VerificationFailed(format!(
                        "Expected exactly one direct ds:{local_name} child"
                    )));
                }
                method = child;
            }
            let uri = doc
                .element(method)
                .and_then(|element| element.get_attribute("Algorithm"))
                .ok_or_else(|| {
                    CryptoError::UnsupportedAlgorithm("Missing SignatureMethod Algorithm".into())
                })?;
            self.validate_signature_method(uri)?;
            super::verifier::validate_pq_parameters(&doc, method, uri)?;
        }
        let mut manager = KeysManager::new();
        if self.hsm_signer.is_none() {
            let key = self.active_key()?;
            if let Some(cert) = key.x509_chain.first() {
                self.validate_certificate(cert)?;
            }
            manager.add_key(key.clone());
        }
        let mut ctx = DsigContext::new(manager);
        if let Some(signer) = &self.hsm_signer {
            ctx = ctx.with_hsm_signer(Box::new(SharedSigner(Arc::clone(signer))));
        }
        let signed = sign(&ctx, xml_with_template)?;
        Ok(signed)
    }

    /// Sign bytes for HTTP Redirect binding (detached signature).
    ///
    /// This creates a signature over the query string bytes using the specified
    /// algorithm, as required by the SAML HTTP Redirect binding.
    ///
    /// The query string must be constructed as:
    /// `SAMLRequest=value&RelayState=value&SigAlg=value` (URL-encoded values).
    ///
    /// When this signer is HSM-backed the signature is produced on the token.
    /// The HSM signer's configured algorithm is cross-checked against
    /// `algorithm_uri` (the `SigAlg` the message will advertise) so the emitted
    /// `SigAlg` can never disagree with the mechanism actually used — mirroring
    /// the guard bergshamra-dsig applies on the enveloped path.
    pub fn sign_redirect_query(
        &self,
        query_string: &[u8],
        algorithm_uri: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        self.validate_signature_method(algorithm_uri)?;
        if let Some(signer) = &self.hsm_signer {
            return signer
                .sign(query_string)
                .map_err(|e| CryptoError::HsmError(e.to_string()));
        }

        let sig_alg = bergshamra_crypto::sign::from_uri(algorithm_uri)
            .map_err(CryptoError::BergshamraError)?;
        let key = self.active_key()?;
        let signing_key = key
            .to_signing_key()
            .map_err(CryptoError::BergshamraError)?
            .ok_or_else(|| {
                CryptoError::KeyNotFound("Key cannot be used for signing".to_string())
            })?;
        let signature = sig_alg
            .sign(&signing_key, query_string)
            .map_err(CryptoError::BergshamraError)?;
        Ok(signature)
    }

    /// Get a reference to the underlying keys manager.
    pub fn keys_manager(&self) -> &KeysManager {
        &self.keys_manager
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An HSM signer that never actually signs; only its algorithm matters.
    struct TokenSigner(SignatureAlgorithm);

    impl Signer for TokenSigner {
        fn algorithm(&self) -> SignatureAlgorithm {
            self.0
        }
        fn sign(&self, _data: &[u8]) -> kryptering::Result<Vec<u8>> {
            unreachable!("not used by these tests")
        }
    }

    fn hsm(algorithm: SignatureAlgorithm) -> SamlSigner {
        SamlSigner::with_hsm_signer(KeysManager::new(), Arc::new(TokenSigner(algorithm)))
    }

    #[test]
    fn an_empty_signer_rejects_defaults_and_overrides() {
        let signer = SamlSigner::new(KeysManager::new());
        assert!(signer.signature_method_uri_for(None).is_err());
        assert!(signer
            .signature_method_uri_for(Some(SignatureMethod::RsaSha512))
            .is_err());
    }

    #[test]
    fn an_hsm_signer_refuses_a_method_its_token_is_not_configured_for() {
        let signer = hsm(SignatureAlgorithm::RsaPkcs1v15(
            kryptering::HashAlgorithm::Sha256,
        ));
        assert_eq!(
            signer
                .signature_method_uri_for(Some(SignatureMethod::RsaSha256))
                .unwrap(),
            SignatureMethod::RsaSha256.uri(),
            "asking for exactly the token's own algorithm is fine"
        );
        assert!(matches!(
            signer.signature_method_uri_for(Some(SignatureMethod::RsaSha512)),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
        assert_eq!(
            signer.signature_method_uri_for(None).unwrap(),
            SignatureMethod::RsaSha256.uri()
        );
    }

    struct StubSigner(SignatureAlgorithm);

    impl Signer for StubSigner {
        fn algorithm(&self) -> SignatureAlgorithm {
            self.0
        }
        fn sign(&self, _data: &[u8]) -> kryptering::Result<Vec<u8>> {
            Ok(vec![0u8; 64])
        }
    }

    #[test]
    fn sign_enveloped_validates_target_signature_method_not_extension_decoy() {
        let rsa_signer = SamlSigner::with_hsm_signer(
            KeysManager::new(),
            Arc::new(StubSigner(SignatureAlgorithm::RsaPkcs1v15(
                kryptering::HashAlgorithm::Sha256,
            ))),
        );

        // An earlier ds:SignatureMethod in an extension with a different algorithm
        // must not cause preflight to reject a valid target ds:Signature.
        let valid_with_extension_decoy = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_1">
  <samlp:Extensions>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>
  </samlp:Extensions>
  <ds:Signature>
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#_1">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue/>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue/>
  </ds:Signature>
</samlp:Response>"##;
        assert!(rsa_signer
            .sign_enveloped(valid_with_extension_decoy)
            .is_ok());

        // Conversely, a decoy valid ds:SignatureMethod in an extension must not
        // mask an incompatible algorithm on the target ds:Signature.
        let invalid_target_behind_decoy = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_1">
  <samlp:Extensions>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
  </samlp:Extensions>
  <ds:Signature>
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>
      <ds:Reference URI="#_1">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue/>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue/>
  </ds:Signature>
</samlp:Response>"##;
        assert!(matches!(
            rsa_signer.sign_enveloped(invalid_target_behind_decoy),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));

        // And a decoy ds:SignatureMethod must not mask unsupported PQ parameters
        // on the target ds:Signature.
        let pq_signer = SamlSigner::with_hsm_signer(
            KeysManager::new(),
            Arc::new(StubSigner(SignatureAlgorithm::MlDsa(
                kryptering::MlDsaVariant::MlDsa65,
            ))),
        );
        let ml_dsa_uri = SignatureMethod::MlDsa65.uri();
        let xmlsec_pq_ns = bergshamra_core::ns::XMLSEC_PQ;
        let pq_with_context_behind_decoy = format!(
            r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xmlsec="{xmlsec_pq_ns}" ID="_1">
  <samlp:Extensions>
    <ds:SignatureMethod Algorithm="{ml_dsa_uri}"/>
  </samlp:Extensions>
  <ds:Signature>
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="{ml_dsa_uri}">
        <xmlsec:MLDSAContextString>Y29udGV4dA==</xmlsec:MLDSAContextString>
      </ds:SignatureMethod>
      <ds:Reference URI="#_1">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue/>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue/>
  </ds:Signature>
</samlp:Response>"##
        );
        let err = pq_signer
            .sign_enveloped(&pq_with_context_behind_decoy)
            .unwrap_err();
        assert!(
            matches!(err, CryptoError::VerificationFailed(ref msg) if msg.contains("Unsupported PQ signature parameters")),
            "unexpected error: {err:?}"
        );
    }
}
