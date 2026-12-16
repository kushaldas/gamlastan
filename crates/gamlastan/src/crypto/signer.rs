// gamlastan crypto signer - SAML signing operations wrapping bergshamra::dsig.

use std::sync::Arc;

use bergshamra_c14n::{C14nMode, C14nSink};
use bergshamra_core::algorithm;
use bergshamra_dsig::sign::{
    build_enveloped_signature_from_digest, sign_owned, EnvelopedSignatureOptions,
};
use bergshamra_dsig::DsigContext;
use bergshamra_keys::{KeyUsage, KeysManager};
use kryptering::{SignatureAlgorithm, Signer};

use crate::core::namespace::XMLDSIG_NS;
use crate::crypto::algorithms::SignatureMethod;
use crate::crypto::error::CryptoError;

/// Default XML ID attribute names recognized by bergshamra-dsig.
const DEFAULT_ID_ATTRS: &[&str] = &["Id", "ID", "id", "AssertionID"];

/// Concrete [`C14nSink`] that feeds canonicalized bytes directly into an
/// unboxed [`bergshamra_crypto::digest::DigestContext`], avoiding per-chunk
/// dynamic dispatch and intermediate canonicalization buffers on the streaming
/// enveloped-signing fast path.
struct DigestSink(bergshamra_crypto::digest::DigestContext);

impl C14nSink for DigestSink {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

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
    /// Pre-validated [`DsigContext`] built once at construction time.
    ///
    /// Why cache this: `SamlSigner` is immutable after construction, yet
    /// signing previously re-parsed the active key's X.509 certificate DER,
    /// re-encoded both SPKI buffers to verify key/cert binding, and cloned the
    /// private key material on every `sign_enveloped` call. Caching the
    /// validated single-key context eliminates all of that per-call work.
    ///
    /// This stays `None` if construction found no valid active key/certificate
    /// (for example an empty `KeysManager`), in which case `sign_enveloped`
    /// runs the full validation path so it still surfaces the exact same
    /// `CryptoError` variant and message.
    prepared_ctx: Option<DsigContext>,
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
        let mut signer = Self {
            keys_manager,
            hsm_signer: None,
            prepared_ctx: None,
        };
        // Pre-validate the active key and its embedded X.509 certificate once
        // so hot signing calls reuse a single prepared DsigContext instead of
        // re-parsing DER and cloning private key material on every message.
        if let Ok(key) = signer.active_key() {
            let cert_ok = match key.x509_chain.first() {
                Some(cert) => signer.validate_certificate(cert).is_ok(),
                None => true,
            };
            if cert_ok {
                let mut manager = KeysManager::new();
                manager.add_key(key.clone());
                signer.prepared_ctx = Some(DsigContext::new(manager));
            }
        }
        signer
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
        let prepared_ctx = DsigContext::new(KeysManager::new())
            .with_hsm_signer(Box::new(SharedSigner(Arc::clone(&signer))));
        Self {
            keys_manager,
            hsm_signer: Some(signer),
            prepared_ctx: Some(prepared_ctx),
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
        if let Some(signed) = self.try_sign_enveloped_streaming(xml_with_template)? {
            return Ok(signed);
        }
        self.preflight_template_dom(xml_with_template)?;
        let ctx = self.prepared_dsig_context()?;
        let signed = sign_owned(ctx, xml_with_template.to_owned())?;
        Ok(signed)
    }

    /// Sign an owned SAML XML document with an enveloped signature without an
    /// extra full-document clone on the DOM fallback path.
    ///
    /// Identical in behavior and validation rules to [`Self::sign_enveloped`],
    /// but transfers ownership of `xml_with_template` straight into
    /// `bergshamra_dsig::sign::sign_owned` when streaming canonicalization does
    /// not apply (for example SAML Responses where `<saml:Issuer>` precedes
    /// `<ds:Signature>`).
    pub fn sign_enveloped_owned(&self, xml_with_template: String) -> Result<String, CryptoError> {
        if let Some(signed) = self.try_sign_enveloped_streaming(&xml_with_template)? {
            return Ok(signed);
        }
        self.preflight_template_dom(&xml_with_template)?;
        let ctx = self.prepared_dsig_context()?;
        let signed = sign_owned(ctx, xml_with_template)?;
        Ok(signed)
    }

    /// Return the pre-validated [`DsigContext`] cached during construction, or
    /// run the exact key/certificate validation checks so failure cases report
    /// the same [`CryptoError`] variant as before.
    fn prepared_dsig_context(&self) -> Result<&DsigContext, CryptoError> {
        if let Some(ctx) = &self.prepared_ctx {
            return Ok(ctx);
        }
        // Slow error-reporting path: construction saw an empty manager or a
        // mismatched certificate, so re-run the checks to return the exact
        // diagnostic error.
        let key = self.active_key()?;
        if let Some(cert) = key.x509_chain.first() {
            self.validate_certificate(cert)?;
        }
        Err(CryptoError::KeyNotFound(
            "Signer has no prepared signing context".into(),
        ))
    }

    /// Validate the first `<ds:Signature>` template in `xml_with_template`
    /// using zero-materialization `uppsala` queries before handing off to
    /// `bergshamra_dsig::sign::sign_owned`.
    fn preflight_template_dom(&self, xml_with_template: &str) -> Result<(), CryptoError> {
        let doc = uppsala::parse(xml_with_template)
            .map_err(|e| CryptoError::VerificationFailed(e.to_string()))?;
        let root = doc
            .document_element()
            .ok_or_else(|| CryptoError::VerificationFailed("Missing XML root".into()))?;
        // `resolve_namespace_id` only returns `Some` for compact documents;
        // `uppsala::parse` falls back to mutable storage on compact overflow,
        // so `None` on a non-compact document must NOT be treated as "no
        // XMLDSig namespace present" — fall back to QName matching instead.
        let dsig_ns_id = if doc.is_compact() {
            let Some(id) = doc.resolve_namespace_id(XMLDSIG_NS) else {
                return Ok(());
            };
            Some(id)
        } else {
            None
        };
        let is_dsig = |node: uppsala::NodeId, local_name: &str| match dsig_ns_id {
            Some(id) => matches!(
                doc.element_ns_id_and_local(node),
                Some((ns, _, local)) if ns == id && local == local_name
            ),
            None => matches!(
                doc.element_qname_parts(node),
                Some((Some(ns), _, local)) if ns == XMLDSIG_NS && local == local_name
            ),
        };
        // Locate the first `<ds:Signature>` in document order without
        // materializing `NodeData` caches across unrelated payload elements.
        let mut sigs = Vec::with_capacity(1);
        doc.scan_descendants_matching(root, 2, Some(XMLDSIG_NS), "Signature", 1, &mut sigs);
        if let Some(signature) = sigs.first().copied() {
            let mut method = signature;
            for local_name in ["SignedInfo", "SignatureMethod"] {
                let mut found_child = None;
                for child in doc.children_iter(method) {
                    if is_dsig(child, local_name) {
                        if found_child.is_some() {
                            return Err(CryptoError::VerificationFailed(format!(
                                "Expected exactly one direct ds:{local_name} child"
                            )));
                        }
                        found_child = Some(child);
                    }
                }
                method = found_child.ok_or_else(|| {
                    CryptoError::VerificationFailed(format!(
                        "Expected exactly one direct ds:{local_name} child"
                    ))
                })?;
            }
            let uri = doc.get_attribute(method, "Algorithm").ok_or_else(|| {
                CryptoError::UnsupportedAlgorithm("Missing SignatureMethod Algorithm".into())
            })?;
            self.validate_signature_method(uri)?;
            super::verifier::validate_pq_parameters(&doc, method, uri)?;
        }
        Ok(())
    }

    /// Zero-DOM streaming enveloped signing fast path for root-level
    /// `<ds:Signature>` templates (such as SAML metadata aggregates).
    ///
    /// Why this exists: signing a 1 MB–95 MB metadata aggregate through the
    /// DOM template signer parses the full XML tree twice (preflight +
    /// `sign_owned`) and reparses again after inserting `<ds:DigestValue>`.
    /// When `<ds:Signature>` is the first element child of the document root
    /// and uses standard single-reference Exclusive or Inclusive 1.0 C14N, we
    /// parse only the ~1 KiB `<ds:Signature>` template, stream the raw XML
    /// directly through `bergshamra_c14n::stream::try_stream_canonicalize`
    /// into an unboxed `DigestContext`, sign only the small signature fragment
    /// via `build_enveloped_signature_from_digest`, and splice it into place
    /// with a single allocation.
    ///
    /// Returns `Ok(None)` for any non-standard template shape (e.g.
    /// `<saml:Issuer>` preceding `<ds:Signature>`, multiple references,
    /// `InclusiveNamespaces`, C14N 1.1, or `<!DOCTYPE>`) so the caller falls
    /// back seamlessly to the DOM template signer.
    fn try_sign_enveloped_streaming(
        &self,
        xml_with_template: &str,
    ) -> Result<Option<String>, CryptoError> {
        let Some(info) = bergshamra_c14n::stream::inspect_enveloped_signature(
            xml_with_template,
            DEFAULT_ID_ATTRS,
        ) else {
            return Ok(None);
        };

        let sig_slice = &xml_with_template[info.sig_range.clone()];
        // Wrap only the small `<ds:Signature>` template with the root's
        // namespace declarations so prefix resolution matches the full
        // document without parsing the payload body.
        let mut wrapped = String::with_capacity(sig_slice.len() + 128);
        wrapped.push_str("<_bwrap");
        for (prefix, uri) in &info.root_ns_decls {
            if prefix.is_empty() {
                wrapped.push_str(" xmlns=\"");
            } else {
                wrapped.push_str(" xmlns:");
                wrapped.push_str(prefix);
                wrapped.push_str("=\"");
            }
            wrapped.push_str(&bergshamra_c14n::escape::escape_attr(uri));
            wrapped.push('"');
        }
        wrapped.push('>');
        wrapped.push_str(sig_slice);
        wrapped.push_str("</_bwrap>");

        let Ok(sig_doc) = uppsala::parse(&wrapped) else {
            return Ok(None);
        };
        let Some(wrap_root) = sig_doc.document_element() else {
            return Ok(None);
        };
        // If `sig_doc` lacks XMLDSig or fell back to mutable storage on compact
        // overflow, decline streaming so the caller runs `preflight_template_dom`
        // and DOM signing (which handle both compact and mutable documents).
        let Some(dsig_ns_id) = sig_doc.resolve_namespace_id(XMLDSIG_NS) else {
            return Ok(None);
        };
        let is_dsig = |node: uppsala::NodeId, local_name: &str| {
            matches!(
                sig_doc.element_ns_id_and_local(node),
                Some((ns, _, local)) if ns == dsig_ns_id && local == local_name
            )
        };

        let Some(sig_node) = sig_doc
            .children_iter(wrap_root)
            .find(|&n| is_dsig(n, "Signature"))
        else {
            return Ok(None);
        };

        // Run the same authoritative preflight checks as `preflight_template_dom`.
        // Because `inspect_enveloped_signature` guarantees this `<ds:Signature>`
        // is the first element child of a non-Signature root, any policy error
        // here is final and must not fall back silently.
        let mut signed_info = None;
        let mut sig_value = None;
        let mut key_info = None;
        let mut has_extra_sig_child = false;
        for child in sig_doc.children_iter(sig_node) {
            if sig_doc.node_kind_tag_of(child) != Some(uppsala::NodeKindTag::Element) {
                continue;
            }
            if is_dsig(child, "SignedInfo") {
                if signed_info.is_some() {
                    return Err(CryptoError::VerificationFailed(
                        "Expected exactly one direct ds:SignedInfo child".into(),
                    ));
                }
                signed_info = Some(child);
            } else if is_dsig(child, "SignatureValue") {
                if sig_value.is_some() {
                    has_extra_sig_child = true;
                } else {
                    sig_value = Some(child);
                }
            } else if is_dsig(child, "KeyInfo") {
                if key_info.is_some() {
                    has_extra_sig_child = true;
                } else {
                    key_info = Some(child);
                }
            } else {
                has_extra_sig_child = true;
            }
        }
        let signed_info = signed_info.ok_or_else(|| {
            CryptoError::VerificationFailed(
                "Expected exactly one direct ds:SignedInfo child".into(),
            )
        })?;

        let mut sig_method = None;
        let mut c14n_method = None;
        let mut reference = None;
        let mut has_extra_si_child = false;
        for child in sig_doc.children_iter(signed_info) {
            if sig_doc.node_kind_tag_of(child) != Some(uppsala::NodeKindTag::Element) {
                continue;
            }
            if is_dsig(child, "SignatureMethod") {
                if sig_method.is_some() {
                    return Err(CryptoError::VerificationFailed(
                        "Expected exactly one direct ds:SignatureMethod child".into(),
                    ));
                }
                sig_method = Some(child);
            } else if is_dsig(child, "CanonicalizationMethod") {
                if c14n_method.is_some() {
                    has_extra_si_child = true;
                } else {
                    c14n_method = Some(child);
                }
            } else if is_dsig(child, "Reference") {
                if reference.is_some() {
                    has_extra_si_child = true;
                } else {
                    reference = Some(child);
                }
            } else {
                has_extra_si_child = true;
            }
        }
        let sig_method = sig_method.ok_or_else(|| {
            CryptoError::VerificationFailed(
                "Expected exactly one direct ds:SignatureMethod child".into(),
            )
        })?;
        let sig_alg = sig_doc
            .get_attribute(sig_method, "Algorithm")
            .ok_or_else(|| {
                CryptoError::UnsupportedAlgorithm("Missing SignatureMethod Algorithm".into())
            })?;
        self.validate_signature_method(sig_alg)?;
        super::verifier::validate_pq_parameters(&sig_doc, sig_method, sig_alg)?;

        // Check streaming eligibility: only standard single-reference enveloped
        // templates without extra attributes/children/parameters take the
        // streaming path; everything else falls back to the DOM signer.
        //
        // Namespace-scope guard: `build_enveloped_signature_from_digest`
        // regenerates `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`
        // wrapped only with `root_ns_decls`. If the caller's template uses a
        // non-`ds` prefix (e.g. `<sig:Signature xmlns:sig="...">` with
        // `<sig:KeyInfo>`) or declares any additional signature-local namespace
        // binding that `<KeyInfo>` could inherit, fall back to DOM signing so
        // the original namespace scope is preserved cleanly.
        let Some(sig_elem) = sig_doc.element(sig_node) else {
            return Ok(None);
        };
        if sig_elem.name.prefix.as_deref() != Some("ds")
            || sig_elem
                .namespace_declarations
                .iter()
                .any(|(pfx, uri)| !(pfx.as_ref() == "ds" && uri.as_ref() == XMLDSIG_NS))
        {
            return Ok(None);
        }
        if has_extra_sig_child
            || has_extra_si_child
            || sig_doc.has_attributes(sig_node)
            || sig_doc.has_attributes(signed_info)
            || sig_doc
                .children_iter(sig_method)
                .any(|c| sig_doc.node_kind_tag_of(c) == Some(uppsala::NodeKindTag::Element))
        {
            return Ok(None);
        }
        let (Some(sig_value), Some(c14n_method), Some(reference)) =
            (sig_value, c14n_method, reference)
        else {
            return Ok(None);
        };
        if sig_doc.has_attributes(sig_value)
            || !sig_doc
                .element_text(sig_value)
                .unwrap_or("")
                .trim()
                .is_empty()
            || sig_doc
                .children_iter(sig_value)
                .any(|c| sig_doc.node_kind_tag_of(c) == Some(uppsala::NodeKindTag::Element))
        {
            return Ok(None);
        }
        // Any `Id`-like attribute inside `<ds:Signature>` could collide with
        // payload IDs or need preservation in the output; route to DOM.
        let mut sig_has_id = false;
        for node in sig_doc.descendants(sig_node) {
            if sig_doc.node_kind_tag_of(node) == Some(uppsala::NodeKindTag::Element) {
                sig_doc.for_each_attribute(node, |_ns, local, _val| {
                    if matches!(local, "Id" | "ID" | "id" | "AssertionID") {
                        sig_has_id = true;
                    }
                });
                if sig_has_id {
                    return Ok(None);
                }
            }
        }

        // Verify CanonicalizationMethod is 1.0 Exclusive or Inclusive with no
        // InclusiveNamespaces parameter element.
        let Some(c14n_uri) = sig_doc.get_attribute(c14n_method, "Algorithm") else {
            return Ok(None);
        };
        if sig_doc
            .children_iter(c14n_method)
            .any(|c| sig_doc.node_kind_tag_of(c) == Some(uppsala::NodeKindTag::Element))
        {
            return Ok(None);
        }
        let Some(c14n_mode) = C14nMode::from_uri(c14n_uri) else {
            return Ok(None);
        };
        if !matches!(
            c14n_mode,
            C14nMode::Exclusive
                | C14nMode::ExclusiveWithComments
                | C14nMode::Inclusive
                | C14nMode::InclusiveWithComments
        ) {
            return Ok(None);
        }

        // Verify Reference targets either the whole document (`URI=""`) or the
        // root element's ID (`URI="#<root_id>"`) and carries no extra attributes.
        let mut ref_uri: Option<&str> = None;
        let mut ref_attr_count = 0usize;
        sig_doc.for_each_attribute(reference, |_ns, local, val| {
            ref_attr_count += 1;
            if local == "URI" {
                ref_uri = Some(val);
            }
        });
        let Some(ref_uri) = ref_uri else {
            return Ok(None);
        };
        if ref_attr_count != 1 {
            return Ok(None);
        }
        let reference_id = if ref_uri.is_empty() {
            None
        } else if let Some(id) = ref_uri.strip_prefix('#') {
            if id.is_empty() || !info.root_ids.iter().any(|root_id| root_id == id) {
                return Ok(None);
            }
            Some(id)
        } else {
            return Ok(None);
        };

        // Verify Reference children: Transforms([enveloped-signature, c14n_uri]),
        // DigestMethod, and empty DigestValue.
        let mut transforms_node = None;
        let mut digest_method = None;
        let mut digest_value = None;
        for child in sig_doc.children_iter(reference) {
            if sig_doc.node_kind_tag_of(child) != Some(uppsala::NodeKindTag::Element) {
                continue;
            }
            if is_dsig(child, "Transforms") && transforms_node.is_none() {
                transforms_node = Some(child);
            } else if is_dsig(child, "DigestMethod") && digest_method.is_none() {
                digest_method = Some(child);
            } else if is_dsig(child, "DigestValue") && digest_value.is_none() {
                digest_value = Some(child);
            } else {
                return Ok(None);
            }
        }
        let (Some(transforms_node), Some(digest_method), Some(digest_value)) =
            (transforms_node, digest_method, digest_value)
        else {
            return Ok(None);
        };
        if sig_doc.has_attributes(digest_value)
            || !sig_doc
                .element_text(digest_value)
                .unwrap_or("")
                .trim()
                .is_empty()
            || sig_doc
                .children_iter(digest_value)
                .any(|c| sig_doc.node_kind_tag_of(c) == Some(uppsala::NodeKindTag::Element))
        {
            return Ok(None);
        }
        let mut transform_count = 0usize;
        let mut saw_enveloped = false;
        let mut saw_matching_c14n = false;
        for child in sig_doc.children_iter(transforms_node) {
            if sig_doc.node_kind_tag_of(child) != Some(uppsala::NodeKindTag::Element) {
                continue;
            }
            if !is_dsig(child, "Transform")
                || sig_doc
                    .children_iter(child)
                    .any(|c| sig_doc.node_kind_tag_of(c) == Some(uppsala::NodeKindTag::Element))
            {
                return Ok(None);
            }
            let Some(alg) = sig_doc.get_attribute(child, "Algorithm") else {
                return Ok(None);
            };
            match transform_count {
                0 if alg == algorithm::ENVELOPED_SIGNATURE => saw_enveloped = true,
                1 if alg == c14n_uri => saw_matching_c14n = true,
                _ => return Ok(None),
            }
            transform_count += 1;
        }
        if transform_count != 2 || !saw_enveloped || !saw_matching_c14n {
            return Ok(None);
        }

        let Some(digest_uri) = sig_doc.get_attribute(digest_method, "Algorithm") else {
            return Ok(None);
        };
        let Ok(digest_ctx) = bergshamra_crypto::digest::DigestContext::from_uri(digest_uri) else {
            return Ok(None);
        };

        // Preserve the template's exact `<ds:KeyInfo>` slice if present, or
        // pass an explicit empty string when the template omitted KeyInfo so
        // `build_enveloped_signature_from_digest` does not invent one.
        let key_info_xml: Option<&str> = match key_info {
            Some(ki_node) => {
                let Some(ki_range) = sig_doc.node_range(ki_node) else {
                    return Ok(None);
                };
                let slice = &wrapped[ki_range];
                if slice.contains("ml-kem-") {
                    return Ok(None);
                }
                Some(slice)
            }
            None => Some(""),
        };

        // Obtain the prepared signing context BEFORE streaming the full
        // payload so missing-key / bad-cert errors fail immediately.
        let ctx = self.prepared_dsig_context()?;

        // Enforce the same 128-element nesting depth limit (`DEFAULT_MAX_DEPTH`)
        // as `uppsala::parse` / `parse_secure_metadata` before invoking
        // `bergshamra_c14n::stream::try_stream_canonicalize` (which uses an
        // uncapped tag stack). Exceeding the cap falls back to DOM preflight so
        // signing rejects deeply nested documents that secure consumers refuse.
        if !super::verifier::prescreen_streaming_xml(
            &xml_with_template.as_bytes()[info.sig_range.end..],
            1,
            0,
            uppsala::parser::DEFAULT_MAX_DEPTH as usize,
            false,
            false,
        ) {
            return Ok(None);
        }

        // Stream the raw XML directly through C14N (skipping the template's
        // byte range) into the unboxed digest context — zero DOM allocation
        // for the payload body.
        let stream_opts = bergshamra_c14n::stream::StreamOptions {
            mode: c14n_mode,
            inclusive_prefixes: &[],
            // Both `URI=""` and bare `URI="#id"` strip comments before C14N.
            emit_comments: false,
            include_top_level_misc: reference_id.is_none(),
            skip_range: Some(info.sig_range.clone()),
            id_attrs: DEFAULT_ID_ATTRS,
            initial_ids: &[],
            expected_root_id: reference_id,
        };
        let mut sink = DigestSink(digest_ctx);
        let Some(stream_info) = bergshamra_c14n::stream::try_stream_canonicalize(
            xml_with_template,
            &stream_opts,
            &mut sink,
        )?
        else {
            return Ok(None);
        };
        if let Some(dup) = stream_info.duplicate_id {
            return Err(CryptoError::BergshamraError(
                bergshamra_core::Error::XmlStructure(format!("duplicate ID: {dup}")),
            ));
        }
        if reference_id.is_some() && !stream_info.root_id_matched {
            return Ok(None);
        }

        let digest_bytes = sink.0.finalize()?;
        let signed_sig = build_enveloped_signature_from_digest(
            ctx,
            &digest_bytes,
            &stream_info.root_ns_decls,
            &stream_info.root_xml_attrs,
            EnvelopedSignatureOptions::new(
                reference_id,
                sig_alg,
                digest_uri,
                c14n_uri,
                key_info_xml,
            ),
        )?;

        let mut out = String::with_capacity(
            xml_with_template.len() - (info.sig_range.end - info.sig_range.start)
                + signed_sig.len(),
        );
        out.push_str(&xml_with_template[..info.sig_range.start]);
        out.push_str(&signed_sig);
        out.push_str(&xml_with_template[info.sig_range.end..]);
        Ok(Some(out))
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

    /// Verify that [`SamlSigner::sign_enveloped_owned`] and the zero-DOM
    /// streaming root-level signing path produce cryptographically valid
    /// signatures across all three template shapes:
    ///
    /// 1. Root-level template *without* `<ds:KeyInfo>` (`URI="#id"`): exercises
    ///    the streaming fast path and proves `build_enveloped_signature_from_digest`
    ///    does not invent a `<ds:KeyInfo>` that the caller omitted.
    /// 2. Root-level template *with* `<ds:KeyInfo><ds:X509Data/></ds:KeyInfo>`
    ///    and whole-document `URI=""`: exercises streaming signing with automatic
    ///    X.509 certificate population.
    /// 3. SAML Response template where `<saml:Issuer>` precedes `<ds:Signature>`:
    ///    exercises the DOM fallback path via `sign_owned` using the cached
    ///    pre-validated `DsigContext`.
    #[test]
    fn sign_enveloped_owned_streaming_and_dom_fallback_verify_cleanly() {
        let key_pem = include_bytes!("../../tests/fixtures/enc-key.pem");
        let cert_pem = include_bytes!("../../tests/fixtures/enc-cert.pem");
        let mut sign_km = KeysManager::new();
        let mut key = bergshamra_keys::loader::load_pem_auto(key_pem, None).unwrap();
        let cert = bergshamra_keys::loader::load_x509_cert_pem(cert_pem).unwrap();
        key.x509_chain = cert.x509_chain.clone();
        sign_km.add_key(key);
        let signer = SamlSigner::new(sign_km);

        let mut verify_km = KeysManager::new();
        verify_km.add_key(cert);
        let verifier = crate::crypto::SamlVerifier::new(verify_km);

        // 1. Root-level template without KeyInfo (streaming path, must not
        //    invent a `<ds:KeyInfo>` that was absent in the template).
        let no_ki = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_e1" entityID="https://idp.example.org"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_e1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"##;
        let signed_no_ki = signer.sign_enveloped_owned(no_ki.to_string()).unwrap();
        assert!(!signed_no_ki.contains("KeyInfo"));
        assert!(verifier.verify_enveloped(&signed_no_ki).unwrap().is_valid());

        // 2. Root-level template with empty URI="" and KeyInfo placeholder.
        let with_ki = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_e2" entityID="https://idp.example.org"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data/></ds:KeyInfo></ds:Signature><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"##;
        let signed_with_ki = signer.sign_enveloped_owned(with_ki.to_string()).unwrap();
        assert!(signed_with_ki.contains("X509Certificate"));
        assert!(verifier
            .verify_enveloped(&signed_with_ki)
            .unwrap()
            .is_valid());

        // 3. `<saml:Issuer>` precedes `<ds:Signature>` (DOM fallback path).
        let after_issuer = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_r1"><saml:Issuer>https://idp.example.org</saml:Issuer><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_r1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##;
        let signed_after = signer
            .sign_enveloped_owned(after_issuer.to_string())
            .unwrap();
        assert!(verifier.verify_enveloped(&signed_after).unwrap().is_valid());
    }

    /// Regression test for PR #101 review comment #1: streaming signing must
    /// enforce the same 128-element nesting limit (`DEFAULT_MAX_DEPTH`) as
    /// `uppsala::parse`, refusing to sign deeply nested documents that secure
    /// consumers reject.
    #[test]
    fn streaming_sign_enforces_max_element_depth() {
        let key_pem = include_bytes!("../../tests/fixtures/enc-key.pem");
        let cert_pem = include_bytes!("../../tests/fixtures/enc-cert.pem");
        let mut sign_km = KeysManager::new();
        let mut key = bergshamra_keys::loader::load_pem_auto(key_pem, None).unwrap();
        let cert = bergshamra_keys::loader::load_x509_cert_pem(cert_pem).unwrap();
        key.x509_chain = cert.x509_chain.clone();
        sign_km.add_key(key);
        let signer = SamlSigner::new(sign_km);

        let max_depth = uppsala::parser::DEFAULT_MAX_DEPTH as usize;
        let mut over_cap = String::new();
        over_cap.push_str(
            r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_d" entityID="https://idp.example.org/d"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_d"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##,
        );
        // Root counts as depth 1; adding `max_depth` nested `<n>` elements makes
        // total depth `max_depth + 1` (129 > 128).
        for _ in 0..max_depth {
            over_cap.push_str("<n>");
        }
        for _ in 0..max_depth {
            over_cap.push_str("</n>");
        }
        over_cap.push_str("</md:EntityDescriptor>");

        let err_ref = signer
            .sign_enveloped(&over_cap)
            .expect_err("sign_enveloped must reject nesting beyond DEFAULT_MAX_DEPTH");
        assert!(
            err_ref.to_string().contains("maximum depth"),
            "unexpected error: {err_ref}"
        );
        let err_owned = signer
            .sign_enveloped_owned(over_cap)
            .expect_err("sign_enveloped_owned must reject nesting beyond DEFAULT_MAX_DEPTH");
        assert!(
            err_owned.to_string().contains("maximum depth"),
            "unexpected error: {err_owned}"
        );
    }

    /// Regression test for PR #101 review comment #2: templates declaring the
    /// XML-DSig prefix locally on `<sig:Signature xmlns:sig="...">` (or adding
    /// extra signature-local namespaces inherited by `<KeyInfo>`) must not lose
    /// their namespace bindings on the streaming path; falling back to DOM
    /// signing preserves the original namespace scope and produces a valid
    /// signature.
    #[test]
    fn sign_enveloped_preserves_signature_local_namespaces_and_custom_prefix() {
        let key_pem = include_bytes!("../../tests/fixtures/enc-key.pem");
        let cert_pem = include_bytes!("../../tests/fixtures/enc-cert.pem");
        let mut sign_km = KeysManager::new();
        let mut key = bergshamra_keys::loader::load_pem_auto(key_pem, None).unwrap();
        let cert = bergshamra_keys::loader::load_x509_cert_pem(cert_pem).unwrap();
        key.x509_chain = cert.x509_chain.clone();
        sign_km.add_key(key);
        let signer = SamlSigner::new(sign_km);

        let mut verify_km = KeysManager::new();
        verify_km.add_key(cert);
        let verifier = crate::crypto::SamlVerifier::new(verify_km);

        // Case A: non-`ds` prefix (`sig:`) declared only on `<sig:Signature>`,
        // NOT on `<md:EntityDescriptor>`, and used inside `<sig:KeyInfo>`.
        let custom_prefix_tpl = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_sig1" entityID="https://idp.example.org/sig1"><sig:Signature xmlns:sig="http://www.w3.org/2000/09/xmldsig#"><sig:SignedInfo><sig:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><sig:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><sig:Reference URI="#_sig1"><sig:Transforms><sig:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><sig:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></sig:Transforms><sig:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><sig:DigestValue/></sig:Reference></sig:SignedInfo><sig:SignatureValue/><sig:KeyInfo><sig:X509Data/></sig:KeyInfo></sig:Signature><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"##;
        let signed_custom = signer
            .sign_enveloped(custom_prefix_tpl)
            .expect("custom sig: prefix template must sign cleanly");
        assert!(signed_custom.contains("X509Certificate"));
        assert!(verifier
            .verify_enveloped(&signed_custom)
            .unwrap()
            .is_valid());

        // Case B: `<ds:Signature>` declares an extra local namespace (`ext:`)
        // used inside `<ds:KeyInfo>`, which would be lost if regenerated as
        // bare `<ds:Signature xmlns:ds="...">`.
        let extra_local_ns_tpl = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" ID="_sig2" entityID="https://idp.example.org/sig2"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:ext="urn:example:hint"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_sig2"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ext:Hint>k1</ext:Hint><ds:X509Data/></ds:KeyInfo></ds:Signature><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"##;
        let signed_extra_ns = signer
            .sign_enveloped(extra_local_ns_tpl)
            .expect("signature-local namespace inherited by KeyInfo must sign cleanly");
        assert!(signed_extra_ns.contains("ext:Hint"));
        assert!(verifier
            .verify_enveloped(&signed_extra_ns)
            .unwrap()
            .is_valid());
    }

    /// Regression test for PR #101 review comment #5: `uppsala::parse` falls
    /// back to mutable (non-compact) storage when an input overflows compact
    /// bounds (for example an XML element name longer than `u16::MAX` bytes).
    /// On a mutable document `resolve_namespace_id` always returns `None`, so
    /// `preflight_template_dom` must fall back to QName matching instead of
    /// returning early and skipping signature structure, algorithm, and PQ
    /// parameter checks.
    #[test]
    fn preflight_template_dom_enforces_checks_on_mutable_documents() {
        // An element name of 65,536 bytes (> u16::MAX) is valid XML 1.0 and
        // deterministically triggers `uppsala`'s compact-to-mutable fallback.
        let overflow_tag = "a".repeat(u16::MAX as usize + 1);

        let rsa_signer = SamlSigner::with_hsm_signer(
            KeysManager::new(),
            Arc::new(StubSigner(SignatureAlgorithm::RsaPkcs1v15(
                kryptering::HashAlgorithm::Sha256,
            ))),
        );

        let wrap_dom_response = |sig_inner: &str| {
            format!(
                r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xmlsec="{xmlsec_pq_ns}" ID="_m1"><samlp:Extensions><{overflow_tag}/></samlp:Extensions>{sig_inner}</samlp:Response>"##,
                xmlsec_pq_ns = bergshamra_core::ns::XMLSEC_PQ,
            )
        };

        // 1. Valid mutable-document template succeeds and genuinely overflows
        //    compact storage (`!doc.is_compact()`, `resolve_namespace_id == None`).
        let valid_sig = r##"<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_m1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##;
        let valid_xml = wrap_dom_response(valid_sig);
        let parsed = uppsala::parse(&valid_xml).expect("overflow XML must be valid XML");
        assert!(
            !parsed.is_compact(),
            "test fixture must trigger uppsala mutable fallback"
        );
        assert!(parsed.resolve_namespace_id(XMLDSIG_NS).is_none());
        assert!(rsa_signer.sign_enveloped(&valid_xml).is_ok());

        // 2. Duplicate `<ds:SignedInfo>` must still be rejected on mutable docs.
        let dup_signed_info = wrap_dom_response(
            r##"<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_m1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignedInfo><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##,
        );
        let err = rsa_signer
            .sign_enveloped(&dup_signed_info)
            .expect_err("duplicate ds:SignedInfo must fail preflight on mutable doc");
        assert!(
            matches!(err, CryptoError::VerificationFailed(ref m) if m.contains("ds:SignedInfo")),
            "unexpected error: {err:?}"
        );

        // 3. Duplicate `<ds:SignatureMethod>` must still be rejected on mutable docs.
        let dup_sig_method = wrap_dom_response(
            r##"<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_m1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##,
        );
        let err = rsa_signer
            .sign_enveloped(&dup_sig_method)
            .expect_err("duplicate ds:SignatureMethod must fail preflight on mutable doc");
        assert!(
            matches!(err, CryptoError::VerificationFailed(ref m) if m.contains("ds:SignatureMethod")),
            "unexpected error: {err:?}"
        );

        // 4. Mismatched SignatureMethod algorithm must still be rejected on both
        //    `sign_enveloped` and `sign_enveloped_owned`.
        let wrong_alg = wrap_dom_response(
            r##"<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/><ds:Reference URI="#_m1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##,
        );
        assert!(matches!(
            rsa_signer.sign_enveloped(&wrong_alg),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
        assert!(matches!(
            rsa_signer.sign_enveloped_owned(wrong_alg),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));

        // 5. Unsupported PQ signature parameters must still be rejected on mutable docs.
        let pq_signer = SamlSigner::with_hsm_signer(
            KeysManager::new(),
            Arc::new(StubSigner(SignatureAlgorithm::MlDsa(
                kryptering::MlDsaVariant::MlDsa65,
            ))),
        );
        let ml_dsa_uri = SignatureMethod::MlDsa65.uri();
        let bad_pq_sig = format!(
            r##"<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{ml_dsa_uri}"><xmlsec:MLDSAContextString>Y29udGV4dA==</xmlsec:MLDSAContextString></ds:SignatureMethod><ds:Reference URI="#_m1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
        );
        let bad_pq_dom = wrap_dom_response(&bad_pq_sig);
        let err = pq_signer
            .sign_enveloped(&bad_pq_dom)
            .expect_err("non-empty PQ context must fail preflight on mutable doc");
        assert!(
            matches!(err, CryptoError::VerificationFailed(ref m) if m.contains("Unsupported PQ signature parameters")),
            "unexpected error: {err:?}"
        );

        // 6. Root-level `<ds:Signature>` whose own `<ds:KeyInfo>` triggers
        //    compact overflow declines streaming (`sig_doc` is mutable) and
        //    falls back to `preflight_template_dom`, which must still reject
        //    the unsupported PQ context.
        let bad_pq_streaming_fallback = format!(
            r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:xmlsec="{xmlsec_pq_ns}" ID="_m2" entityID="https://idp.example.org/m2"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{ml_dsa_uri}"><xmlsec:MLDSAContextString>Y29udGV4dA==</xmlsec:MLDSAContextString></ds:SignatureMethod><ds:Reference URI="#_m2"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><{overflow_tag}/></ds:KeyInfo></ds:Signature><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"##,
            xmlsec_pq_ns = bergshamra_core::ns::XMLSEC_PQ,
        );
        let err = pq_signer
            .sign_enveloped(&bad_pq_streaming_fallback)
            .expect_err("compact overflow inside ds:Signature must still fail preflight");
        assert!(
            matches!(err, CryptoError::VerificationFailed(ref m) if m.contains("Unsupported PQ signature parameters")),
            "unexpected error: {err:?}"
        );
    }
}
