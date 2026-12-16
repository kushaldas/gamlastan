// gamlastan crypto verifier - SAML signature verification wrapping bergshamra::dsig.

use bergshamra_dsig::{
    verify::{verify_all_document_with_source, verify_document_with_source},
    DsigContext, VerifyResult,
};
use bergshamra_keys::{KeyUsage, KeysManager};

use crate::crypto::config::AlgorithmPolicy;
use crate::crypto::error::CryptoError;
use crate::crypto::transform_policy::TransformPolicy;
use crate::xml::uppsala::{Document, NodeId};

const DEFAULT_HMAC_MIN_OUT_LEN_BITS: usize = 160;
const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";

#[derive(Clone, Copy)]
enum SignatureSelection {
    First,
    All,
}

fn is_dsig_element(doc: &Document<'_>, node: NodeId, local_name: &str) -> bool {
    doc.element(node).is_some_and(|element| {
        element.name.local_name == local_name
            && element.name.namespace_uri.as_deref() == Some(XMLDSIG_NS)
    })
}

fn exactly_one_direct_dsig_child(
    doc: &Document<'_>,
    parent: NodeId,
    local_name: &str,
) -> Result<NodeId, CryptoError> {
    let mut matches = doc
        .children_iter(parent)
        .filter(|child| is_dsig_element(doc, *child, local_name));
    let first = matches.next().ok_or_else(|| {
        CryptoError::VerificationFailed(format!(
            "algorithm policy check requires exactly one direct ds:{local_name} child; found none"
        ))
    })?;
    if matches.next().is_some() {
        return Err(CryptoError::VerificationFailed(format!(
            "algorithm policy check requires exactly one direct ds:{local_name} child; found multiple"
        )));
    }
    Ok(first)
}

fn algorithm_attribute<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    element_name: &str,
) -> Result<&'a str, CryptoError> {
    doc.element(node)
        .and_then(|element| element.get_attribute("Algorithm"))
        .ok_or_else(|| {
            CryptoError::VerificationFailed(format!(
                "ds:{element_name} is missing its Algorithm attribute"
            ))
        })
}

/// Enforce the SAML pure-signature profile before invoking the PQ backend.
/// Only the xmlsec context element for the selected family is supported, and
/// its base64 value must encode the empty string. No context is emitted.
pub(crate) fn validate_pq_parameters(
    doc: &Document<'_>,
    method: NodeId,
    uri: &str,
) -> Result<(), CryptoError> {
    if !bergshamra_crypto::sign::is_pq_algorithm(uri) {
        return Ok(());
    }
    if doc.element(method).is_some_and(|element| {
        element.attributes.len() != 1
            || element.attributes.iter().any(|attribute| {
                attribute.name.local_name != "Algorithm" || attribute.name.namespace_uri.is_some()
            })
    }) {
        return Err(CryptoError::VerificationFailed(
            "Unsupported PQ SignatureMethod attributes".into(),
        ));
    }
    let expected = if uri.contains("#ml-dsa-") {
        "MLDSAContextString"
    } else {
        "SLHDSAContextString"
    };
    let mut seen = false;
    for child in doc.children_iter(method) {
        if let Some(element) = doc.element(child) {
            if seen
                || element.name.local_name != expected
                || element.name.namespace_uri.as_deref() != Some(bergshamra_core::ns::XMLSEC_PQ)
                || !element.attributes.is_empty()
                || doc.children_iter(child).any(|n| doc.element(n).is_some())
                || !doc.text_content_deep(child).trim().is_empty()
            {
                return Err(CryptoError::VerificationFailed("Unsupported PQ signature parameters: only one correctly encoded empty context is permitted".into()));
            }
            seen = true;
        } else if doc
            .text_content(child)
            .is_some_and(|text| !text.trim().is_empty())
        {
            return Err(CryptoError::VerificationFailed(
                "Malformed PQ signature parameters".into(),
            ));
        }
    }
    Ok(())
}

fn validate_signature_algorithms(
    doc: &Document<'_>,
    signature: NodeId,
    policy: &AlgorithmPolicy,
    reject_hmac_signatures: bool,
) -> Result<(), CryptoError> {
    let signed_info = exactly_one_direct_dsig_child(doc, signature, "SignedInfo")?;
    let signature_method = exactly_one_direct_dsig_child(doc, signed_info, "SignatureMethod")?;
    let signature_algorithm = algorithm_attribute(doc, signature_method, "SignatureMethod")?;
    validate_pq_parameters(doc, signature_method, signature_algorithm)?;

    if reject_hmac_signatures && crate::security::signature::is_hmac_algorithm(signature_algorithm)
    {
        return Err(CryptoError::VerificationFailed(
            "HMAC-based SignatureMethod is not allowed for SAML signatures".to_string(),
        ));
    }
    if !policy.allows_signature_algorithm(signature_algorithm) {
        return Err(CryptoError::DisallowedSignatureAlgorithm(
            signature_algorithm.to_string(),
        ));
    }

    for reference in doc
        .children_iter(signed_info)
        .filter(|child| is_dsig_element(doc, *child, "Reference"))
    {
        let digest_method = exactly_one_direct_dsig_child(doc, reference, "DigestMethod")?;
        let digest_algorithm = algorithm_attribute(doc, digest_method, "DigestMethod")?;
        if !policy.allows_digest_algorithm(digest_algorithm) {
            return Err(CryptoError::DisallowedDigestAlgorithm(
                digest_algorithm.to_string(),
            ));
        }
    }

    Ok(())
}

fn validate_enveloped_algorithm_policy(
    doc: &Document<'_>,
    policy: &AlgorithmPolicy,
    reject_hmac_signatures: bool,
    selection: SignatureSelection,
) -> Result<(), CryptoError> {
    let Some(root) = doc.document_element() else {
        return Ok(());
    };

    for signature in std::iter::once(root)
        .chain(doc.descendants(root))
        .filter(|node| is_dsig_element(doc, *node, "Signature"))
    {
        validate_signature_algorithms(doc, signature, policy, reject_hmac_signatures)?;
        if matches!(selection, SignatureSelection::First) {
            break;
        }
    }

    Ok(())
}

/// Quote an attacker-controlled attribute value for an error message: escaped,
/// and cut at 64 characters so a hostile message cannot flood a log.
fn quoted_for_error(value: &str) -> String {
    const MAX_CHARS: usize = 64;
    let mut quoted: String = value.chars().take(MAX_CHARS).collect();
    if value.chars().count() > MAX_CHARS {
        quoted.push_str("...");
    }
    format!("{quoted:?}")
}

fn validate_signature_transforms(
    doc: &Document<'_>,
    signature: NodeId,
    policy: &TransformPolicy,
) -> Result<(), CryptoError> {
    let signed_info = exactly_one_direct_dsig_child(doc, signature, "SignedInfo")?;
    let references: Vec<NodeId> = doc
        .children_iter(signed_info)
        .filter(|child| is_dsig_element(doc, *child, "Reference"))
        .collect();

    if policy
        .max_references()
        .is_some_and(|max| references.len() > max)
    {
        return Err(CryptoError::VerificationFailed(format!(
            "signature has {} references; the transform policy allows at most {}",
            references.len(),
            policy.max_references().unwrap_or_default()
        )));
    }
    if policy.requires_single_reference() && references.len() != 1 {
        return Err(CryptoError::VerificationFailed(format!(
            "signature has {} references; the transform policy requires exactly one",
            references.len()
        )));
    }

    for reference in references {
        // A missing URI attribute is read as "" (the whole document) by the
        // verifier, so apply the same reading here.
        let uri = doc
            .element(reference)
            .and_then(|element| element.get_attribute("URI"))
            .unwrap_or("");
        if !policy.allows_reference_uri(uri) {
            return Err(CryptoError::VerificationFailed(format!(
                "Reference URI {} is not allowed by the transform policy \
                 (only \"\" and \"#id\" are accepted)",
                quoted_for_error(uri)
            )));
        }

        let mut transforms_elements = doc
            .children_iter(reference)
            .filter(|child| is_dsig_element(doc, *child, "Transforms"));
        let transforms = transforms_elements.next();
        if transforms_elements.next().is_some() {
            return Err(CryptoError::VerificationFailed(
                "Reference has more than one ds:Transforms element".to_string(),
            ));
        }

        // Counted as the loop below checks each transform, for the profile
        // structure check afterwards. A reference with no `ds:Transforms` has none.
        let mut enveloped = 0usize;
        let mut canonicalization = 0usize;

        // bergshamra executes every child of `ds:Transforms` whose *local name*
        // is `Transform`, in any namespace or none (`verify.rs`, both the fast
        // path and the generic pipeline). Select them the same way, so a
        // namespace-less or foreign-namespace transform cannot slip past the
        // allowlist or the count limit, and refuse one that is not in the
        // XML-DSig namespace: a SAML signature never has one.
        for (index, transform) in transforms
            .into_iter()
            .flat_map(|transforms| doc.children_iter(transforms))
            .filter(|child| {
                doc.element(*child)
                    .is_some_and(|element| element.name.local_name == "Transform")
            })
            .enumerate()
        {
            if policy
                .max_transforms_per_reference()
                .is_some_and(|max| index >= max)
            {
                return Err(CryptoError::VerificationFailed(format!(
                    "Reference has more than {} transforms; that is the transform policy limit",
                    policy.max_transforms_per_reference().unwrap_or_default()
                )));
            }
            if !is_dsig_element(doc, transform, "Transform") {
                let namespace = doc
                    .element(transform)
                    .and_then(|element| element.name.namespace_uri.as_deref())
                    .unwrap_or("");
                return Err(CryptoError::VerificationFailed(format!(
                    "Reference has a Transform element in the namespace {} instead of the \
                     XML-DSig namespace; the transform policy does not allow it",
                    quoted_for_error(namespace)
                )));
            }
            let algorithm = algorithm_attribute(doc, transform, "Transform")?;
            if !policy.allows_transform(algorithm) {
                return Err(CryptoError::VerificationFailed(format!(
                    "Reference transform {} is not allowed by the transform policy",
                    quoted_for_error(algorithm)
                )));
            }
            if algorithm == bergshamra_core::algorithm::ENVELOPED_SIGNATURE {
                enveloped += 1;
            } else if TransformPolicy::is_canonicalization_transform(algorithm) {
                canonicalization += 1;
            }
        }

        // The allowlist constrains the transforms that are present. Without this,
        // a reference that leaves them out is canonicalized by the backend with
        // inclusive c14n, which is what the allowlist refuses by default.
        if policy.requires_profile_transforms() {
            if enveloped != 1 {
                return Err(CryptoError::VerificationFailed(format!(
                    "Reference has {enveloped} enveloped-signature transforms; the transform \
                     policy requires exactly one"
                )));
            }
            if canonicalization != 1 {
                return Err(CryptoError::VerificationFailed(format!(
                    "Reference has {canonicalization} canonicalization transforms; the transform \
                     policy requires exactly one"
                )));
            }
        }
    }

    Ok(())
}

/// Refuse key retrieval in a signature's `KeyInfo` unless the policy allows it.
///
/// bergshamra finds the signature's `KeyInfo` by namespace, then treats a
/// `RetrievalMethod` child in the XML-DSig namespace or in none as a key to read
/// from a file, and follows a `dsig11:KeyInfoReference` to *any* element of the
/// document with that ID as the effective `KeyInfo`. Scan every `KeyInfo`-named
/// child by local name, and refuse both constructs by local name too, so neither
/// a namespace-less element nor a reference to a `KeyInfo` placed elsewhere can
/// hide a `RetrievalMethod`.
fn validate_signature_key_info(
    doc: &Document<'_>,
    signature: NodeId,
    policy: &TransformPolicy,
) -> Result<(), CryptoError> {
    if policy.allows_key_retrieval() {
        return Ok(());
    }
    for key_info in doc.children_iter(signature).filter(|child| {
        doc.element(*child)
            .is_some_and(|element| element.name.local_name == "KeyInfo")
    }) {
        for child in doc.children_iter(key_info) {
            let Some(element) = doc.element(child) else {
                continue;
            };
            let local = &*element.name.local_name;
            if local == "RetrievalMethod" || local == "KeyInfoReference" {
                return Err(CryptoError::VerificationFailed(format!(
                    "KeyInfo contains a {local}; the transform policy does not allow key \
                     retrieval (a signature's key comes from metadata or an embedded certificate)"
                )));
            }
        }
    }
    Ok(())
}

/// Check every selected signature's `Reference` URIs and transforms against the
/// policy, on the document the verifier is about to process, before it does.
fn validate_enveloped_transform_policy(
    doc: &Document<'_>,
    policy: &TransformPolicy,
    selection: SignatureSelection,
) -> Result<(), CryptoError> {
    if policy.is_permissive() {
        return Ok(());
    }

    let Some(root) = doc.document_element() else {
        return Ok(());
    };

    for signature in std::iter::once(root)
        .chain(doc.descendants(root))
        .filter(|node| is_dsig_element(doc, *node, "Signature"))
    {
        validate_signature_transforms(doc, signature, policy)?;
        validate_signature_key_info(doc, signature, policy)?;
        if matches!(selection, SignatureSelection::First) {
            break;
        }
    }

    Ok(())
}

/// SAML-specific signature verifier that wraps bergshamra's XML-DSig verification.
///
/// Provides two verification modes:
/// - Enveloped signature: for verifying assertions, responses, and metadata
/// - Redirect query signature: detached signature for HTTP Redirect binding
///
/// Per E91: optionally rejects signatures containing `<ds:Object>` elements.
/// Before any cryptographic operation, [`AlgorithmPolicy`] restricts signature
/// and Reference-digest methods to modern SAML defaults. Applications that must
/// verify legacy XML security fixtures can opt into an exact custom policy or
/// [`AlgorithmPolicy::permissive`].
///
/// **Security**: By default, uses `trusted_keys_only` mode which only uses
/// pre-configured keys from the KeysManager for signature verification.
/// This prevents attackers from embedding their own X.509 certificates in the
/// XML's `<ds:KeyInfo>` and having them blindly trusted.
///
/// **XSW Protection**: By default, uses `strict_verification` mode which enforces
/// that each signed reference target is either the document root, an ancestor of the
/// `<Signature>`, or a sibling of the `<Signature>`. This prevents XML Signature
/// Wrapping attacks where signed content is moved to an unexpected position.
#[derive(Clone)]
pub struct SamlVerifier {
    keys_manager: KeysManager,
    /// Signature and reference-digest algorithms accepted before crypto dispatch.
    algorithm_policy: AlgorithmPolicy,
    /// Reference transforms and URIs accepted before the signature is processed.
    transform_policy: TransformPolicy,
    /// Per E91: reject signatures containing ds:Object elements.
    reject_ds_object: bool,
    /// When true (default), only use keys from the KeysManager, never inline.
    /// This prevents trusting attacker-embedded certificates in KeyInfo.
    trusted_keys_only: bool,
    /// When true (default), enforce positional constraints on reference targets
    /// to prevent XML Signature Wrapping (XSW) attacks.
    strict_verification: bool,
    /// Skip X.509 time checks (NotBefore/NotAfter) during verification.
    /// Useful when the IdP certificate has expired but is still functionally valid.
    skip_time_checks: bool,
    /// Minimum HMAC output length in bits to prevent HMAC truncation attacks
    /// (CVE-2009-0217). Default: 160 bits.
    hmac_min_out_len: usize,
    /// Require every signed reference digest to be verified locally.
    /// Default: true.
    require_reference_digests: bool,
    /// Allow raw inline KeyValue / DEREncodedKeyValue signatures even when
    /// trust anchors are configured. Default: false.
    allow_raw_inline_keyinfo_with_trust_anchors: bool,
    /// Reject HMAC-based `SignatureMethod` algorithms outright. Default: true.
    /// SAML IdPs sign with asymmetric keys, so a legitimate response is never
    /// HMAC-signed; rejecting HMAC closes a symmetric key-confusion class as
    /// defence in depth on top of `trusted_keys_only`.
    reject_hmac_signatures: bool,
}

impl SamlVerifier {
    /// Create a new SAML verifier with the given key manager.
    /// By default, ds:Object elements in signatures are rejected (per E91),
    /// and only pre-configured trusted keys are used for verification.
    pub fn new(keys_manager: KeysManager) -> Self {
        Self {
            keys_manager,
            algorithm_policy: AlgorithmPolicy::default(),
            transform_policy: TransformPolicy::default(),
            reject_ds_object: true,
            trusted_keys_only: true,
            strict_verification: true,
            skip_time_checks: false,
            hmac_min_out_len: DEFAULT_HMAC_MIN_OUT_LEN_BITS,
            require_reference_digests: true,
            allow_raw_inline_keyinfo_with_trust_anchors: false,
            reject_hmac_signatures: true,
        }
    }

    /// Create a new SAML verifier with explicit ds:Object rejection setting.
    pub fn with_ds_object_rejection(keys_manager: KeysManager, reject_ds_object: bool) -> Self {
        Self {
            keys_manager,
            algorithm_policy: AlgorithmPolicy::default(),
            transform_policy: TransformPolicy::default(),
            reject_ds_object,
            trusted_keys_only: true,
            strict_verification: true,
            skip_time_checks: false,
            hmac_min_out_len: DEFAULT_HMAC_MIN_OUT_LEN_BITS,
            require_reference_digests: true,
            allow_raw_inline_keyinfo_with_trust_anchors: false,
            reject_hmac_signatures: true,
        }
    }

    /// Set whether to skip X.509 time checks (NotBefore/NotAfter).
    pub fn set_skip_time_checks(&mut self, skip: bool) {
        self.skip_time_checks = skip;
    }

    /// Set the signature and reference-digest algorithm policy.
    pub fn set_algorithm_policy(&mut self, policy: AlgorithmPolicy) {
        self.algorithm_policy = policy;
    }

    /// Set the algorithm policy using builder style.
    pub fn with_algorithm_policy(mut self, policy: AlgorithmPolicy) -> Self {
        self.set_algorithm_policy(policy);
        self
    }

    /// Set the policy for signature `Reference` transforms and URIs.
    ///
    /// The default is [`TransformPolicy::saml`]: only `enveloped-signature` and
    /// exclusive canonicalization, same-document reference URIs, and bounded
    /// reference and transform counts. It is checked before the signature is
    /// processed, so a refused transform is never executed and a refused URI is
    /// never read.
    pub fn set_transform_policy(&mut self, policy: TransformPolicy) {
        self.transform_policy = policy;
    }

    /// Set the transform policy using builder style.
    pub fn with_transform_policy(mut self, policy: TransformPolicy) -> Self {
        self.set_transform_policy(policy);
        self
    }

    /// Set whether to only use trusted keys from the KeysManager.
    ///
    /// When true (default), inline keys embedded in the XML's KeyInfo
    /// (KeyValue, X509Certificate, etc.) are ignored. Only pre-configured
    /// keys in the KeysManager are used for verification.
    ///
    /// When false, inline keys are tried first (standard XML-DSig behavior),
    /// which is less secure for SAML but may be needed for interop testing.
    pub fn set_trusted_keys_only(&mut self, trusted: bool) {
        self.trusted_keys_only = trusted;
    }

    /// Set whether to enforce strict reference position checks (XSW protection).
    ///
    /// When true (default), each signed reference target must be the document
    /// root, an ancestor of the `<Signature>`, or a sibling of the `<Signature>`.
    /// This prevents XML Signature Wrapping attacks where an attacker moves
    /// signed content to an unexpected position in the document tree.
    ///
    /// When false, any reference target position is accepted (standard XML-DSig
    /// behavior), which may be needed for non-SAML or interop use cases.
    pub fn set_strict_verification(&mut self, strict: bool) {
        self.strict_verification = strict;
    }

    /// Set the minimum HMAC output length in bits (CVE-2009-0217 protection).
    ///
    /// When a non-zero value is set, HMAC signatures with output length shorter
    /// than this value (in bits) will be rejected. This prevents HMAC truncation
    /// attacks where an attacker reduces the HMAC output to a trivially brute-
    /// forceable size.
    ///
    /// Default: 160 bits. Set to 0 to disable (not recommended).
    pub fn set_hmac_min_out_len(&mut self, bits: usize) {
        self.hmac_min_out_len = bits;
    }

    /// Set whether XML-DSig verification requires local digest coverage for
    /// all references.
    ///
    /// Keep this enabled for SAML. Disable only for profiles that verify
    /// detached content bytes out of band.
    pub fn set_require_reference_digests(&mut self, require: bool) {
        self.require_reference_digests = require;
    }

    /// Set whether raw inline `<KeyValue>` / `<DEREncodedKeyValue>` keys may
    /// satisfy verification when trust anchors are configured.
    ///
    /// Keep this disabled for SAML. It exists as a compatibility escape hatch
    /// for non-SAML interop suites that intentionally combine trust anchors
    /// with raw inline test keys.
    pub fn set_allow_raw_inline_keyinfo_with_trust_anchors(&mut self, allow: bool) {
        self.allow_raw_inline_keyinfo_with_trust_anchors = allow;
    }

    /// Set whether HMAC-based `SignatureMethod` algorithms are rejected.
    ///
    /// Keep this enabled for SAML: IdPs sign with asymmetric keys, so a
    /// legitimate response never uses HMAC. Disable only for non-SAML interop
    /// suites that deliberately exercise symmetric-key signatures. The
    /// configured [`AlgorithmPolicy`] must independently allow HMAC as well.
    pub fn set_reject_hmac_signatures(&mut self, reject: bool) {
        self.reject_hmac_signatures = reject;
    }

    /// Verify a signed SAML message (assertion, response, metadata).
    ///
    /// Per E91: checks for and rejects `<ds:Object>` elements in the signature
    /// if `reject_ds_object` is enabled.
    ///
    /// Policy checks and cryptographic verification share one parsed document.
    /// The original source is retained for backend transform fallbacks; the
    /// document is never mutated between parsing and verification.
    pub fn verify_enveloped(&self, signed_xml: &str) -> Result<VerifyResult, CryptoError> {
        let doc = self.parse_enveloped(signed_xml, SignatureSelection::First)?;
        let ctx = self.dsig_context();
        let result = verify_document_with_source(&ctx, &doc, Some(signed_xml))?;
        Ok(result)
    }

    /// Verify **every** `<Signature>` in a signed SAML message, returning one
    /// [`VerifyResult`] per signature in document order.
    ///
    /// [`verify_enveloped`](Self::verify_enveloped) only reports the *first*
    /// signature. That is insufficient for a document signed in more than one
    /// place — most importantly a SAML Response signed at both the Response and
    /// the Assertion level, where the Response signature comes first in document
    /// order. A caller that must bind a *specific* object (e.g. the consumed
    /// Assertion) to its own signature would otherwise never see the assertion's
    /// signature. This method verifies each signature independently so the caller
    /// can collect the references covered by all of them.
    ///
    /// The same E91 `<ds:Object>` guard as [`verify_enveloped`](Self::verify_enveloped)
    /// applies, and it fails closed if the document cannot be parsed for that
    /// check. Policy checks and the backend share an unmodified document, as in
    /// [`verify_enveloped`](Self::verify_enveloped).
    pub fn verify_all_enveloped(&self, signed_xml: &str) -> Result<Vec<VerifyResult>, CryptoError> {
        let doc = self.parse_enveloped(signed_xml, SignatureSelection::All)?;
        let ctx = self.dsig_context();
        let results = verify_all_document_with_source(&ctx, &doc, Some(signed_xml))?;
        Ok(results)
    }

    /// Parse once and apply the existing guards in their original order.
    ///
    /// Use the metadata policy because these entry points also verify signed
    /// metadata with structural comments/PIs. Strict protocol parsing remains
    /// the responsibility of the protocol deserializer. Preserve the backend
    /// parser and its error type when callers explicitly disable every guard.
    fn parse_enveloped<'a>(
        &self,
        signed_xml: &'a str,
        selection: SignatureSelection,
    ) -> Result<Document<'a>, CryptoError> {
        let check_algorithms =
            !self.algorithm_policy.is_permissive() || self.reject_hmac_signatures;
        let check_transforms = !self.transform_policy.is_permissive();
        let doc = if self.reject_ds_object || check_algorithms || check_transforms {
            crate::xml::parse_secure_metadata(signed_xml).map_err(|error| {
                let check = if self.reject_ds_object {
                    "E91 ds:Object"
                } else if check_algorithms {
                    "algorithm policy"
                } else {
                    "transform policy"
                };
                CryptoError::VerificationFailed(format!(
                    "could not parse XML for {check} check: {error}"
                ))
            })?
        } else {
            uppsala::parse(signed_xml)
                .map_err(|error| bergshamra_core::Error::XmlParse(error.to_string()))?
        };
        if self.reject_ds_object && crate::security::signature::contains_ds_object_document(&doc) {
            return Err(CryptoError::SignatureContainsDsObject);
        }
        validate_enveloped_algorithm_policy(
            &doc,
            &self.algorithm_policy,
            self.reject_hmac_signatures,
            selection,
        )?;
        validate_enveloped_transform_policy(&doc, &self.transform_policy, selection)?;
        Ok(doc)
    }

    /// Build a [`DsigContext`] from this verifier's configured policy. Shared by
    /// the single-signature and all-signatures enveloped verification paths.
    fn dsig_context(&self) -> DsigContext {
        DsigContext::new(self.keys_manager.clone())
            .with_trusted_keys_only(self.trusted_keys_only)
            .with_strict_verification(self.strict_verification)
            .with_skip_time_checks(self.skip_time_checks)
            .with_hmac_min_out_len(self.hmac_min_out_len)
            .with_require_reference_digests(self.require_reference_digests)
            .with_allow_raw_inline_keyinfo_with_trust_anchors(
                self.allow_raw_inline_keyinfo_with_trust_anchors,
            )
    }

    /// Verify HTTP Redirect binding detached signature.
    ///
    /// Verifies the signature over the original URL-encoded query string bytes.
    ///
    /// CRITICAL: The query_string must be the original URL-encoded parameter values,
    /// NOT re-encoded values. Per SAML spec, the signature is computed over the
    /// exact URL-encoded form.
    ///
    /// HMAC algorithms are rejected by default because federation metadata
    /// distributes public verification keys, not shared secrets.
    ///
    /// # Errors
    ///
    /// Returns an error when the algorithm is prohibited or unsupported, no
    /// verification key is available, or signature verification fails.
    pub fn verify_redirect_query(
        &self,
        query_string: &[u8],
        signature: &[u8],
        algorithm_uri: &str,
    ) -> Result<bool, CryptoError> {
        if self.reject_hmac_signatures
            && crate::security::signature::is_hmac_algorithm(algorithm_uri)
        {
            return Err(CryptoError::VerificationFailed(
                "HMAC-based SignatureMethod is not allowed for SAML signatures".to_string(),
            ));
        }
        if !self
            .algorithm_policy
            .allows_signature_algorithm(algorithm_uri)
        {
            return Err(CryptoError::DisallowedSignatureAlgorithm(
                algorithm_uri.to_string(),
            ));
        }
        let sig_alg = bergshamra_crypto::sign::from_uri(algorithm_uri)
            .map_err(CryptoError::BergshamraError)?;
        let mut compatible = false;
        for key in self
            .keys_manager
            .keys()
            .filter(|key| matches!(key.usage, KeyUsage::Verify | KeyUsage::Any))
        {
            if !bergshamra_crypto::sign::key_algorithm_matches_signature_uri(
                algorithm_uri,
                key.data.algorithm(),
            ) {
                continue;
            }
            compatible = true;
            // An unusable or invalid rollover candidate must not hide a later trusted key.
            if let Ok(Some(signing_key)) = key.to_signing_key() {
                if matches!(
                    sig_alg.verify(&signing_key, query_string, signature),
                    Ok(true)
                ) {
                    return Ok(true);
                }
            }
        }
        if !compatible {
            return Err(CryptoError::KeyNotFound(
                "No compatible trusted verification key found".into(),
            ));
        }
        Ok(false)
    }

    /// Get a reference to the underlying keys manager.
    pub fn keys_manager(&self) -> &KeysManager {
        &self.keys_manager
    }

    /// Get the active signature and Reference-digest algorithm policy.
    pub fn algorithm_policy(&self) -> &AlgorithmPolicy {
        &self.algorithm_policy
    }

    /// The configured transform policy.
    pub fn transform_policy(&self) -> &TransformPolicy {
        &self.transform_policy
    }
}

#[cfg(test)]
#[path = "verifier_document_tests.rs"]
mod document_tests;

#[cfg(test)]
#[path = "transform_policy_tests.rs"]
mod transform_policy_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_context_profile_rejects_nonempty_malformed_duplicate_and_unknown_parameters() {
        let uri = crate::crypto::SignatureMethod::MlDsa44.uri();
        let empty = r#"<pq:MLDSAContextString xmlns:pq="http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#"/>"#;
        for (parameters, accepted) in [
            (String::new(), true),
            (empty.to_string(), true),
            (empty.replace("/>", ">AA==</pq:MLDSAContextString>"), false),
            (empty.replace("/>", ">!</pq:MLDSAContextString>"), false),
            (format!("{empty}{empty}"), false),
            (
                empty.replace("MLDSAContextString", "SLHDSAContextString"),
                false,
            ),
            (
                empty.replace(
                    "http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#",
                    "urn:unknown",
                ),
                false,
            ),
            (
                empty.replace("/>", "><nested/></pq:MLDSAContextString>"),
                false,
            ),
            (empty.replace("/>", " Unsupported=\"true\"/>"), false),
            ("unexpected-text".into(), false),
        ] {
            let xml =
                format!(r#"<SignatureMethod Algorithm="{uri}">{parameters}</SignatureMethod>"#);
            let doc = uppsala::parse(&xml).unwrap();
            assert_eq!(
                validate_pq_parameters(&doc, doc.document_element().unwrap(), uri).is_ok(),
                accepted,
                "{parameters}"
            );
        }
    }

    #[test]
    fn pq_method_rejects_context_attributes() {
        let uri = crate::crypto::SignatureMethod::MlDsa44.uri();
        let xml = format!(r#"<SignatureMethod Algorithm="{uri}" Context="AA=="/>"#);
        let doc = uppsala::parse(&xml).unwrap();
        assert!(validate_pq_parameters(&doc, doc.document_element().unwrap(), uri).is_err());
    }

    // Keep the policy tests expressed in XML while the runtime helper borrows
    // the verifier's already-parsed document.
    fn validate_enveloped_algorithm_policy(
        xml: &str,
        policy: &AlgorithmPolicy,
        reject_hmac: bool,
        selection: SignatureSelection,
    ) -> Result<(), CryptoError> {
        let doc = crate::xml::parse_secure_metadata(xml).map_err(|error| {
            CryptoError::VerificationFailed(format!(
                "could not parse XML for algorithm policy check: {error}"
            ))
        })?;
        super::validate_enveloped_algorithm_policy(&doc, policy, reject_hmac, selection)
    }

    const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
    const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
    const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

    fn signature(signature_algorithm: &str, digest_algorithm: &str) -> String {
        format!(
            r#"<ds:Signature xmlns:ds="{XMLDSIG_NS}">
<ds:SignedInfo>
<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
<ds:SignatureMethod Algorithm="{signature_algorithm}"/>
<ds:Reference URI="">
<ds:DigestMethod Algorithm="{digest_algorithm}"/>
<ds:DigestValue>AA==</ds:DigestValue>
</ds:Reference>
</ds:SignedInfo>
<ds:SignatureValue>AA==</ds:SignatureValue>
</ds:Signature>"#
        )
    }

    fn validate(xml: &str, policy: &AlgorithmPolicy) -> Result<(), CryptoError> {
        validate_enveloped_algorithm_policy(xml, policy, true, SignatureSelection::All)
    }

    #[test]
    fn default_policy_accepts_sha2_and_rejects_sha1() {
        let policy = AlgorithmPolicy::default();
        validate(&signature(RSA_SHA256, SHA256), &policy).expect("SHA-256 is allowed");

        let signature_error =
            validate(&signature(RSA_SHA1, SHA256), &policy).expect_err("RSA-SHA1 must be rejected");
        assert!(
            matches!(&signature_error, CryptoError::DisallowedSignatureAlgorithm(uri) if uri == RSA_SHA1),
            "unexpected error: {signature_error}"
        );
        let digest_error =
            validate(&signature(RSA_SHA256, SHA1), &policy).expect_err("SHA-1 must be rejected");
        assert!(
            matches!(&digest_error, CryptoError::DisallowedDigestAlgorithm(uri) if uri == SHA1),
            "unexpected error: {digest_error}"
        );
    }

    #[test]
    fn custom_and_permissive_policies_support_explicit_legacy_interop() {
        let custom = AlgorithmPolicy::allow_only([RSA_SHA1], [SHA1]);
        validate_enveloped_algorithm_policy(
            &signature(RSA_SHA1, SHA1),
            &custom,
            false,
            SignatureSelection::All,
        )
        .expect("an explicitly allowlisted legacy pair is accepted");

        validate_enveloped_algorithm_policy(
            &signature(RSA_SHA1, SHA1),
            &AlgorithmPolicy::permissive(),
            false,
            SignatureSelection::All,
        )
        .expect("permissive policy preserves backend compatibility");
    }

    #[test]
    fn empty_allowlists_deny_all_algorithms() {
        let policy = AlgorithmPolicy::allow_only(Vec::<String>::new(), Vec::<String>::new());
        let error = validate(&signature(RSA_SHA256, SHA256), &policy)
            .expect_err("an empty allowlist must deny all signatures");
        assert!(
            matches!(&error, CryptoError::DisallowedSignatureAlgorithm(_)),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn single_and_all_verification_inspect_the_same_signatures_as_backend() {
        let xml = format!(
            "<root>{}{}</root>",
            signature(RSA_SHA256, SHA256),
            signature(RSA_SHA1, SHA1)
        );
        validate_enveloped_algorithm_policy(
            &xml,
            &AlgorithmPolicy::default(),
            true,
            SignatureSelection::First,
        )
        .expect("single verification only selects the first signature");
        assert!(matches!(
            validate_enveloped_algorithm_policy(
                &xml,
                &AlgorithmPolicy::default(),
                true,
                SignatureSelection::All,
            ),
            Err(CryptoError::DisallowedSignatureAlgorithm(uri)) if uri == RSA_SHA1
        ));
    }

    #[test]
    fn policy_is_namespace_aware_and_ignores_non_reference_digests() {
        let prefixed = signature(RSA_SHA256, SHA256)
            .replace("ds:", "sig:")
            .replace("xmlns:ds", "xmlns:sig");
        validate(&prefixed, &AlgorithmPolicy::default())
            .expect("the XMLDSig prefix is not security-significant");

        let xml = format!(
            r#"<root xmlns:ds="{XMLDSIG_NS}" xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">
<xenc:EncryptedKey><xenc:EncryptionMethod><ds:DigestMethod Algorithm="{SHA1}"/></xenc:EncryptionMethod></xenc:EncryptedKey>
{}
</root>"#,
            signature(RSA_SHA256, SHA256)
        );
        validate(&xml, &AlgorithmPolicy::default())
            .expect("an XML Encryption OAEP digest is not a Signature Reference digest");
    }

    #[test]
    fn malformed_algorithm_structure_fails_closed() {
        let missing_algorithm =
            signature(RSA_SHA256, SHA256).replace(&format!("Algorithm=\"{SHA256}\""), "");
        let error = validate(&missing_algorithm, &AlgorithmPolicy::default())
            .expect_err("missing Algorithm must fail closed");
        assert!(
            matches!(&error, CryptoError::VerificationFailed(reason) if reason.contains("missing its Algorithm")),
            "unexpected error: {error}"
        );

        let duplicate = signature(RSA_SHA256, SHA256).replace(
            &format!("<ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/>"),
            &format!(
                "<ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/><ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/>"
            ),
        );
        assert!(matches!(
            validate(&duplicate, &AlgorithmPolicy::default()),
            Err(CryptoError::VerificationFailed(reason)) if reason.contains("found multiple")
        ));
    }

    /// Verifies that HMAC Redirect signatures fail before verification-key lookup.
    #[test]
    fn redirect_verification_rejects_hmac_before_key_lookup() {
        let verifier = SamlVerifier::new(KeysManager::new());
        let err = verifier
            .verify_redirect_query(
                b"SAMLRequest=x&SigAlg=hmac",
                b"signature",
                "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
            )
            .expect_err("SAML redirect HMAC must be rejected by policy");
        assert!(err.to_string().contains("HMAC-based SignatureMethod"));
    }

    /// Reproduces issue #24: a backend-supported SHA-1 signature method must
    /// be rejected by the SAML policy before verification-key lookup.
    #[test]
    fn redirect_verification_rejects_sha1_before_key_lookup() {
        let verifier = SamlVerifier::new(KeysManager::new());
        let err = verifier
            .verify_redirect_query(
                b"SAMLRequest=x&SigAlg=rsa-sha1",
                b"signature",
                "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            )
            .expect_err("SAML redirect RSA-SHA1 must be rejected by policy");
        assert!(
            err.to_string()
                .contains("not allowed by SAML algorithm policy"),
            "unexpected error: {err}"
        );
    }
}
