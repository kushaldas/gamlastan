// gamlastan crypto verifier - SAML signature verification wrapping bergshamra::dsig.

use bergshamra_c14n::stream::inspect_enveloped_signature;
use bergshamra_dsig::{
    verify::{
        verify as verify_streaming, verify_all_document, verify_all_document_with_source,
        verify_document, verify_document_with_source,
    },
    DsigContext, VerifyResult,
};
use bergshamra_keys::{KeyUsage, KeysManager};

use crate::crypto::config::AlgorithmPolicy;
use crate::crypto::error::CryptoError;
use crate::crypto::transform_policy::TransformPolicy;
use crate::xml::uppsala::{Document, NodeId, NodeKindTag};

/// Minimum HMAC output length in bits enforced by default (CVE-2009-0217).
const DEFAULT_HMAC_MIN_OUT_LEN_BITS: usize = 160;
/// XML Digital Signature namespace URI (`http://www.w3.org/2000/09/xmldsig#`).
const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// Default ID attribute names recognized by `bergshamra-dsig` during streaming
/// enveloped-signature inspection.
const STREAM_ID_ATTRS: &[&str] = &["Id", "ID", "id", "AssertionID"];
/// Maximum root namespace declarations copied onto the synthetic wrapper when
/// validating a root-level `<ds:Signature>` fragment in streaming mode. Beyond
/// this bound we fall back to the full DOM path to avoid wide-tag wrapper cost.
const MAX_STREAM_WRAPPER_NS: usize = 64;

/// Controls whether policy checks inspect only the first `<ds:Signature>` in
/// document order (`verify_enveloped`) or every `<ds:Signature>` (`verify_all_enveloped`).
#[derive(Clone, Copy)]
enum SignatureSelection {
    First,
    All,
}

/// Single-pass zero-allocation pre-screener for the streaming enveloped
/// signing and verification fast paths.
///
/// Why this exists: `bergshamra_c14n::stream::try_stream_canonicalize` uses an
/// uncapped element tag stack, whereas `uppsala::parse` / `parse_secure_metadata`
/// enforce `uppsala::parser::DEFAULT_MAX_DEPTH` (128). Scanning `bytes` in one
/// linear pass before invoking streaming C14N:
/// 1. Enforces the exact same `depth >= max_depth` element-nesting cap as
///    `uppsala`, returning `false` so callers fall back to the DOM parser (which
///    rejects with its standard depth-exceeded error).
/// 2. When `forbid_misc` is `true` (streaming verification), rejects any `<!`
///    (comments, CDATA, DTD/ENTITY) or `<?` (PIs) so `forbid_cdata`,
///    `forbid_dtd`, and `reject_split_metadata_text` hold vacuously.
/// 3. When `check_ds_object` is `true` (E91), returns `false` on any element
///    whose local name is `Object` so the full namespace-aware DOM E91 check
///    runs.
/// 4. Fuses all checks into a single memory pass over large federation feeds
///    (such as 95 MB eduGAIN) instead of scanning the payload multiple times.
pub(crate) fn prescreen_streaming_xml(
    bytes: &[u8],
    initial_depth: usize,
    expected_end_depth: usize,
    max_depth: usize,
    forbid_misc: bool,
    check_ds_object: bool,
) -> bool {
    let mut depth = initial_depth;
    let mut i = 0;
    let len = bytes.len();

    while i < len {
        let Some(rel) = bytes[i..].iter().position(|&b| b == b'<') else {
            break;
        };
        let pos = i + rel;
        let Some(&next) = bytes.get(pos + 1) else {
            return false;
        };

        match next {
            b'!' => {
                if forbid_misc {
                    return false;
                }
                // In signing mode comments are valid in streaming C14N, while
                // DOCTYPE/CDATA/ENTITY declarations must fall back to DOM.
                if bytes[pos..].starts_with(b"<!--") {
                    let mut j = pos + 4;
                    let mut closed = false;
                    while j + 2 < len {
                        if bytes[j] == b'-' && bytes[j + 1] == b'-' && bytes[j + 2] == b'>' {
                            i = j + 3;
                            closed = true;
                            break;
                        }
                        j += 1;
                    }
                    if !closed {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            b'?' => {
                if forbid_misc {
                    return false;
                }
                let mut j = pos + 2;
                let mut closed = false;
                while j + 1 < len {
                    if bytes[j] == b'?' && bytes[j + 1] == b'>' {
                        i = j + 2;
                        closed = true;
                        break;
                    }
                    j += 1;
                }
                if !closed {
                    return false;
                }
            }
            b'/' => {
                // Closing tag `</name>`: scan for `>` or stray `<` using a
                // slice `position` call so LLVM can auto-vectorize the scan.
                let Some(rel_end) = bytes[pos + 2..]
                    .iter()
                    .position(|&b| b == b'>' || b == b'<')
                else {
                    return false;
                };
                let end = pos + 2 + rel_end;
                if bytes[end] == b'<' || depth == 0 {
                    return false;
                }
                depth -= 1;
                i = end + 1;
            }
            _ => {
                // Start tag or self-closing tag `<name ...>` / `<name .../>`.
                // Match `uppsala`'s `self.open.len() >= max_depth` check before
                // handling self-closing so a 129th self-closing tag is rejected
                // identically to `uppsala::parse`.
                if depth >= max_depth {
                    return false;
                }

                let mut j = pos + 1;
                if check_ds_object {
                    let name_start = j;
                    while j < len
                        && !matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>' | b'<')
                    {
                        j += 1;
                    }
                    let qname = &bytes[name_start..j];
                    let local = match qname.iter().rposition(|&b| b == b':') {
                        Some(colon) => &qname[colon + 1..],
                        None => qname,
                    };
                    if local == b"Object" {
                        return false;
                    }
                }

                // Advance to the matching `>` using vectorized slice scans:
                // jump across quoted attribute spans with `position(|b| b == q)`
                // so a `>` or `/>` inside an attribute cannot corrupt depth and
                // multi-megabyte feeds avoid byte-by-byte branching.
                let mut span_start = j;
                let self_closing;
                loop {
                    let Some(rel_tok) = bytes[j..]
                        .iter()
                        .position(|&b| b == b'>' || b == b'"' || b == b'\'' || b == b'<')
                    else {
                        return false;
                    };
                    let tok_pos = j + rel_tok;
                    match bytes[tok_pos] {
                        b'>' => {
                            // Only a `/` inside the current unquoted span
                            // immediately before `>` marks a self-closing tag;
                            // if `tok_pos == span_start` the previous byte was
                            // a closing quote.
                            self_closing = tok_pos > span_start && bytes[tok_pos - 1] == b'/';
                            i = tok_pos + 1;
                            break;
                        }
                        b'"' | b'\'' => {
                            let quote = bytes[tok_pos];
                            let Some(rel_close) =
                                bytes[tok_pos + 1..].iter().position(|&b| b == quote)
                            else {
                                return false;
                            };
                            j = tok_pos + 1 + rel_close + 1;
                            span_start = j;
                        }
                        _ => return false,
                    }
                }
                if !self_closing {
                    depth += 1;
                }
            }
        }
    }

    depth == expected_end_depth
}

/// Zero-materialization check for whether `node` is `<ds:{local_name}>`.
///
/// Uses `doc.element_qname_parts` rather than `doc.element` so verification
/// guards never materialize `uppsala`'s lazy `view_cache` (`NodeData` +
/// `Vec<Attribute>`).
#[inline]
fn is_dsig_element(doc: &Document<'_>, node: NodeId, local_name: &str) -> bool {
    doc.element_qname_parts(node)
        .is_some_and(|(ns, _, local)| local == local_name && ns == Some(XMLDSIG_NS))
}

/// Return the sole direct `<ds:{local_name}>` child of `parent`, failing closed
/// if zero or multiple children match (preventing ambiguous/smuggled policy
/// nodes from bypassing pre-crypto checks).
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

/// Read the required `Algorithm` attribute from a DSig element without
/// materializing `uppsala`'s view cache.
#[inline]
fn algorithm_attribute<'a>(
    doc: &'a Document<'a>,
    node: NodeId,
    element_name: &str,
) -> Result<&'a str, CryptoError> {
    doc.get_attribute(node, "Algorithm").ok_or_else(|| {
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
    let mut attr_count = 0usize;
    let mut bad_attr = false;
    doc.for_each_attribute(method, |ns, local, _| {
        attr_count += 1;
        if local != "Algorithm" || ns.is_some() {
            bad_attr = true;
        }
    });
    if attr_count != 1 || bad_attr {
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
        if let Some((ns, _, local)) = doc.element_qname_parts(child) {
            if seen
                || local != expected
                || ns != Some(bergshamra_core::ns::XMLSEC_PQ)
                || doc.has_attributes(child)
                || doc
                    .children_iter(child)
                    .any(|n| doc.node_kind_tag_of(n) == Some(NodeKindTag::Element))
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

/// Collect selected `{XMLDSig}Signature` nodes in document order without
/// allocating a full descendant vector or populating `uppsala`'s view cache.
fn find_selected_signatures(doc: &Document<'_>, selection: SignatureSelection) -> Vec<NodeId> {
    let Some(root) = doc.document_element() else {
        return Vec::new();
    };
    if doc.is_compact() && doc.resolve_namespace_id(XMLDSIG_NS).is_none() {
        return Vec::new();
    }
    let limit = match selection {
        SignatureSelection::First => 1,
        SignatureSelection::All => usize::MAX,
    };
    let mut signatures = Vec::new();
    doc.scan_descendants_matching(
        root,
        2,
        Some(XMLDSIG_NS),
        "Signature",
        limit,
        &mut signatures,
    );
    signatures
}

#[cfg(test)]
fn validate_enveloped_algorithm_policy(
    doc: &Document<'_>,
    policy: &AlgorithmPolicy,
    reject_hmac_signatures: bool,
    selection: SignatureSelection,
) -> Result<(), CryptoError> {
    for signature in find_selected_signatures(doc, selection) {
        validate_signature_algorithms(doc, signature, policy, reject_hmac_signatures)?;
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
        let uri = doc.get_attribute(reference, "URI").unwrap_or("");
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
                doc.element_qname_parts(*child)
                    .is_some_and(|(_, _, local)| local == "Transform")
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
                    .element_qname_parts(transform)
                    .and_then(|(ns, _, _)| ns)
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
        doc.element_qname_parts(*child)
            .is_some_and(|(_, _, local)| local == "KeyInfo")
    }) {
        for child in doc.children_iter(key_info) {
            let Some((_, _, local)) = doc.element_qname_parts(child) else {
                continue;
            };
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
#[cfg(test)]
fn validate_enveloped_transform_policy(
    doc: &Document<'_>,
    policy: &TransformPolicy,
    selection: SignatureSelection,
) -> Result<(), CryptoError> {
    if policy.is_permissive() {
        return Ok(());
    }

    for signature in find_selected_signatures(doc, selection) {
        validate_signature_transforms(doc, signature, policy)?;
        validate_signature_key_info(doc, signature, policy)?;
    }

    Ok(())
}

/// Wrap an extracted `<ds:Signature>` fragment with the root element's
/// namespace declarations so it can be parsed standalone under
/// `parse_secure_metadata` without building a DOM for the rest of the document.
fn wrap_signature_fragment(sig_xml: &str, root_ns_decls: &[(String, String)]) -> String {
    use bergshamra_c14n::escape::escape_attr;
    let mut wrapped = String::with_capacity(sig_xml.len() + root_ns_decls.len() * 48 + 32);
    wrapped.push_str("<_gwrap");
    for (prefix, uri) in root_ns_decls {
        if prefix.is_empty() {
            wrapped.push_str(" xmlns=\"");
        } else {
            wrapped.push_str(" xmlns:");
            wrapped.push_str(prefix);
            wrapped.push_str("=\"");
        }
        wrapped.push_str(&escape_attr(uri));
        wrapped.push('"');
    }
    wrapped.push('>');
    wrapped.push_str(sig_xml);
    wrapped.push_str("</_gwrap>");
    wrapped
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
pub struct SamlVerifier {
    /// Reusable XML-DSig context holding the trusted keys and backend flags.
    /// Storing `DsigContext` directly avoids cloning `KeysManager` (all parsed
    /// public keys and X.509 DER chains) on every verification call.
    dsig_ctx: DsigContext,
    /// Signature and reference-digest algorithms accepted before crypto dispatch.
    algorithm_policy: AlgorithmPolicy,
    /// Reference transforms and URIs accepted before the signature is processed.
    transform_policy: TransformPolicy,
    /// Per E91: reject signatures containing ds:Object elements.
    reject_ds_object: bool,
    /// Reject HMAC-based `SignatureMethod` algorithms outright. Default: true.
    /// SAML IdPs sign with asymmetric keys, so a legitimate response is never
    /// HMAC-signed; rejecting HMAC closes a symmetric key-confusion class as
    /// defence in depth on top of `trusted_keys_only`.
    reject_hmac_signatures: bool,
}

impl Clone for SamlVerifier {
    fn clone(&self) -> Self {
        let dsig_ctx = DsigContext::new(self.dsig_ctx.keys_manager.clone())
            .with_trusted_keys_only(self.dsig_ctx.trusted_keys_only)
            .with_strict_verification(self.dsig_ctx.strict_verification)
            .with_skip_time_checks(self.dsig_ctx.skip_time_checks)
            .with_hmac_min_out_len(self.dsig_ctx.hmac_min_out_len)
            .with_require_reference_digests(self.dsig_ctx.require_reference_digests)
            .with_allow_raw_inline_keyinfo_with_trust_anchors(
                self.dsig_ctx.allow_raw_inline_keyinfo_with_trust_anchors,
            );
        Self {
            dsig_ctx,
            algorithm_policy: self.algorithm_policy.clone(),
            transform_policy: self.transform_policy.clone(),
            reject_ds_object: self.reject_ds_object,
            reject_hmac_signatures: self.reject_hmac_signatures,
        }
    }
}

impl SamlVerifier {
    /// Create a new SAML verifier with the given key manager.
    /// By default, ds:Object elements in signatures are rejected (per E91),
    /// and only pre-configured trusted keys are used for verification.
    pub fn new(keys_manager: KeysManager) -> Self {
        Self::with_ds_object_rejection(keys_manager, true)
    }

    /// Create a new SAML verifier with explicit ds:Object rejection setting.
    pub fn with_ds_object_rejection(keys_manager: KeysManager, reject_ds_object: bool) -> Self {
        let dsig_ctx = DsigContext::new(keys_manager)
            .with_trusted_keys_only(true)
            .with_strict_verification(true)
            .with_skip_time_checks(false)
            .with_hmac_min_out_len(DEFAULT_HMAC_MIN_OUT_LEN_BITS)
            .with_require_reference_digests(true)
            .with_allow_raw_inline_keyinfo_with_trust_anchors(false);
        Self {
            dsig_ctx,
            algorithm_policy: AlgorithmPolicy::default(),
            transform_policy: TransformPolicy::default(),
            reject_ds_object,
            reject_hmac_signatures: true,
        }
    }

    /// Set whether to skip X.509 time checks (NotBefore/NotAfter).
    pub fn set_skip_time_checks(&mut self, skip: bool) {
        self.dsig_ctx.skip_time_checks = skip;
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
        self.dsig_ctx.trusted_keys_only = trusted;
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
        self.dsig_ctx.strict_verification = strict;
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
        self.dsig_ctx.hmac_min_out_len = bits;
    }

    /// Set whether XML-DSig verification requires local digest coverage for
    /// all references.
    ///
    /// Keep this enabled for SAML. Disable only for profiles that verify
    /// detached content bytes out of band.
    pub fn set_require_reference_digests(&mut self, require: bool) {
        self.dsig_ctx.require_reference_digests = require;
    }

    /// Set whether raw inline `<KeyValue>` / `<DEREncodedKeyValue>` keys may
    /// satisfy verification when trust anchors are configured.
    ///
    /// Keep this disabled for SAML. It exists as a compatibility escape hatch
    /// for non-SAML interop suites that intentionally combine trust anchors
    /// with raw inline test keys.
    pub fn set_allow_raw_inline_keyinfo_with_trust_anchors(&mut self, allow: bool) {
        self.dsig_ctx.allow_raw_inline_keyinfo_with_trust_anchors = allow;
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
    /// Root-level enveloped signatures (such as SAML metadata aggregates like
    /// eduGAIN) use `bergshamra`'s zero-DOM streaming C14N + pipelined digest
    /// path after validating all SAML guards on the `<ds:Signature>` fragment
    /// and pre-screening the payload bytes for forbidden constructs. All other
    /// shapes share a single compact-arena parsed document between guards and
    /// cryptographic verification.
    pub fn verify_enveloped(&self, signed_xml: &str) -> Result<VerifyResult, CryptoError> {
        if let Some(result) = self.try_verify_enveloped_streaming(signed_xml)? {
            return Ok(result);
        }
        let doc = self.parse_enveloped(signed_xml, SignatureSelection::First)?;
        let result = verify_document_with_source(&self.dsig_ctx, &doc, Some(signed_xml))?;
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
        let results = verify_all_document_with_source(&self.dsig_ctx, &doc, Some(signed_xml))?;
        Ok(results)
    }

    /// Verify the first `<Signature>` in an already-parsed [`Document`],
    /// avoiding a second XML parse for callers that already parsed the message
    /// (for example with [`parse_secure`](crate::xml::parse_secure) or
    /// [`parse_secure_metadata`](crate::xml::parse_secure_metadata)).
    ///
    /// Applies the same CDATA, split-text, E91 `<ds:Object>`, algorithm-policy,
    /// and transform-policy guards directly on `doc` before invoking the DSig
    /// backend.
    pub fn verify_enveloped_document(
        &self,
        doc: &Document<'_>,
    ) -> Result<VerifyResult, CryptoError> {
        self.validate_document_guards(doc, SignatureSelection::First)?;
        let result = verify_document(&self.dsig_ctx, doc)?;
        Ok(result)
    }

    /// Verify **every** `<Signature>` in an already-parsed [`Document`],
    /// returning one [`VerifyResult`] per signature in document order without
    /// reparsing the XML.
    ///
    /// Applies the same CDATA, split-text, E91 `<ds:Object>`, algorithm-policy,
    /// and transform-policy guards directly on `doc` before invoking the DSig
    /// backend.
    pub fn verify_all_enveloped_document(
        &self,
        doc: &Document<'_>,
    ) -> Result<Vec<VerifyResult>, CryptoError> {
        self.validate_document_guards(doc, SignatureSelection::All)?;
        let results = verify_all_document(&self.dsig_ctx, doc)?;
        Ok(results)
    }

    /// Zero-DOM streaming verification fast path for root-level enveloped
    /// signatures (SAML metadata feeds and single-entity MDQ responses).
    ///
    /// Returns `Ok(None)` whenever the document shape, raw-byte pre-screen, or
    /// wrapper bounds cannot prove exact parity with the full DOM path, so
    /// [`verify_enveloped`](Self::verify_enveloped) transparently falls back to
    /// [`parse_enveloped`](Self::parse_enveloped).
    fn try_verify_enveloped_streaming(
        &self,
        signed_xml: &str,
    ) -> Result<Option<VerifyResult>, CryptoError> {
        let Some(sig_info) = inspect_enveloped_signature(signed_xml, STREAM_ID_ATTRS) else {
            return Ok(None);
        };
        if sig_info.root_ns_decls.len() > MAX_STREAM_WRAPPER_NS {
            return Ok(None);
        }

        // Pre-screen bytes outside the signature fragment so we never bypass
        // DTD/CDATA/split-text/E91 or nesting-depth (DEFAULT_MAX_DEPTH = 128)
        // checks when skipping full-DOM parsing:
        // - `head` (prolog + root start tag): must not carry DTD/ENTITY/CDATA.
        // - `tail` (entire payload after `</ds:Signature>`): single-pass scan
        //   enforcing `DEFAULT_MAX_DEPTH`, forbidding `<!` / `<?` (guaranteeing
        //   `forbid_cdata` and `reject_split_metadata_text` hold vacuously),
        //   and flagging any `<Object` / `<prefix:Object` tag when E91 is on.
        let head = &signed_xml[..sig_info.sig_range.start];
        let sig_xml = &signed_xml[sig_info.sig_range.clone()];
        let tail = &signed_xml[sig_info.sig_range.end..];
        let max_depth = uppsala::parser::DEFAULT_MAX_DEPTH as usize;
        if head.contains("<!DOCTYPE")
            || head.contains("<!ENTITY")
            || head.contains("<![CDATA[")
            || !prescreen_streaming_xml(
                tail.as_bytes(),
                1,
                0,
                max_depth,
                true,
                self.reject_ds_object,
            )
        {
            return Ok(None);
        }

        let check_algorithms =
            !self.algorithm_policy.is_permissive() || self.reject_hmac_signatures;
        let check_transforms = !self.transform_policy.is_permissive();

        // Parse only the small `<ds:Signature>` fragment wrapped with root
        // namespace declarations and enforce every SAML policy guard on it.
        // Note: `parse_secure_metadata(&wrapped)` also enforces `DEFAULT_MAX_DEPTH`
        // inside `<ds:Signature>` at the exact same root depth (1). When all
        // guards are explicitly disabled, still pre-screen `sig_xml` for depth.
        if self.reject_ds_object || check_algorithms || check_transforms {
            let wrapped = wrap_signature_fragment(sig_xml, &sig_info.root_ns_decls);
            let Ok(sig_doc) = crate::xml::parse_secure_metadata(&wrapped) else {
                return Ok(None);
            };
            let Some(wrap_root) = sig_doc.document_element() else {
                return Ok(None);
            };
            let Some(sig_node) = sig_doc
                .children_iter(wrap_root)
                .find(|&c| is_dsig_element(&sig_doc, c, "Signature"))
            else {
                return Ok(None);
            };

            if self.reject_ds_object
                && crate::security::signature::contains_ds_object_document(&sig_doc)
            {
                return Err(CryptoError::SignatureContainsDsObject);
            }
            if check_algorithms {
                validate_signature_algorithms(
                    &sig_doc,
                    sig_node,
                    &self.algorithm_policy,
                    self.reject_hmac_signatures,
                )?;
            }
            if check_transforms {
                validate_signature_transforms(&sig_doc, sig_node, &self.transform_policy)?;
                validate_signature_key_info(&sig_doc, sig_node, &self.transform_policy)?;
            }
        } else if !prescreen_streaming_xml(sig_xml.as_bytes(), 1, 1, max_depth, false, false) {
            return Ok(None);
        }

        match verify_streaming(&self.dsig_ctx, signed_xml) {
            Ok(result) => Ok(Some(result)),
            // Preserve exact guard parse-error wrapping on malformed XML when
            // any SAML guard is enabled.
            Err(bergshamra_core::Error::XmlParse(_))
                if self.reject_ds_object || check_algorithms || check_transforms =>
            {
                Ok(None)
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Run all configured SAML verification guards directly on a parsed
    /// document without materializing `uppsala`'s view cache.
    fn validate_document_guards(
        &self,
        doc: &Document<'_>,
        selection: SignatureSelection,
    ) -> Result<(), CryptoError> {
        let check_algorithms =
            !self.algorithm_policy.is_permissive() || self.reject_hmac_signatures;
        let check_transforms = !self.transform_policy.is_permissive();

        // Guard against callers passing a raw `uppsala::parse` document carrying
        // a DOCTYPE, CDATA, or split text when any SAML guard is enabled.
        // Why check `doc.doctype`: `verify_enveloped` / `verify_all_enveloped`
        // parse via `parse_secure_metadata` (which rejects `<!DOCTYPE>` at parse
        // time), whereas callers of the document API may pass a `Document` from
        // `uppsala::parse`. Adding a harmless DOCTYPE does not alter canonical
        // signed bytes, so without this guard the document API would accept a
        // DTD-bearing document that the string API rejects.
        if self.reject_ds_object || check_algorithms || check_transforms {
            if doc.doctype.is_some() {
                return Err(CryptoError::VerificationFailed(
                    "document contained a forbidden DOCTYPE declaration".to_string(),
                ));
            }
            if doc.has_any_misc_kind(false, false, true) {
                return Err(CryptoError::VerificationFailed(
                    "document contained illegal CDATA sections".to_string(),
                ));
            }
            crate::xml::deserialize::check_split_metadata_text(doc).map_err(|error| {
                CryptoError::VerificationFailed(format!("invalid metadata XML: {error}"))
            })?;
        }

        if self.reject_ds_object && crate::security::signature::contains_ds_object_document(doc) {
            return Err(CryptoError::SignatureContainsDsObject);
        }

        if check_algorithms || check_transforms {
            let signatures = find_selected_signatures(doc, selection);
            if check_algorithms {
                for &signature in &signatures {
                    validate_signature_algorithms(
                        doc,
                        signature,
                        &self.algorithm_policy,
                        self.reject_hmac_signatures,
                    )?;
                }
            }
            if check_transforms {
                for &signature in &signatures {
                    validate_signature_transforms(doc, signature, &self.transform_policy)?;
                    validate_signature_key_info(doc, signature, &self.transform_policy)?;
                }
            }
        }
        Ok(())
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
        if check_algorithms || check_transforms {
            let signatures = find_selected_signatures(&doc, selection);
            if check_algorithms {
                for &signature in &signatures {
                    validate_signature_algorithms(
                        &doc,
                        signature,
                        &self.algorithm_policy,
                        self.reject_hmac_signatures,
                    )?;
                }
            }
            if check_transforms {
                for &signature in &signatures {
                    validate_signature_transforms(&doc, signature, &self.transform_policy)?;
                    validate_signature_key_info(&doc, signature, &self.transform_policy)?;
                }
            }
        }
        Ok(doc)
    }

    #[cfg(test)]
    fn dsig_context(&self) -> &DsigContext {
        &self.dsig_ctx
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
            .dsig_ctx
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
        &self.dsig_ctx.keys_manager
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

    /// Verify parity between the zero-DOM streaming `verify_enveloped` path and
    /// the pre-parsed `verify_enveloped_document` / `verify_all_enveloped_document`
    /// paths on root-level signed metadata.
    ///
    /// Why each sub-case is checked here:
    /// - Valid root-level signature: proves streaming C14N + pipelined digest
    ///   agrees with DOM verification.
    /// - Tampered entityID: proves digest mismatch is caught on both paths.
    /// - `<ds:Object>` inside `<ds:Signature>`: proves the streaming fragment
    ///   validator enforces E91 before crypto dispatch.
    /// - CDATA in the payload tail: proves the raw-byte pre-screen triggers DOM
    ///   fallback and fails closed rather than bypassing `forbid_cdata`.
    /// - Comment splitting element text in the payload tail: proves the raw-byte
    ///   pre-screen triggers DOM fallback so `reject_split_metadata_text` catches
    ///   CVE-2017-11427-class text truncation.
    #[test]
    fn streaming_and_document_verify_maintain_security_parity() {
        let key_pem = include_bytes!("../../tests/fixtures/enc-key.pem");
        let cert_pem = include_bytes!("../../tests/fixtures/enc-cert.pem");
        let mut sign_km = KeysManager::new();
        let mut key = bergshamra_keys::loader::load_pem_auto(key_pem, None).unwrap();
        let cert = bergshamra_keys::loader::load_x509_cert_pem(cert_pem).unwrap();
        key.x509_chain = cert.x509_chain.clone();
        sign_km.add_key(key);
        let signer = crate::crypto::SamlSigner::new(sign_km);

        let mut verify_km = KeysManager::new();
        verify_km.add_key(cert);
        let verifier = SamlVerifier::new(verify_km);

        let template = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_meta1" entityID="https://idp.example.org/entity"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_meta1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"##;

        // Streaming signing + streaming verify + pre-parsed document verify.
        let signed = signer.sign_enveloped(template).unwrap();
        assert!(verifier.verify_enveloped(&signed).unwrap().is_valid());
        let doc = crate::xml::parse_secure_metadata(&signed).unwrap();
        assert!(verifier.verify_enveloped_document(&doc).unwrap().is_valid());
        let all = verifier.verify_all_enveloped_document(&doc).unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].is_valid());

        // Tampered payload must fail both streaming and document verification.
        let tampered = signed.replace(
            "https://idp.example.org/entity",
            "https://evil.example.org/entity",
        );
        assert!(!verifier.verify_enveloped(&tampered).unwrap().is_valid());
        let tampered_doc = crate::xml::parse_secure_metadata(&tampered).unwrap();
        assert!(!verifier
            .verify_enveloped_document(&tampered_doc)
            .unwrap()
            .is_valid());

        // E91 `<ds:Object>` inside signature must be rejected on streaming path.
        let with_obj = signed.replace(
            "</ds:Signature>",
            "<ds:Object>payload</ds:Object></ds:Signature>",
        );
        assert!(matches!(
            verifier.verify_enveloped(&with_obj),
            Err(CryptoError::SignatureContainsDsObject)
        ));

        // CDATA in payload tail must force DOM fallback and fail closed.
        let with_cdata = signed.replace(
            "</md:EntityDescriptor>",
            "<md:Extensions><![CDATA[x]]></md:Extensions></md:EntityDescriptor>",
        );
        assert!(verifier.verify_enveloped(&with_cdata).is_err());

        // Split text via comment in payload tail must force DOM fallback and reject.
        let with_split_text = signed.replace(
            "</md:EntityDescriptor>",
            "<md:Organization><md:OrganizationName xml:lang=\"en\">Foo<!--split-->Bar</md:OrganizationName></md:Organization></md:EntityDescriptor>",
        );
        assert!(verifier.verify_enveloped(&with_split_text).is_err());
    }

    /// Regression test for PR #101 review comment #1: streaming verification
    /// must enforce the same 128-element nesting depth cap (`DEFAULT_MAX_DEPTH`)
    /// as `parse_secure_metadata` / `uppsala::parse` instead of feeding deeply
    /// nested XML into `bergshamra_c14n::stream`'s uncapped tag stack.
    ///
    /// Also checks exact boundary behavior (128 levels admitted, 129 rejected)
    /// and verifies that quoted `>` / `/>` inside attribute values do not
    /// skew the depth counter.
    #[test]
    fn streaming_verify_enforces_max_element_depth() {
        let key_pem = include_bytes!("../../tests/fixtures/enc-key.pem");
        let cert_pem = include_bytes!("../../tests/fixtures/enc-cert.pem");
        let mut sign_km = KeysManager::new();
        let mut key = bergshamra_keys::loader::load_pem_auto(key_pem, None).unwrap();
        let cert = bergshamra_keys::loader::load_x509_cert_pem(cert_pem).unwrap();
        key.x509_chain = cert.x509_chain.clone();
        sign_km.add_key(key);
        let signer = crate::crypto::SamlSigner::new(sign_km);

        let mut verify_km = KeysManager::new();
        verify_km.add_key(cert);
        let verifier = SamlVerifier::new(verify_km.clone());

        // Helper: build `<md:EntityDescriptor ...>{sig_placeholder}<n>...</n></md:EntityDescriptor>`
        // with total element nesting `total_depth` (including the root).
        let build_nested = |sig: &str, total_depth: usize| -> String {
            let inner = total_depth - 1;
            let mut xml = String::new();
            xml.push_str(
                r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_depth" entityID="https://idp.example.org/depth">"#,
            );
            xml.push_str(sig);
            for _ in 0..inner {
                xml.push_str("<n a=\"x/>y\">");
            }
            for _ in 0..inner {
                xml.push_str("</n>");
            }
            xml.push_str("</md:EntityDescriptor>");
            xml
        };

        let sig_tpl = r##"<ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_depth"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##;

        let max_depth = uppsala::parser::DEFAULT_MAX_DEPTH as usize;

        // Exact boundary (128 levels total, with `/>` inside quoted attribute)
        // must sign and verify cleanly via the streaming fast path.
        let at_cap_signed = signer
            .sign_enveloped(&build_nested(sig_tpl, max_depth))
            .expect("depth == DEFAULT_MAX_DEPTH must be accepted");
        assert!(verifier
            .verify_enveloped(&at_cap_signed)
            .unwrap()
            .is_valid());

        // Exceeding the cap (129 levels total) must be rejected before
        // streaming C14N both with default guards and with all SAML guards off.
        let sig_start = at_cap_signed.find("<ds:Signature").unwrap();
        let sig_end = at_cap_signed.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
        let real_sig = &at_cap_signed[sig_start..sig_end];
        let over_cap = build_nested(real_sig, max_depth + 1);
        let err = verifier
            .verify_enveloped(&over_cap)
            .expect_err("depth > DEFAULT_MAX_DEPTH must be rejected on streaming verify");
        assert!(
            err.to_string().contains("maximum depth"),
            "expected depth-limit error, got: {err}"
        );

        let mut permissive_verifier = SamlVerifier::with_ds_object_rejection(verify_km, false);
        permissive_verifier.set_algorithm_policy(AlgorithmPolicy::permissive());
        permissive_verifier.set_transform_policy(TransformPolicy::permissive());
        permissive_verifier.set_reject_hmac_signatures(false);
        assert!(
            permissive_verifier.verify_enveloped(&over_cap).is_err(),
            "depth > DEFAULT_MAX_DEPTH must still fail when all SAML guards are disabled"
        );
    }

    /// Regression test for PR #101 review comment #3: pre-parsed document
    /// entry points (`verify_enveloped_document` and
    /// `verify_all_enveloped_document`) must reject `doc.doctype` whenever SAML
    /// guards are enabled, preserving parity with `verify_enveloped` and
    /// `verify_all_enveloped` even if the caller parsed with `uppsala::parse`.
    #[test]
    fn document_verify_rejects_doctype_with_string_parity() {
        let key_pem = include_bytes!("../../tests/fixtures/enc-key.pem");
        let cert_pem = include_bytes!("../../tests/fixtures/enc-cert.pem");
        let mut sign_km = KeysManager::new();
        let mut key = bergshamra_keys::loader::load_pem_auto(key_pem, None).unwrap();
        let cert = bergshamra_keys::loader::load_x509_cert_pem(cert_pem).unwrap();
        key.x509_chain = cert.x509_chain.clone();
        sign_km.add_key(key);
        let signer = crate::crypto::SamlSigner::new(sign_km);

        let mut verify_km = KeysManager::new();
        verify_km.add_key(cert);
        let verifier = SamlVerifier::new(verify_km);

        let template = r##"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_dtd1" entityID="https://idp.example.org/dtd"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#_dtd1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>"##;
        let signed = signer.sign_enveloped(template).unwrap();

        // Prepending a harmless DOCTYPE does not alter canonicalized signed
        // bytes, so the signature itself would still verify unless the document
        // guard explicitly rejects `doc.doctype`.
        let with_doctype = format!("<!DOCTYPE md:EntityDescriptor>{signed}");
        assert!(
            verifier.verify_enveloped(&with_doctype).is_err(),
            "string verify_enveloped must reject DOCTYPE"
        );
        assert!(
            verifier.verify_all_enveloped(&with_doctype).is_err(),
            "string verify_all_enveloped must reject DOCTYPE"
        );

        let raw_doc =
            uppsala::parse(&with_doctype).expect("uppsala::parse admits harmless DOCTYPE");
        assert!(raw_doc.doctype.is_some());
        let err_single = verifier
            .verify_enveloped_document(&raw_doc)
            .expect_err("verify_enveloped_document must reject DOCTYPE");
        assert!(
            err_single.to_string().contains("DOCTYPE"),
            "unexpected error: {err_single}"
        );
        let err_all = verifier
            .verify_all_enveloped_document(&raw_doc)
            .expect_err("verify_all_enveloped_document must reject DOCTYPE");
        assert!(
            err_all.to_string().contains("DOCTYPE"),
            "unexpected error: {err_all}"
        );
    }
}
