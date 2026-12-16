//! IdP-side operations for the SAML 2.0 Web Browser SSO Profile.
//!
//! This module validates incoming AuthnRequests, extracts the SP-facing response
//! parameters, builds SAML Responses and Assertions, creates unsolicited
//! responses, and provides helpers for response/assertion signing and
//! certificate-based assertion encryption.
//!
//! A typical IdP flow is:
//!
//! 1. decode the incoming message with [`crate::bindings`];
//! 2. deserialize the AuthnRequest with [`crate::xml`];
//! 3. resolve the trusted SP and its ACS from [`crate::metadata`];
//! 4. call [`process_authn_request`];
//! 5. authenticate the user and choose attributes with [`crate::idp::policy`];
//! 6. build a response with [`create_response`] or [`create_signed_response`];
//! 7. send the serialized response with the POST binding.
//!
//! SAML Profiles Section 4.1.

use jiff::{SignedDuration, Timestamp};

use crate::core::assertion::attribute::{Attribute, AttributeStatement};
use crate::core::assertion::authn::{AuthnContext, AuthnStatement, SubjectLocality};
use crate::core::assertion::conditions::{AudienceRestriction, Conditions};
use crate::core::assertion::issuer::Issuer;
use crate::core::assertion::name_id::{NameId, NameIdOrEncryptedId};
use crate::core::assertion::subject::{Subject, SubjectConfirmation, SubjectConfirmationData};
use crate::core::assertion::types::{Advice, Assertion, EncryptedAssertion};
use crate::core::constants;
use crate::core::identifiers::{SamlId, SamlVersion};
use crate::core::namespace;
use crate::core::protocol::request::AuthnRequest;
use crate::core::protocol::response::{Response, ResponseBase};
use crate::core::protocol::status::Status;
use crate::crypto::encryptor::{
    encrypted_data_template_for_cert, CertEncryptionOptions, SamlEncryptor,
};
use crate::metadata::types::sp::SpSsoDescriptor;

use crate::crypto::{DigestMethod, SamlSigner, SigningAlgorithms};
use crate::profiles::error::ProfileError;
use crate::profiles::sso::web_browser::{ResponseOptions, ResponseTimes};
use crate::xml::helpers::{checked_wire_add, latest_wire_instant};
use crate::xml::serialize::SamlSerialize;

/// Result of processing an AuthnRequest on the IdP side.
///
/// # What this does not carry
///
/// Parts of the original [`AuthnRequest`] are deliberately not surfaced here,
/// and the response orchestrator does not act on them:
///
/// - **`Scoping`** (`IDPList`, `ProxyCount`, `RequesterID`). An originating IdP
///   can ignore it. A **proxying** IdP cannot: SAML Core 3.4.1.2 makes
///   `ProxyCount` and `IDPList` constraints on whether and where the request
///   may be forwarded, and a proxy that never reads them forwards requests it
///   was told not to. Such a deployment must read `request.scoping` from the
///   original `AuthnRequest` itself and enforce it (the `gamlastan-actix`
///   `AuthnSubjectCallback` receives the parsed `AuthnRequest` for this). The request parser rejects a
///   malformed `Scoping` (an `IDPEntry` without `ProviderID`, a repeated
///   `IDPList`) instead of repairing it, so what a proxy reads is what the SP
///   sent.
/// - **`Subject`**. It is checked only for the forbidden `SubjectConfirmation`
///   (see [`ProfileError::SubjectConfirmationInAuthnRequest`]); the principal it
///   names is not compared with the authenticated subject, so an assertion is
///   issued for whoever authenticated. Read it with
///   [`AuthnRequest::requested_subject`] and compare it yourself if you support
///   a requested subject (a re-login as the same user, MFA step-up); pysaml2
///   leaves this to the application too.
/// - **`Conditions`**, which the responder may modify or supplement.
#[derive(Debug, Clone)]
pub struct ProcessedAuthnRequest {
    /// The request ID (for InResponseTo).
    pub request_id: String,

    /// SP entity ID (from Issuer).
    pub sp_entity_id: String,

    /// The ACS URL where the response should be sent.
    pub acs_url: String,

    /// The ACS binding to use for the response. It is the binding the resolved
    /// endpoint is registered under, so it may be HTTP-Artifact or HTTP-Redirect,
    /// not only HTTP-POST; deliver the response with it. The ready Actix handlers
    /// and `example-idp` deliver by HTTP-POST only and refuse any other.
    pub acs_binding: String,

    /// Whether to force re-authentication.
    pub force_authn: bool,

    /// Whether the IdP should not visually interact with the user.
    pub is_passive: bool,

    /// Requested NameID format (from NameIDPolicy).
    pub requested_name_id_format: Option<String>,

    /// The SP name qualifier requested in NameIDPolicy (E14). When present it
    /// overrides the SP entity ID as the NameID's `SPNameQualifier`.
    pub requested_sp_name_qualifier: Option<String>,

    /// Whether creation of new identifiers is allowed (E14).
    pub allow_create: bool,

    /// Whether the request carried a `NameIDPolicy` element at all. Needed to
    /// distinguish "no NameIDPolicy" (fall back to the IdP's default format)
    /// from "NameIDPolicy with AllowCreate=false" (E14: no new *persistent*
    /// identifier may be created). Per SAML V2.0 Errata E14, `AllowCreate`
    /// "MUST NOT be used and SHOULD be ignored" for the transient format, and
    /// its behavior for any other format is explicitly left to the IdP's own
    /// implementation ("these are details left to implementations or
    /// deployments") — the spec does not mandate enforcing it universally.
    /// `IdentDb::construct_nameid` (matching pysaml2's own
    /// `construct_nameid`/`persistent_nameid` split) only consults
    /// `allow_create` for the persistent format; transient, email,
    /// unspecified, and custom formats are minted fresh regardless.
    pub has_name_id_policy: bool,

    /// Requested authentication context class refs.
    pub requested_authn_context_class_refs: Vec<String>,

    /// Authentication context comparison type.
    pub authn_context_comparison: Option<crate::core::protocol::request::AuthnContextComparison>,

    /// Requested authentication context *declaration* refs
    /// (`AuthnContextDeclRef`). An `AuthnMethod` carries a class ref only, so
    /// the orchestrator cannot match a declaration; a request that names any is
    /// denied with `NoAuthnContext` rather than treated as unconstrained.
    pub requested_authn_context_decl_refs: Vec<String>,

    /// AttributeConsumingServiceIndex.
    pub attribute_consuming_service_index: Option<u16>,

    /// Raw XML of the request's `samlp:Extensions` element, if present
    /// (e.g. PEFIM SPCertEnc; see `profiles::pefim`).
    pub extensions: Option<String>,
}

/// Process an incoming AuthnRequest on the IdP side.
///
/// Validates the request structure and extracts parameters needed for
/// authentication and response generation.
///
/// Per Profiles 4.1.4.1:
/// - Verify the ACS URL and binding pair belongs to the SP (MITM prevention)
/// - Require cryptographic signature proof when requested by metadata or markup
/// - Respect ForceAuthn and IsPassive
/// - Respect RequestedAuthnContext
///
/// `request_signature_verified` must be supplied by the binding layer after
/// cryptographic verification; signature markup alone is not trusted.
///
/// # Errors
///
/// Returns an error for missing identity fields, an unregistered ACS
/// URL/binding pair, or a required signature without verification proof.
pub fn process_authn_request(
    request: &AuthnRequest,
    sp_metadata: &SpSsoDescriptor,
    request_signature_verified: bool,
) -> Result<ProcessedAuthnRequest, ProfileError> {
    // Extract SP entity ID from Issuer
    let sp_entity_id = request
        .base
        .issuer
        .as_ref()
        .ok_or(ProfileError::MissingIssuer)?
        .value
        .clone();

    // The profile does not allow SubjectConfirmation in an AuthnRequest's
    // Subject; the error variant existed but nothing raised it.
    if request
        .subject
        .as_ref()
        .is_some_and(|subject| !subject.subject_confirmations.is_empty())
    {
        return Err(ProfileError::SubjectConfirmationInAuthnRequest);
    }

    // Determine ACS URL and binding
    if (request.base.has_signature || sp_metadata.authn_requests_signed == Some(true))
        && !request_signature_verified
    {
        return Err(ProfileError::AuthnRequestSignatureRequired);
    }

    let (acs_url, acs_binding) = resolve_acs_endpoint(request, sp_metadata)?;

    // Extract ForceAuthn and IsPassive
    let force_authn = request.force_authn.unwrap_or(false);
    let is_passive = request.is_passive.unwrap_or(false);

    // Extract NameIDPolicy
    let (requested_name_id_format, requested_sp_name_qualifier, allow_create, has_name_id_policy) =
        match &request.name_id_policy {
            Some(policy) => (
                policy.format.clone(),
                policy.sp_name_qualifier.clone(),
                policy.allow_create,
                true,
            ),
            None => (None, None, false, false),
        };

    // Extract RequestedAuthnContext
    let (
        requested_authn_context_class_refs,
        requested_authn_context_decl_refs,
        authn_context_comparison,
    ) = match &request.requested_authn_context {
        // The schema requires at least one class or declaration ref. An empty
        // element is malformed, not "no constraint": collapsing it into the
        // same state as an absent element would let it reuse any session.
        Some(ctx)
            if ctx.authn_context_class_refs.is_empty()
                && ctx.authn_context_decl_refs.is_empty() =>
        {
            return Err(ProfileError::EmptyRequestedAuthnContext);
        }
        Some(ctx) => (
            ctx.authn_context_class_refs.clone(),
            ctx.authn_context_decl_refs.clone(),
            Some(ctx.comparison),
        ),
        None => (vec![], vec![], None),
    };

    Ok(ProcessedAuthnRequest {
        request_id: request.base.id.clone(),
        sp_entity_id,
        acs_url,
        acs_binding,
        force_authn,
        is_passive,
        requested_name_id_format,
        requested_sp_name_qualifier,
        allow_create,
        has_name_id_policy,
        requested_authn_context_class_refs,
        authn_context_comparison,
        requested_authn_context_decl_refs,
        attribute_consuming_service_index: request.attribute_consuming_service_index,
        extensions: request.extensions.clone(),
    })
}

/// Resolve the ACS endpoint URL and binding from the AuthnRequest and SP metadata.
///
/// The response only ever goes to an endpoint registered in the SP's metadata:
///
/// - **`AssertionConsumerServiceURL`**: the URL must be a registered location.
///   With a `ProtocolBinding` the (URL, binding) pair must be registered
///   together. Without one, the binding is the one the URL is registered under
///   (the first, in metadata order, if it is registered under several), as in
///   pysaml2; it is not assumed to be HTTP-POST.
/// - **`AssertionConsumerServiceIndex`**: the endpoint with that index. A
///   `ProtocolBinding` given as well must agree with that endpoint's binding.
/// - **Neither**: the SP's default endpoint, chosen among the endpoints
///   registered with the requested `ProtocolBinding` when one was given (an
///   error if there are none), as pysaml2 does, and among all of them otherwise.
///
/// If a URL and an index are both present the URL wins and the index is ignored,
/// as in pysaml2; the URL must still be registered, so this is not exploitable.
fn resolve_acs_endpoint(
    request: &AuthnRequest,
    sp_metadata: &SpSsoDescriptor,
) -> Result<(String, String), ProfileError> {
    let endpoints = &sp_metadata.assertion_consumer_services;
    let requested_binding = request.protocol_binding.as_deref();

    // Option 1: URL directly specified in request
    if let Some(url) = &request.assertion_consumer_service_url {
        // Location and binding are one registered endpoint. Verifying only the
        // URL and then returning the request-controlled binding creates a
        // protocol-confusion gap.
        let mut at_url = endpoints.iter().filter(|ep| ep.endpoint.location == *url);
        let found = match requested_binding {
            Some(binding) => at_url.find(|ep| ep.endpoint.binding == binding),
            None => at_url.next(),
        };
        return found
            .map(|ep| (ep.endpoint.location.clone(), ep.endpoint.binding.clone()))
            .ok_or(ProfileError::AcsUrlMismatch);
    }

    // Option 2: Index specified in request
    if let Some(index) = request.assertion_consumer_service_index {
        let Some(ep) = endpoints.iter().find(|e| e.index == index) else {
            return Err(ProfileError::NoAcsEndpoint(format!(
                "index {} not found in SP metadata",
                index
            )));
        };
        if requested_binding.is_some_and(|binding| ep.endpoint.binding != binding) {
            return Err(ProfileError::AcsUrlMismatch);
        }
        return Ok((ep.endpoint.location.clone(), ep.endpoint.binding.clone()));
    }

    // Option 3: Default from SP metadata, among the endpoints of the requested
    // binding if the request named one.
    let default = match requested_binding {
        Some(binding) => {
            let of_binding: Vec<_> = endpoints
                .iter()
                .filter(|ep| ep.endpoint.binding == binding)
                .cloned()
                .collect();
            crate::profiles::sso::sp::find_default_acs_endpoint(&of_binding).cloned()
        }
        None => crate::profiles::sso::sp::find_default_acs_endpoint(endpoints).cloned(),
    };
    if let Some(ep) = default {
        return Ok((ep.endpoint.location, ep.endpoint.binding));
    }

    Err(ProfileError::NoAcsEndpoint(match requested_binding {
        Some(binding) => format!("no ACS endpoint is registered for binding {binding}"),
        None => "no ACS endpoint could be resolved".to_string(),
    }))
}

/// Create a SAML Response for SP-initiated SSO.
///
/// Per Profiles 4.1.4.2:
/// - At least one Assertion with AuthnStatement
/// - Bearer SubjectConfirmation with Recipient (= ACS URL) + NotOnOrAfter
/// - InResponseTo = request ID
/// - AudienceRestriction with SP entity ID
/// - SessionIndex for SLO support
pub fn create_response(
    options: &ResponseOptions,
    principal_name_id: &NameId,
    times: ResponseTimes,
) -> Response {
    // Everything except AuthnInstant derives from the document issue instant.
    let now = times.issue_instant;
    // The lifetime is the caller's. One that does not fit a duration, or that runs
    // past the last date an `xs:dateTime` can carry (9999-12-30T22:00:00Z),
    // saturates at that date instead of panicking - or, above `i64::MAX`, wrapping
    // negative into an assertion that is already expired. `idp::orchestrator`
    // refuses such a lifetime before it gets here.
    let not_on_or_after = i64::try_from(options.assertion_lifetime_seconds)
        .ok()
        .map(SignedDuration::from_secs)
        .and_then(|lifetime| checked_wire_add(now, lifetime))
        .unwrap_or_else(latest_wire_instant);

    // Build SubjectConfirmation (bearer)
    let subject_confirmation = SubjectConfirmation {
        method: constants::CM_BEARER.to_string(),
        name_id: None,
        subject_confirmation_data: Some(SubjectConfirmationData {
            not_before: None,
            not_on_or_after: Some(not_on_or_after),
            recipient: Some(options.acs_url.clone()),
            in_response_to: options.in_response_to.clone(),
            address: options.client_address.clone(),
            key_info_x509_certs: vec![],
        }),
    };

    // Build Subject
    let subject = Subject {
        name_id: Some(NameIdOrEncryptedId::NameId(principal_name_id.clone())),
        subject_confirmations: vec![subject_confirmation],
    };

    // Build Conditions with AudienceRestriction
    let conditions = Conditions {
        not_before: Some(now),
        not_on_or_after: Some(not_on_or_after),
        audience_restrictions: vec![AudienceRestriction {
            audiences: vec![options.sp_entity_id.clone()],
        }],
        one_time_use: false,
        proxy_restriction: None,
    };

    // Build AuthnStatement
    let authn_statement = AuthnStatement {
        authn_instant: times.authn_instant,
        session_index: options.session_index.clone(),
        session_not_on_or_after: options.session_not_on_or_after,
        subject_locality: options.client_address.as_ref().map(|addr| SubjectLocality {
            address: Some(addr.clone()),
            dns_name: None,
        }),
        authn_context: AuthnContext {
            authn_context_class_ref: options.authn_context_class_ref.clone(),
            authn_context_decl_ref: None,
            authenticating_authorities: options.authenticating_authorities.clone(),
        },
    };

    // Build AttributeStatement (if attributes provided)
    let attribute_statements = if options.attributes.is_empty() {
        vec![]
    } else {
        vec![AttributeStatement {
            attributes: options.attributes.clone(),
        }]
    };

    // Build Assertion
    let assertion = Assertion {
        id: SamlId::generate().as_str().to_string(),
        version: SamlVersion::V2_0,
        issue_instant: now,
        issuer: Issuer::entity(&options.idp_entity_id),
        has_signature: false,
        subject: Some(subject),
        conditions: Some(conditions),
        advice: None,
        authn_statements: vec![authn_statement],
        authz_decision_statements: vec![],
        attribute_statements,
    };

    // Build Response
    Response {
        base: ResponseBase {
            id: SamlId::generate().as_str().to_string(),
            version: SamlVersion::V2_0,
            issue_instant: now,
            destination: Some(options.acs_url.clone()),
            consent: None,
            issuer: Some(Issuer::entity(&options.idp_entity_id)),
            has_signature: false,
            in_response_to: options.in_response_to.clone(),
            status: Status::success(),
        },
        assertions: vec![assertion],
        encrypted_assertions: vec![],
    }
}

/// Build an error `Response` carrying the given (non-success) status and no
/// assertions.
///
/// Per Core 3.2.2 an error response keeps `InResponseTo` when it answers a
/// request, and per Profiles 4.1.4.2 it is delivered to the SP's ACS like any
/// other response. The response is returned unsigned; assertion-less error
/// responses are commonly sent without a signature, but callers may sign the
/// envelope before delivery if their deployment profile requires it.
pub fn create_error_response(
    idp_entity_id: &str,
    in_response_to: Option<&str>,
    acs_url: &str,
    status: Status,
    now: Timestamp,
) -> Response {
    Response {
        base: ResponseBase {
            id: SamlId::generate().as_str().to_string(),
            version: SamlVersion::V2_0,
            issue_instant: now,
            destination: Some(acs_url.to_string()),
            consent: None,
            issuer: Some(Issuer::entity(idp_entity_id)),
            has_signature: false,
            in_response_to: in_response_to.map(|s| s.to_string()),
            status,
        },
        assertions: vec![],
        encrypted_assertions: vec![],
    }
}

// ── Per-request encryption & encrypted Advice ──────────────────────────────

/// Serialize an assertion as a self-contained (namespace-complete) XML
/// document, suitable for standalone encryption.
///
/// The serializer declares `xmlns:saml` on the `<saml:Assertion>` element
/// and every nested namespace (xsi/xs/ds) inline, so the produced fragment
/// decrypts and parses without inheriting declarations from a parent
/// document (pysaml2 `encrypt_assertion_self_contained`).
pub fn assertion_to_self_contained_xml(assertion: &Assertion) -> Result<String, ProfileError> {
    use crate::xml::serialize::SamlSerialize;
    Ok(assertion.to_xml_string()?)
}

/// Encrypt one assertion toward a recipient certificate (DER) supplied at
/// request time — the PEFIM `encrypt_cert_assertion` flow.
///
/// The cert typically comes from the AuthnRequest's `pefim:SPCertEnc`
/// extension (see [`crate::profiles::pefim::first_encryption_cert_der`])
/// rather than from SP metadata.
pub fn encrypt_assertion_to_cert(
    assertion: &Assertion,
    recipient_cert_der: &[u8],
    options: Option<&CertEncryptionOptions>,
) -> Result<EncryptedAssertion, ProfileError> {
    let default_options = CertEncryptionOptions::default();
    let options = options.unwrap_or(&default_options);

    // Fresh session key per call; wrapped for the supplied cert's RSA key.
    let encryptor = SamlEncryptor::for_certificate(recipient_cert_der)?;
    let template = encrypted_data_template_for_cert(recipient_cert_der, options);

    let plaintext = assertion_to_self_contained_xml(assertion)?;
    let encrypted = encryptor.encrypt(&template, plaintext.as_bytes())?;

    // Wrap the EncryptedData in the SAML envelope element.
    let wrapped = format!(
        "<saml:EncryptedAssertion xmlns:saml=\"{}\">{}</saml:EncryptedAssertion>",
        crate::core::namespace::SAML_ASSERTION_NS,
        encrypted
    );
    Ok(EncryptedAssertion {
        raw: wrapped.into_bytes(),
    })
}

/// Encrypt every cleartext assertion in `response` toward the
/// request-supplied cert, moving each into `response.encrypted_assertions`.
///
/// The cleartext `assertions` vector is drained, so no assertion is encrypted
/// twice and re-invoking this on the result is a no-op. Assertions already
/// present in `encrypted_assertions` are preserved as-is (not re-encrypted and
/// not dropped); the freshly encrypted assertions are appended after them.
pub fn encrypt_response_assertions_to_cert(
    mut response: Response,
    recipient_cert_der: &[u8],
    options: Option<&CertEncryptionOptions>,
) -> Result<Response, ProfileError> {
    let assertions = std::mem::take(&mut response.assertions);
    let mut newly_encrypted = Vec::with_capacity(assertions.len());
    for assertion in &assertions {
        newly_encrypted.push(encrypt_assertion_to_cert(
            assertion,
            recipient_cert_der,
            options,
        )?);
    }
    response.encrypted_assertions.extend(newly_encrypted);
    Ok(response)
}

/// Attach an encrypted assertion inside the main assertion's `saml:Advice`
/// (pysaml2 `encrypted_advice_attributes` + `encrypt_cert_advice`).
///
/// The advice assertion (typically carrying the attribute statement) is
/// encrypted toward the supplied certificate and embedded; relying parties
/// that cannot process it may ignore it, per Core 2.6.1.
pub fn add_encrypted_advice(
    assertion: &mut Assertion,
    advice_assertion: &Assertion,
    recipient_cert_der: &[u8],
    options: Option<&CertEncryptionOptions>,
) -> Result<(), ProfileError> {
    let encrypted = encrypt_assertion_to_cert(advice_assertion, recipient_cert_der, options)?;
    assertion
        .advice
        .get_or_insert_with(Advice::default)
        .encrypted_assertions
        .push(encrypted);
    Ok(())
}

/// Create an unsolicited (IdP-initiated) SAML Response.
///
/// Per Profiles 4.1.5:
/// - No InResponseTo
/// - Use default ACS endpoint from metadata
#[allow(clippy::too_many_arguments)]
pub fn create_unsolicited_response(
    idp_entity_id: &str,
    sp_entity_id: &str,
    acs_url: &str,
    principal_name_id: &NameId,
    attributes: &[Attribute],
    authn_context_class_ref: Option<&str>,
    assertion_lifetime_seconds: u64,
    session_index: Option<&str>,
    session_not_on_or_after: Option<Timestamp>,
    client_address: Option<&str>,
    times: ResponseTimes,
) -> Response {
    let options = ResponseOptions {
        idp_entity_id: idp_entity_id.to_string(),
        in_response_to: None, // unsolicited: no InResponseTo
        sp_entity_id: sp_entity_id.to_string(),
        acs_url: acs_url.to_string(),
        assertion_lifetime_seconds,
        session_index: session_index.map(|s| s.to_string()),
        session_not_on_or_after,
        authn_context_class_ref: authn_context_class_ref.map(|s| s.to_string()),
        client_address: client_address.map(|s| s.to_string()),
        attributes: attributes.to_vec(),
        authenticating_authorities: vec![],
    };

    create_response(&options, principal_name_id, times)
}

// ---------------------------------------------------------------------------
// Response / assertion signing
//
// `create_response` returns an unsigned `Response`. Delivering it to an SP that
// requires signatures means splicing an enveloped `<ds:Signature>` template into
// the serialized XML and filling it in with `SamlSigner::sign_enveloped`. These
// helpers do that, so callers (and language bindings) no longer hand-roll the
// template and the splice. See ADR 0033.
// ---------------------------------------------------------------------------

/// XML-DSig digest algorithm emitted by [`signature_template`] (SHA-256).
const DIGEST_METHOD_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

/// Build an empty enveloped `<ds:Signature>` template referencing `reference_id`.
///
/// The template carries empty `<ds:DigestValue/>` and `<ds:SignatureValue/>`
/// placeholders that [`SamlSigner::sign_enveloped`] fills in, a single
/// `<ds:Reference URI="#reference_id">` with the enveloped-signature + exclusive
/// canonicalization transforms, and the signing certificate (base64 DER, no PEM
/// armor) in `<ds:KeyInfo>`. `signature_method_uri` is the `<ds:SignatureMethod>`
/// algorithm - e.g. the value returned by [`SamlSigner::signature_method_uri`].
///
/// The certificate is embedded explicitly so the template is valid on both the
/// in-process and the HSM signing paths (bergshamra-dsig does not populate
/// `<ds:KeyInfo>` from the key manager on the HSM path).
///
/// `reference_id` and `signature_method_uri` land in double-quoted attribute
/// values and are escaped with bergshamra's C14N attribute escaper
/// ([`bergshamra_c14n::escape::escape_attr`]) so a caller-supplied value
/// containing `&`, `<`, or `"` cannot break out of its context. The
/// `<ds:KeyInfo>` block is built by [`crate::crypto::build_x509_key_info`]
/// (upstream bergshamra-keys), which writes `cert_der_b64` via an auto-escaping
/// XML writer. The KeyInfo carries a redundant-but-valid `xmlns:ds` declaration;
/// it sits outside `<ds:SignedInfo>` and is stripped from the enveloping
/// element's digest by the enveloped-signature transform, so it never affects
/// either signature.
pub fn signature_template(
    reference_id: &str,
    cert_der_b64: &str,
    signature_method_uri: &str,
) -> String {
    signature_template_with_digest(
        reference_id,
        cert_der_b64,
        signature_method_uri,
        DIGEST_METHOD_SHA256,
    )
}

/// [`signature_template`] with an explicit `<ds:DigestMethod>` algorithm
/// instead of SHA-256. `digest_method_uri` is escaped like the other caller
/// supplied values; prefer [`DigestMethod::uri`] over a free-form string.
pub fn signature_template_with_digest(
    reference_id: &str,
    cert_der_b64: &str,
    signature_method_uri: &str,
    digest_method_uri: &str,
) -> String {
    use bergshamra_c14n::escape::escape_attr;
    let key_info = crate::crypto::build_x509_key_info(&[cert_der_b64]);
    format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{sig_alg}"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="{digest}"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/>{key_info}</ds:Signature>"##,
        id = escape_attr(reference_id),
        key_info = key_info,
        sig_alg = escape_attr(signature_method_uri),
        digest = escape_attr(digest_method_uri),
    )
}

/// Insert `sig_template` into `xml` immediately after the `<saml:Issuer>` of the
/// `(namespace_uri, local_name)` element (e.g. SAML-assertion `Assertion` or
/// SAML-protocol `Response`) whose `ID` attribute equals `reference_id`.
///
/// The element is parsed and located by namespace + `ID` rather than by a string
/// scan for the first occurrence of the tag, so the splice always lands in the
/// same element the signature template's `<ds:Reference URI="#reference_id">`
/// points at - even when the Response carries several elements of the same tag
/// (e.g. multiple `<saml:Assertion>`). Going through the parser also keeps the
/// match namespace-aware and immune to `ID="..."` text appearing inside comments,
/// CDATA, or unrelated attributes.
///
/// SAML schema orders `<ds:Signature>` *after* `<saml:Issuer>` (and before
/// `<saml:Subject>` / `<samlp:Status>`), so the template is anchored at the end of
/// the matched element's own `<saml:Issuer>` child rather than as its first child.
fn insert_signature_after_issuer(
    xml: &str,
    namespace_uri: &str,
    local_name: &str,
    reference_id: &str,
    sig_template: &str,
) -> Result<String, ProfileError> {
    let doc = crate::xml::parse_secure(xml)
        .map_err(|e| ProfileError::Other(format!("cannot parse XML to place signature: {e}")))?;

    // Locate the target element with a compact-DOM scan so we never
    // materialize `NodeData` caches across unrelated payload elements.
    let root = doc
        .document_element()
        .ok_or_else(|| ProfileError::Other("cannot place signature: missing XML root".into()))?;
    let mut candidates = Vec::new();
    doc.scan_descendants_matching(
        root,
        2,
        Some(namespace_uri),
        local_name,
        usize::MAX,
        &mut candidates,
    );
    let elem = candidates
        .into_iter()
        .find(|&n| doc.get_attribute(n, "ID") == Some(reference_id))
        .ok_or_else(|| {
            ProfileError::Other(format!(
                r#"cannot find <{local_name}> with ID="{reference_id}" to sign"#
            ))
        })?;

    let issuer = doc
        .first_child_element_by_name_ns(elem, namespace::SAML_ASSERTION_NS, "Issuer")
        .ok_or_else(|| {
            ProfileError::Other(format!(
                "<{local_name}> has no <saml:Issuer> to anchor the signature"
            ))
        })?;

    // `node_range(issuer).end` is the byte offset just past `</saml:Issuer>`.
    let insert_at = doc
        .node_range(issuer)
        .ok_or_else(|| ProfileError::Other("Issuer node has no source range".to_string()))?
        .end;

    // Pre-size to exact final length so splicing performs one allocation.
    let mut spliced = String::with_capacity(xml.len() + sig_template.len());
    spliced.push_str(&xml[..insert_at]);
    spliced.push_str(sig_template);
    spliced.push_str(&xml[insert_at..]);
    Ok(spliced)
}

/// Sign a serialized SAML `Response`, optionally signing the assertion, the
/// response envelope, or both, with enveloped XML-DSig.
///
/// When both are requested the assertion (inner) is signed first, then the
/// response (outer), so the response signature covers the already-signed
/// assertion. `cert_der_b64` is the base64 DER signing certificate placed in
/// `<ds:KeyInfo>`; `assertion_id` is required when `sign_assertions` is set. Each
/// signature is placed after its element's `<saml:Issuer>`, per the SAML schema.
pub fn sign_response_xml(
    response_xml: &str,
    signer: &SamlSigner,
    cert_der_b64: &str,
    response_id: &str,
    assertion_id: Option<&str>,
    sign_assertions: bool,
    sign_responses: bool,
) -> Result<String, ProfileError> {
    sign_response_xml_with(
        response_xml,
        signer,
        cert_der_b64,
        response_id,
        assertion_id,
        sign_assertions,
        sign_responses,
        &SigningAlgorithms::default(),
    )
}

/// [`sign_response_xml`] with explicit signature and digest algorithms.
///
/// `algorithms` overrides the signer's default for this one response (a `None`
/// field keeps the default: the signer's method, SHA-256 digest). An HSM-backed
/// signer can only use its token's own signature algorithm; asking for another
/// is an error (see [`SamlSigner::signature_method_uri_for`]).
#[allow(clippy::too_many_arguments)]
pub fn sign_response_xml_with(
    response_xml: &str,
    signer: &SamlSigner,
    cert_der_b64: &str,
    response_id: &str,
    assertion_id: Option<&str>,
    sign_assertions: bool,
    sign_responses: bool,
    algorithms: &SigningAlgorithms,
) -> Result<String, ProfileError> {
    // Nothing to sign: do not consult the signer. An HSM-backed signer refuses a
    // signature method other than its token's, and that must not fail a
    // response that is intentionally unsigned.
    if !sign_assertions && !sign_responses {
        return Ok(response_xml.to_string());
    }
    let signature_method = signer.signature_method_uri_for(algorithms.signature)?;
    let digest_method = algorithms
        .digest
        .map_or(DIGEST_METHOD_SHA256, DigestMethod::uri);
    let mut owned_xml: Option<String> = None;

    if sign_assertions {
        let assertion_id = assertion_id.ok_or_else(|| {
            ProfileError::Other("sign_assertions requested without an assertion_id".to_string())
        })?;
        let sig = signature_template_with_digest(
            assertion_id,
            cert_der_b64,
            signature_method,
            digest_method,
        );
        let spliced = insert_signature_after_issuer(
            owned_xml.as_deref().unwrap_or(response_xml),
            namespace::SAML_ASSERTION_NS,
            "Assertion",
            assertion_id,
            &sig,
        )?;
        owned_xml = Some(signer.sign_enveloped_owned(spliced)?);
    }

    if sign_responses {
        let sig = signature_template_with_digest(
            response_id,
            cert_der_b64,
            signature_method,
            digest_method,
        );
        let spliced = insert_signature_after_issuer(
            owned_xml.as_deref().unwrap_or(response_xml),
            namespace::SAML_PROTOCOL_NS,
            "Response",
            response_id,
            &sig,
        )?;
        owned_xml = Some(signer.sign_enveloped_owned(spliced)?);
    }

    Ok(owned_xml.unwrap_or_else(|| response_xml.to_string()))
}

/// Build an SP-solicited `Response` (via [`create_response`]) and return it as
/// signed XML, ready to deliver over a binding.
///
/// One-call equivalent of `create_response` + serialize + [`sign_response_xml`].
/// `sign_assertions` signs the assertion (the usual Web Browser SSO posture);
/// `sign_responses` additionally signs the response envelope. `cert_der_b64` is
/// the base64 DER signing certificate for `<ds:KeyInfo>`.
#[allow(clippy::too_many_arguments)]
pub fn create_signed_response(
    options: &ResponseOptions,
    principal_name_id: &NameId,
    times: ResponseTimes,
    signer: &SamlSigner,
    cert_der_b64: &str,
    sign_assertions: bool,
    sign_responses: bool,
) -> Result<String, ProfileError> {
    let response = create_response(options, principal_name_id, times);
    let response_id = response.base.id.clone();
    let assertion_id = response.assertions.first().map(|a| a.id.clone());
    let xml = response.to_xml_string()?;
    sign_response_xml(
        &xml,
        signer,
        cert_der_b64,
        &response_id,
        assertion_id.as_deref(),
        sign_assertions,
        sign_responses,
    )
}

/// Verify every signature on an inbound SP request and say whether the request
/// was authenticated.
///
/// An SP request can carry a signature in two places: a query-string signature
/// of the HTTP-Redirect binding (`redirect`), and an enveloped XML signature in
/// the message (`xml`). This checks **each representation that is present**:
///
/// - the Redirect signature must verify against the verifier's keys (a
///   `Signature` without `SigAlg`, or the reverse, is an error);
/// - every XML signature must verify, have every reference digest computed
///   locally, and have a reference that covers `message_id` (a `#message_id`
///   same-document reference, or the document root through an empty `URI`), so a
///   valid signature over a sibling object cannot authorize this one (XML
///   Signature Wrapping, ADR 0028). A second valid signature that covers
///   something else does not hide behind a valid first one.
///
/// A signature anywhere in the document counts as present, found with the same
/// parse the verifier uses, not only a direct child of the message element or a
/// `has_signature` flag a parser set: a malformed signature nested in
/// `Extensions` is verified (and fails), never ignored as "unsigned".
///
/// Returns `Ok(true)` when at least one representation is present and all that
/// are present verify, and `Ok(false)` when the request carries no signature at
/// all, which is not an error here: the caller decides whether a signature is
/// required (see [`process_authn_request`]'s `request_signature_verified`).
/// Pass the result of this function as that argument.
///
/// `verifier` carries the SP's signing keys, usually built from its metadata, and
/// is `None` when the SP has no usable key. Then an unsigned request is still
/// `Ok(false)`, but a signed one is an error: it cannot be verified, so it must
/// not be treated as authenticated or as unsigned. `message_id` is the `ID` of
/// the parsed request, not an attacker-supplied string from elsewhere.
///
/// # Errors
///
/// [`ProfileError::AssertionValidation`] when a signature is invalid, malformed,
/// unbound, cannot be verified, or is present with no key to verify it.
pub fn verify_request_signatures(
    verifier: Option<&crate::crypto::SamlVerifier>,
    redirect: Option<&crate::bindings::redirect::RedirectDecoded>,
    xml: &str,
    message_id: &str,
) -> Result<bool, ProfileError> {
    // Any of the three fields means the request is signed. `redirect_decode` only sets
    // `signature_input` together with `SigAlg`, but a caller may build a
    // `RedirectDecoded` by hand, and a partial set must be an error, not "unsigned".
    let redirect_signed = redirect
        .filter(|d| d.signature.is_some() || d.sig_alg.is_some() || d.signature_input.is_some());
    // The verifier reports "no signature" as an error, which would be
    // indistinguishable from a broken one, so look for a `ds:Signature` first,
    // anywhere in the document, with the parse the verifier itself uses.
    let xml_signed = contains_xml_signature(xml)?;

    if redirect_signed.is_none() && !xml_signed {
        return Ok(false);
    }

    let verifier = verifier.ok_or_else(|| {
        ProfileError::AssertionValidation(
            "issuer has no usable signing certificate in its metadata; \
             refusing unauthenticated request"
                .to_string(),
        )
    })?;

    if let Some(decoded) = redirect_signed {
        match crate::bindings::redirect::redirect_verify_signature(decoded, verifier) {
            Ok(true) => {}
            Ok(false) => {
                return Err(ProfileError::AssertionValidation(
                    "redirect signature is invalid".to_string(),
                ))
            }
            Err(e) => {
                return Err(ProfileError::AssertionValidation(format!(
                    "redirect signature verification failed: {e}"
                )))
            }
        }
    }

    if xml_signed {
        let results = verifier.verify_all_enveloped(xml).map_err(|e| {
            ProfileError::AssertionValidation(format!("signature verification failed: {e}"))
        })?;
        for result in &results {
            match result {
                crate::crypto::VerifyResult::Valid { references, .. } => {
                    if !result.all_reference_digests_verified() {
                        return Err(ProfileError::AssertionValidation(
                            "signature has a reference whose digest was not verified".to_string(),
                        ));
                    }
                    // Bind every signature to the parsed message, not only one.
                    if !references
                        .iter()
                        .any(|reference| reference_uri_covers(&reference.uri, message_id))
                    {
                        return Err(ProfileError::AssertionValidation(
                            "signature did not reference the message (XML Signature Wrapping)"
                                .to_string(),
                        ));
                    }
                }
                crate::crypto::VerifyResult::Invalid { reason } => {
                    return Err(ProfileError::AssertionValidation(format!(
                        "signature invalid: {reason}"
                    )));
                }
            }
        }
    }

    Ok(true)
}

/// Whether `xml` contains a `ds:Signature` element, under the same comment- and
/// PI-tolerant parse that [`crate::crypto::SamlVerifier`] uses. A document that
/// cannot be parsed is an error, never "unsigned".
fn contains_xml_signature(xml: &str) -> Result<bool, ProfileError> {
    let doc = crate::xml::parse_secure_metadata(xml).map_err(|e| {
        ProfileError::AssertionValidation(format!(
            "cannot parse the request to look for a signature: {e}"
        ))
    })?;
    let Some(root) = doc.document_element() else {
        return Ok(false);
    };
    let mut matches = Vec::with_capacity(1);
    doc.scan_descendants_matching(
        root,
        2,
        Some(namespace::XMLDSIG_NS),
        "Signature",
        1,
        &mut matches,
    );
    Ok(!matches.is_empty())
}

/// Whether a verified reference `uri` covers the object with `id`: a `#id`
/// same-document reference, or the document root through an empty `URI`.
///
/// An empty `URI` is accepted because the verifier resolves it to the **whole
/// parsed document**, not to the `Signature`'s parent element as XML-DSig 4.2
/// allows (bergshamra-dsig 0.12: both the fast path and the generic path map it
/// to every node but comments, and skip the position check for it). If that ever
/// changed, a signature nested in `Extensions` with `URI=""` would cover only
/// `Extensions`, so keep this in step with the verifier. `gamlastan-mdq` keeps its
/// own copy of this one-line rule.
fn reference_uri_covers(uri: &str, id: &str) -> bool {
    uri.is_empty() || uri.strip_prefix('#') == Some(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::assertion::name_id::NameIdPolicy;
    use crate::core::protocol::request::{
        AuthnContextComparison, RequestBase, RequestedAuthnContext,
    };
    use crate::metadata::types::endpoint::{Endpoint, IndexedEndpoint};
    use crate::metadata::types::role_descriptor::{RoleDescriptorBase, SsoDescriptorBase};

    fn make_sp_metadata() -> SpSsoDescriptor {
        SpSsoDescriptor {
            sso_base: SsoDescriptorBase {
                base: RoleDescriptorBase::new(vec![
                    "urn:oasis:names:tc:SAML:2.0:protocol".to_string()
                ]),
                artifact_resolution_services: vec![],
                single_logout_services: vec![],
                manage_name_id_services: vec![],
                name_id_formats: vec![],
            },
            authn_requests_signed: None,
            want_assertions_signed: Some(true),
            assertion_consumer_services: vec![
                IndexedEndpoint::new_default(
                    Endpoint::new(
                        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
                        "https://sp.example.com/acs/post",
                    ),
                    0,
                ),
                IndexedEndpoint::new(
                    Endpoint::new(
                        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
                        "https://sp.example.com/acs/redirect",
                    ),
                    1,
                ),
            ],
            attribute_consuming_services: vec![],
        }
    }

    fn make_authn_request() -> AuthnRequest {
        AuthnRequest {
            base: RequestBase {
                id: "_req123".to_string(),
                version: SamlVersion::V2_0,
                issue_instant: Timestamp::now(),
                destination: Some("https://idp.example.com/sso".to_string()),
                consent: None,
                issuer: Some(Issuer::entity("https://sp.example.com")),
                has_signature: false,
            },
            subject: None,
            name_id_policy: Some(NameIdPolicy {
                format: Some(constants::NAMEID_EMAIL.to_string()),
                sp_name_qualifier: None,
                allow_create: true,
            }),
            conditions: None,
            requested_authn_context: Some(RequestedAuthnContext {
                authn_context_class_refs: vec![constants::AUTHN_CONTEXT_PASSWORD.to_string()],
                authn_context_decl_refs: vec![],
                comparison: AuthnContextComparison::Exact,
            }),
            scoping: None,
            force_authn: Some(true),
            is_passive: None,
            assertion_consumer_service_index: None,
            assertion_consumer_service_url: Some("https://sp.example.com/acs/post".to_string()),
            protocol_binding: Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".to_string()),
            attribute_consuming_service_index: None,
            provider_name: Some("Test SP".to_string()),
            extensions: None,
        }
    }

    #[test]
    fn test_process_authn_request() {
        let request = make_authn_request();
        let sp_meta = make_sp_metadata();
        let result = process_authn_request(&request, &sp_meta, false).unwrap();

        assert_eq!(result.request_id, "_req123");
        assert_eq!(result.sp_entity_id, "https://sp.example.com");
        assert_eq!(result.acs_url, "https://sp.example.com/acs/post");
        assert!(result.force_authn);
        assert!(!result.is_passive);
        assert_eq!(
            result.requested_name_id_format,
            Some(constants::NAMEID_EMAIL.to_string())
        );
        assert!(result.allow_create);
        assert_eq!(result.requested_authn_context_class_refs.len(), 1);
    }

    #[test]
    fn requested_subject_reads_the_principal_named_in_subject() {
        use crate::core::assertion::name_id::NameIdOrEncryptedId;
        let name_id = NameId {
            value: "alice".to_string(),
            format: Some(constants::NAMEID_UNSPECIFIED.to_string()),
            name_qualifier: None,
            sp_name_qualifier: None,
            sp_provided_id: None,
        };
        let mut request = make_authn_request();

        // No Subject at all.
        request.subject = None;
        assert!(request.requested_subject().is_none());
        assert!(request.requested_subject_name_id().is_none());

        // A Subject that names no principal.
        request.subject = Some(Subject {
            name_id: None,
            subject_confirmations: vec![],
        });
        assert!(request.requested_subject().is_none());

        // A plaintext NameID.
        request.subject = Some(Subject {
            name_id: Some(NameIdOrEncryptedId::NameId(name_id.clone())),
            subject_confirmations: vec![],
        });
        assert_eq!(request.requested_subject_name_id(), Some(&name_id));
        assert!(matches!(
            request.requested_subject(),
            Some(NameIdOrEncryptedId::NameId(_))
        ));
    }

    #[test]
    fn an_encrypted_requested_subject_is_not_mistaken_for_no_subject() {
        use crate::core::assertion::name_id::{EncryptedId, NameIdOrEncryptedId};
        let mut request = make_authn_request();
        request.subject = Some(Subject {
            name_id: Some(NameIdOrEncryptedId::EncryptedId(EncryptedId {
                raw: b"<saml:EncryptedID/>".to_vec(),
            })),
            subject_confirmations: vec![],
        });
        // It cannot be read as a plaintext NameID...
        assert!(request.requested_subject_name_id().is_none());
        // ...but the request does name a principal, and the caller can tell.
        assert!(matches!(
            request.requested_subject(),
            Some(NameIdOrEncryptedId::EncryptedId(_))
        ));
    }

    #[test]
    fn test_process_authn_request_rejects_subject_confirmation() {
        let mut request = make_authn_request();
        request.subject = Some(Subject {
            name_id: None,
            subject_confirmations: vec![SubjectConfirmation {
                method: "urn:oasis:names:tc:SAML:2.0:cm:bearer".to_string(),
                name_id: None,
                subject_confirmation_data: None,
            }],
        });
        assert!(matches!(
            process_authn_request(&request, &make_sp_metadata(), false),
            Err(ProfileError::SubjectConfirmationInAuthnRequest)
        ));

        // A Subject that carries no confirmation is not refused by this rule.
        request.subject = Some(Subject {
            name_id: None,
            subject_confirmations: vec![],
        });
        assert!(process_authn_request(&request, &make_sp_metadata(), false).is_ok());
    }

    #[test]
    fn test_process_authn_request_rejects_an_empty_requested_authn_context() {
        let mut request = make_authn_request();
        request.requested_authn_context = Some(RequestedAuthnContext {
            authn_context_class_refs: vec![],
            authn_context_decl_refs: vec![],
            comparison: AuthnContextComparison::Exact,
        });
        assert!(matches!(
            process_authn_request(&request, &make_sp_metadata(), false),
            Err(ProfileError::EmptyRequestedAuthnContext)
        ));

        // An absent element is a different thing: no constraint.
        request.requested_authn_context = None;
        let result = process_authn_request(&request, &make_sp_metadata(), false).unwrap();
        assert!(result.requested_authn_context_class_refs.is_empty());
        assert!(result.requested_authn_context_decl_refs.is_empty());
        assert!(result.authn_context_comparison.is_none());
    }

    #[test]
    fn test_process_authn_request_keeps_declaration_refs() {
        let mut request = make_authn_request();
        request.requested_authn_context = Some(RequestedAuthnContext {
            authn_context_class_refs: vec![],
            authn_context_decl_refs: vec!["urn:example:decl".to_string()],
            comparison: AuthnContextComparison::Exact,
        });
        let result = process_authn_request(&request, &make_sp_metadata(), false).unwrap();
        assert!(result.requested_authn_context_class_refs.is_empty());
        assert_eq!(
            result.requested_authn_context_decl_refs,
            vec!["urn:example:decl".to_string()],
            "a declaration-only constraint must survive processing"
        );
    }

    const POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    const REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    const ARTIFACT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";

    /// `make_sp_metadata()` (POST default at index 0, Redirect at index 1) plus
    /// an Artifact endpoint at index 2 and the POST location also registered
    /// under Artifact at index 3.
    fn metadata_with_artifact() -> SpSsoDescriptor {
        let mut sp = make_sp_metadata();
        sp.assertion_consumer_services.push(IndexedEndpoint::new(
            Endpoint::new(ARTIFACT, "https://sp.example.com/acs/artifact"),
            2,
        ));
        sp.assertion_consumer_services.push(IndexedEndpoint::new(
            Endpoint::new(ARTIFACT, "https://sp.example.com/acs/post"),
            3,
        ));
        sp
    }

    /// A request that names its ACS only through the given attributes.
    fn acs_request(url: Option<&str>, index: Option<u16>, binding: Option<&str>) -> AuthnRequest {
        let mut request = make_authn_request();
        request.assertion_consumer_service_url = url.map(str::to_string);
        request.assertion_consumer_service_index = index;
        request.protocol_binding = binding.map(str::to_string);
        request
    }

    fn acs(request: &AuthnRequest) -> Result<(String, String), ProfileError> {
        process_authn_request(request, &metadata_with_artifact(), false)
            .map(|p| (p.acs_url, p.acs_binding))
    }

    #[test]
    fn an_acs_url_without_a_protocol_binding_uses_the_binding_it_is_registered_under() {
        // Used to assume HTTP-POST and fail with AcsUrlMismatch for a URL
        // registered only under another binding.
        let (url, binding) = acs(&acs_request(
            Some("https://sp.example.com/acs/artifact"),
            None,
            None,
        ))
        .unwrap();
        assert_eq!(url, "https://sp.example.com/acs/artifact");
        assert_eq!(binding, ARTIFACT);

        // Registered under several bindings: the first in metadata order,
        // unless the request names one.
        let post_url = Some("https://sp.example.com/acs/post");
        assert_eq!(acs(&acs_request(post_url, None, None)).unwrap().1, POST);
        assert_eq!(
            acs(&acs_request(post_url, None, Some(ARTIFACT))).unwrap().1,
            ARTIFACT
        );
    }

    #[test]
    fn an_acs_url_must_still_be_registered_with_the_requested_binding() {
        // The pair is one endpoint: the Redirect location is not registered
        // under POST, and an unregistered URL is never accepted.
        assert!(matches!(
            acs(&acs_request(
                Some("https://sp.example.com/acs/redirect"),
                None,
                Some(POST)
            )),
            Err(ProfileError::AcsUrlMismatch)
        ));
        assert!(matches!(
            acs(&acs_request(
                Some("https://evil.example.com/acs"),
                None,
                None
            )),
            Err(ProfileError::AcsUrlMismatch)
        ));
    }

    #[test]
    fn a_protocol_binding_alone_picks_the_default_endpoint_of_that_binding() {
        // Used to be ignored: the response went to the default (POST) endpoint
        // whatever binding the SP asked for.
        let (url, binding) = acs(&acs_request(None, None, Some(REDIRECT))).unwrap();
        assert_eq!(url, "https://sp.example.com/acs/redirect");
        assert_eq!(binding, REDIRECT);
        assert_eq!(
            acs(&acs_request(None, None, Some(ARTIFACT))).unwrap().0,
            "https://sp.example.com/acs/artifact",
            "lowest index among the Artifact endpoints"
        );
        // Nothing requested: the SP's default, as before.
        assert_eq!(acs(&acs_request(None, None, None)).unwrap().1, POST);
        // A binding with no registered endpoint is an error, not a fallback to
        // the default endpoint in a binding the SP did not ask for.
        assert!(matches!(
            acs(&acs_request(
                None,
                None,
                Some("urn:example:no-such-binding")
            )),
            Err(ProfileError::NoAcsEndpoint(_))
        ));
    }

    #[test]
    fn an_acs_index_and_a_protocol_binding_must_agree() {
        assert_eq!(
            acs(&acs_request(None, Some(1), None)).unwrap().1,
            REDIRECT,
            "index alone is unchanged"
        );
        assert_eq!(
            acs(&acs_request(None, Some(1), Some(REDIRECT))).unwrap().1,
            REDIRECT
        );
        assert!(matches!(
            acs(&acs_request(None, Some(1), Some(POST))),
            Err(ProfileError::AcsUrlMismatch)
        ));
        assert!(matches!(
            acs(&acs_request(None, Some(99), None)),
            Err(ProfileError::NoAcsEndpoint(_))
        ));
    }

    #[test]
    fn when_an_acs_url_and_index_are_both_given_the_url_wins_as_in_pysaml2() {
        let (url, _) = acs(&acs_request(
            Some("https://sp.example.com/acs/post"),
            Some(1),
            None,
        ))
        .unwrap();
        assert_eq!(url, "https://sp.example.com/acs/post");
    }

    #[test]
    fn test_process_authn_request_acs_url_mismatch() {
        let mut request = make_authn_request();
        request.assertion_consumer_service_url = Some("https://evil.example.com/acs".to_string());
        let sp_meta = make_sp_metadata();
        let result = process_authn_request(&request, &sp_meta, false);
        assert!(matches!(result, Err(ProfileError::AcsUrlMismatch)));
    }

    #[test]
    fn test_process_authn_request_by_index() {
        let mut request = make_authn_request();
        request.assertion_consumer_service_url = None;
        request.protocol_binding = None;
        request.assertion_consumer_service_index = Some(1);
        let sp_meta = make_sp_metadata();
        let result = process_authn_request(&request, &sp_meta, false).unwrap();
        assert_eq!(result.acs_url, "https://sp.example.com/acs/redirect");
    }

    #[test]
    fn test_process_authn_request_default_acs() {
        let mut request = make_authn_request();
        request.assertion_consumer_service_url = None;
        request.protocol_binding = None;
        request.assertion_consumer_service_index = None;
        let sp_meta = make_sp_metadata();
        let result = process_authn_request(&request, &sp_meta, false).unwrap();
        assert_eq!(result.acs_url, "https://sp.example.com/acs/post");
    }

    #[test]
    fn test_process_authn_request_missing_issuer() {
        let mut request = make_authn_request();
        request.base.issuer = None;
        let sp_meta = make_sp_metadata();
        let result = process_authn_request(&request, &sp_meta, false);
        assert!(matches!(result, Err(ProfileError::MissingIssuer)));
    }

    /// Verifies that an ACS URL is accepted only with its registered binding.
    #[test]
    fn test_process_authn_request_rejects_binding_not_registered_for_url() {
        let mut request = make_authn_request();
        request.protocol_binding =
            Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect".to_string());
        let sp_meta = make_sp_metadata();
        assert!(matches!(
            process_authn_request(&request, &sp_meta, false),
            Err(ProfileError::AcsUrlMismatch)
        ));
    }

    /// Verifies enforcement of the SP metadata `AuthnRequestsSigned` policy.
    #[test]
    fn test_process_authn_request_enforces_metadata_signature_policy() {
        let request = make_authn_request();
        let mut sp_meta = make_sp_metadata();
        sp_meta.authn_requests_signed = Some(true);

        assert!(matches!(
            process_authn_request(&request, &sp_meta, false),
            Err(ProfileError::AuthnRequestSignatureRequired)
        ));
        assert!(process_authn_request(&request, &sp_meta, true).is_ok());
    }

    /// `create_response` is infallible, so a lifetime it cannot add to the issue
    /// instant saturates at the last date an xs:dateTime can carry. It used to panic, and above
    /// `i64::MAX` the `as i64` cast wrapped negative, minting an expired assertion.
    #[test]
    fn test_create_response_saturates_an_unrepresentable_lifetime() {
        let now = Timestamp::now();
        let name_id = NameId {
            value: "user@example.com".to_string(),
            format: Some(constants::NAMEID_EMAIL.to_string()),
            name_qualifier: None,
            sp_name_qualifier: None,
            sp_provided_id: None,
        };
        for seconds in [9_000_000_000_000_u64, i64::MAX as u64, u64::MAX] {
            let options = ResponseOptions {
                idp_entity_id: "https://idp.example.com".to_string(),
                in_response_to: Some("_req123".to_string()),
                sp_entity_id: "https://sp.example.com".to_string(),
                acs_url: "https://sp.example.com/acs".to_string(),
                assertion_lifetime_seconds: seconds,
                session_index: None,
                session_not_on_or_after: None,
                authn_context_class_ref: Some(constants::AUTHN_CONTEXT_PASSWORD.to_string()),
                client_address: None,
                attributes: vec![],
                authenticating_authorities: vec![],
            };
            let response = create_response(&options, &name_id, ResponseTimes::at(now));
            let conditions = response.assertions[0].conditions.as_ref().unwrap();
            assert_eq!(
                conditions.not_on_or_after,
                Some(latest_wire_instant()),
                "{seconds} seconds"
            );

            // The saturated date has to survive the document round trip as a valid xs:dateTime.
            let xml = response.to_xml_string().unwrap();
            assert!(
                xml.contains(r#"NotOnOrAfter="9999-12-30T22:00:00Z""#),
                "{xml}"
            );
            let doc = crate::xml::parse_secure(&xml).unwrap();
            let parsed = crate::xml::deserialize::parse_saml::<
                crate::core::protocol::response::ResponseRef<'_>,
            >(&doc)
            .unwrap()
            .to_owned();
            assert_eq!(
                parsed.assertions[0]
                    .conditions
                    .as_ref()
                    .unwrap()
                    .not_on_or_after,
                Some(latest_wire_instant()),
                "{seconds} seconds, after a round trip"
            );
        }
        // An ordinary lifetime is unaffected.
        let options = ResponseOptions {
            idp_entity_id: "https://idp.example.com".to_string(),
            in_response_to: None,
            sp_entity_id: "https://sp.example.com".to_string(),
            acs_url: "https://sp.example.com/acs".to_string(),
            assertion_lifetime_seconds: 300,
            session_index: None,
            session_not_on_or_after: None,
            authn_context_class_ref: Some(constants::AUTHN_CONTEXT_PASSWORD.to_string()),
            client_address: None,
            attributes: vec![],
            authenticating_authorities: vec![],
        };
        let response = create_response(&options, &name_id, ResponseTimes::at(now));
        assert_eq!(
            response.assertions[0]
                .conditions
                .as_ref()
                .unwrap()
                .not_on_or_after,
            Some(now + SignedDuration::from_secs(300))
        );
    }

    #[test]
    fn test_create_response() {
        let now = Timestamp::now();
        let options = ResponseOptions {
            idp_entity_id: "https://idp.example.com".to_string(),
            in_response_to: Some("_req123".to_string()),
            sp_entity_id: "https://sp.example.com".to_string(),
            acs_url: "https://sp.example.com/acs".to_string(),
            assertion_lifetime_seconds: 300,
            session_index: Some("_sess1".to_string()),
            session_not_on_or_after: Some(now + SignedDuration::from_hours(8)),
            authn_context_class_ref: Some(constants::AUTHN_CONTEXT_PASSWORD.to_string()),
            client_address: Some("192.168.1.100".to_string()),
            attributes: vec![Attribute {
                name: "email".to_string(),
                name_format: None,
                friendly_name: None,
                values: vec![],
            }],
            authenticating_authorities: vec![],
        };
        let name_id = NameId {
            value: "user@example.com".to_string(),
            format: Some(constants::NAMEID_EMAIL.to_string()),
            name_qualifier: None,
            sp_name_qualifier: None,
            sp_provided_id: None,
        };

        let response = create_response(&options, &name_id, ResponseTimes::at(now));

        // Check Response
        assert!(response.base.status.is_success());
        assert_eq!(response.base.in_response_to, Some("_req123".to_string()));
        assert_eq!(
            response.base.destination,
            Some("https://sp.example.com/acs".to_string())
        );
        assert_eq!(
            response.base.issuer.as_ref().unwrap().value,
            "https://idp.example.com"
        );

        // Check Assertion
        assert_eq!(response.assertions.len(), 1);
        let assertion = &response.assertions[0];
        assert_eq!(assertion.issuer.value, "https://idp.example.com");

        // Check Subject with bearer confirmation
        let subject = assertion.subject.as_ref().unwrap();
        assert_eq!(subject.subject_confirmations.len(), 1);
        let conf = &subject.subject_confirmations[0];
        assert_eq!(conf.method, constants::CM_BEARER);
        let data = conf.subject_confirmation_data.as_ref().unwrap();
        assert_eq!(
            data.recipient,
            Some("https://sp.example.com/acs".to_string())
        );
        assert_eq!(data.in_response_to, Some("_req123".to_string()));

        // Check Conditions
        let conditions = assertion.conditions.as_ref().unwrap();
        assert_eq!(conditions.audience_restrictions.len(), 1);
        assert_eq!(
            conditions.audience_restrictions[0].audiences[0],
            "https://sp.example.com"
        );

        // Check AuthnStatement
        assert_eq!(assertion.authn_statements.len(), 1);
        let stmt = &assertion.authn_statements[0];
        assert_eq!(stmt.session_index, Some("_sess1".to_string()));
        assert_eq!(
            stmt.authn_context.authn_context_class_ref,
            Some(constants::AUTHN_CONTEXT_PASSWORD.to_string())
        );

        // Check AttributeStatement
        assert_eq!(assertion.attribute_statements.len(), 1);
        assert_eq!(assertion.attribute_statements[0].attributes.len(), 1);

        // ResponseTimes::at collapses both instants to `now`.
        assert_eq!(stmt.authn_instant, now);
        assert_eq!(assertion.issue_instant, now);
    }

    #[test]
    fn test_create_response_distinct_authn_instant() {
        // A reused SSO session: the principal authenticated earlier than the
        // response is generated. AuthnInstant must reflect the earlier time
        // while every issue/validity instant tracks document generation.
        let issued = Timestamp::now();
        let authenticated = issued - SignedDuration::from_hours(2);
        let options = ResponseOptions {
            idp_entity_id: "https://idp.example.com".to_string(),
            in_response_to: Some("_req123".to_string()),
            sp_entity_id: "https://sp.example.com".to_string(),
            acs_url: "https://sp.example.com/acs".to_string(),
            assertion_lifetime_seconds: 300,
            session_index: Some("_sess1".to_string()),
            session_not_on_or_after: None,
            authn_context_class_ref: Some(constants::AUTHN_CONTEXT_PASSWORD.to_string()),
            client_address: None,
            attributes: vec![],
            authenticating_authorities: vec![],
        };
        let name_id = NameId {
            value: "user@example.com".to_string(),
            format: Some(constants::NAMEID_EMAIL.to_string()),
            name_qualifier: None,
            sp_name_qualifier: None,
            sp_provided_id: None,
        };

        let response = create_response(
            &options,
            &name_id,
            ResponseTimes {
                issue_instant: issued,
                authn_instant: authenticated,
            },
        );

        let assertion = &response.assertions[0];
        // Document/validity instants track generation time.
        assert_eq!(response.base.issue_instant, issued);
        assert_eq!(assertion.issue_instant, issued);
        let conditions = assertion.conditions.as_ref().unwrap();
        assert_eq!(conditions.not_before, Some(issued));
        assert_eq!(
            conditions.not_on_or_after,
            Some(issued + SignedDuration::from_secs(300))
        );
        // AuthnInstant reflects the (earlier) authentication time.
        assert_eq!(assertion.authn_statements[0].authn_instant, authenticated);
    }

    #[test]
    fn test_create_error_response() {
        let now = Timestamp::now();
        let status = Status::with_sub_status(
            constants::STATUS_REQUESTER,
            constants::STATUS_INVALID_NAMEID_POLICY,
            Some("Unsupported NameIDPolicy".to_string()),
        );
        let resp = create_error_response(
            "https://idp.example.com",
            Some("_req123"),
            "https://sp.example.com/acs",
            status,
            now,
        );

        assert!(resp.assertions.is_empty());
        assert!(resp.encrypted_assertions.is_empty());
        assert!(!resp.base.status.is_success());
        assert_eq!(resp.base.in_response_to, Some("_req123".to_string()));
        assert_eq!(
            resp.base.destination,
            Some("https://sp.example.com/acs".to_string())
        );
        assert_eq!(
            resp.base.issuer.as_ref().unwrap().value,
            "https://idp.example.com"
        );
        assert_eq!(
            resp.base
                .status
                .status_code
                .sub_status
                .as_ref()
                .unwrap()
                .value,
            constants::STATUS_INVALID_NAMEID_POLICY
        );
    }

    #[test]
    fn test_create_unsolicited_response() {
        let now = Timestamp::now();
        let name_id = NameId {
            value: "user@example.com".to_string(),
            format: Some(constants::NAMEID_EMAIL.to_string()),
            name_qualifier: None,
            sp_name_qualifier: None,
            sp_provided_id: None,
        };

        let response = create_unsolicited_response(
            "https://idp.example.com",
            "https://sp.example.com",
            "https://sp.example.com/acs",
            &name_id,
            &[],
            Some(constants::AUTHN_CONTEXT_PASSWORD),
            300,
            Some("_sess1"),
            None,
            None,
            ResponseTimes::at(now),
        );

        // No InResponseTo for unsolicited
        assert!(response.base.in_response_to.is_none());
        assert!(response.base.status.is_success());

        // Assertion has no InResponseTo in SubjectConfirmationData
        let assertion = &response.assertions[0];
        let conf = &assertion.subject.as_ref().unwrap().subject_confirmations[0];
        assert!(conf
            .subject_confirmation_data
            .as_ref()
            .unwrap()
            .in_response_to
            .is_none());
    }

    const RSA_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    #[test]
    fn test_signature_template_contents() {
        let tmpl = signature_template("_a1", "CERTB64", RSA_SHA256_URI);
        // References the target id, advertises the requested SignatureMethod and
        // SHA-256 digest, the enveloped + exc-c14n transforms, empty value
        // placeholders to fill, and embeds the certificate.
        assert!(tmpl.contains(r##"<ds:Reference URI="#_a1">"##));
        assert!(tmpl.contains(&format!(
            r#"<ds:SignatureMethod Algorithm="{RSA_SHA256_URI}"/>"#
        )));
        assert!(tmpl.contains("xmlenc#sha256"));
        assert!(tmpl.contains("enveloped-signature"));
        assert!(tmpl.contains("<ds:DigestValue/>"));
        assert!(tmpl.contains("<ds:SignatureValue/>"));
        assert!(tmpl.contains("<ds:X509Certificate>CERTB64</ds:X509Certificate>"));
    }

    #[test]
    fn an_unsigned_response_does_not_consult_the_signer_for_algorithms() {
        use std::sync::Arc;

        struct Token;
        impl kryptering::Signer for Token {
            fn algorithm(&self) -> kryptering::SignatureAlgorithm {
                kryptering::SignatureAlgorithm::RsaPkcs1v15(kryptering::HashAlgorithm::Sha256)
            }
            fn sign(&self, _data: &[u8]) -> kryptering::Result<Vec<u8>> {
                unreachable!("not used by this test")
            }
        }
        let signer =
            SamlSigner::with_hsm_signer(crate::crypto::KeysManager::new(), Arc::new(Token));
        let algorithms = SigningAlgorithms {
            signature: Some(crate::crypto::SignatureMethod::RsaSha512),
            digest: None,
        };
        let xml = "<r/>";

        // Nothing to sign: a preference the token cannot honour is irrelevant.
        assert_eq!(
            sign_response_xml_with(xml, &signer, "CERT", "_r", None, false, false, &algorithms)
                .unwrap(),
            xml
        );
        // Asking for a signature does reach the mismatch.
        assert!(
            sign_response_xml_with(xml, &signer, "CERT", "_r", None, false, true, &algorithms)
                .is_err()
        );
    }

    #[test]
    fn test_signature_template_with_digest_uses_the_requested_digest() {
        let tmpl = signature_template_with_digest(
            "_a1",
            "CERTB64",
            RSA_SHA256_URI,
            DigestMethod::Sha512.uri(),
        );
        assert!(tmpl.contains(&format!(
            r#"<ds:DigestMethod Algorithm="{}"/>"#,
            DigestMethod::Sha512.uri()
        )));
        assert!(
            !tmpl.contains("xmlenc#sha256"),
            "the SHA-256 default must not leak into a SHA-512 template"
        );
        // The plain constructor still emits SHA-256.
        assert!(signature_template("_a1", "CERTB64", RSA_SHA256_URI).contains("xmlenc#sha256"));
    }

    #[test]
    fn test_signature_template_escapes_inputs() {
        // Hostile inputs in attribute (id, sig_alg) and text (cert) contexts must
        // be entity-escaped, not interpolated raw, so they cannot break out of the
        // attribute/element or inject markup.
        let tmpl = signature_template(r#"a"&<b"#, "cert&<value", r#"urn:alg"><evil/>"#);
        // The dangerous characters from every input are escaped, so none of the
        // raw forms survive to break out of their attribute/text context or
        // inject markup. (We assert on the escaped substrings rather than whole
        // attribute values, which keeps the test robust to exactly how `>` is
        // rendered - it is legal unescaped inside an attribute.)
        assert!(tmpl.contains("&quot;"), "quote escaped");
        assert!(tmpl.contains("&amp;"), "ampersand escaped");
        assert!(tmpl.contains("&lt;"), "less-than escaped");
        // No input's raw `"` (which would close an attribute) or `<` (which would
        // open an element) leaked through.
        assert!(
            !tmpl.contains(r##"URI="#a""##),
            "raw quote did not break out of the id attribute"
        );
        assert!(
            !tmpl.contains("<evil/>"),
            "raw injected element did not survive"
        );
        assert!(!tmpl.contains("cert&<"), "raw cert text was not escaped");
    }

    #[test]
    fn test_insert_signature_after_issuer_assertion() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1">"#,
            "<saml:Issuer>idp</saml:Issuer><samlp:Status/>",
            r#"<saml:Assertion ID="_a1"><saml:Issuer>idp</saml:Issuer>"#,
            "<saml:Subject/></saml:Assertion></samlp:Response>",
        );
        let out = insert_signature_after_issuer(
            xml,
            namespace::SAML_ASSERTION_NS,
            "Assertion",
            "_a1",
            "<SIG/>",
        )
        .unwrap();
        // The signature lands after the ASSERTION's Issuer (the second one) and
        // before the Subject - schema-correct ordering, not as the first child.
        assert!(out.contains(
            r#"<saml:Assertion ID="_a1"><saml:Issuer>idp</saml:Issuer><SIG/><saml:Subject/>"#
        ));
        // The response-level Issuer is left untouched.
        assert!(out.contains("<saml:Issuer>idp</saml:Issuer><samlp:Status/>"));
    }

    #[test]
    fn test_insert_signature_targets_assertion_by_id() {
        // Two assertions: the signature must land in the one whose ID matches the
        // reference, not in the first <saml:Assertion> encountered.
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1">"#,
            "<saml:Issuer>idp</saml:Issuer><samlp:Status/>",
            r#"<saml:Assertion ID="_a1"><saml:Issuer>idp</saml:Issuer><saml:Subject/></saml:Assertion>"#,
            r#"<saml:Assertion ID="_a2"><saml:Issuer>idp</saml:Issuer><saml:Subject/></saml:Assertion>"#,
            "</samlp:Response>",
        );
        let out = insert_signature_after_issuer(
            xml,
            namespace::SAML_ASSERTION_NS,
            "Assertion",
            "_a2",
            "<SIG/>",
        )
        .unwrap();
        // Second assertion got the signature ...
        assert!(out.contains(
            r#"<saml:Assertion ID="_a2"><saml:Issuer>idp</saml:Issuer><SIG/><saml:Subject/>"#
        ));
        // ... and the first one was left untouched.
        assert!(out
            .contains(r#"<saml:Assertion ID="_a1"><saml:Issuer>idp</saml:Issuer><saml:Subject/>"#));
    }

    #[test]
    fn test_insert_signature_unknown_id_errors() {
        let xml = concat!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1">"#,
            "<saml:Issuer>idp</saml:Issuer><saml:Subject/></saml:Assertion>",
        );
        let err = insert_signature_after_issuer(
            xml,
            namespace::SAML_ASSERTION_NS,
            "Assertion",
            "_nope",
            "<SIG/>",
        )
        .unwrap_err();
        assert!(err.to_string().contains(r#"ID="_nope""#));
    }

    #[test]
    fn test_insert_signature_after_issuer_response() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1">"#,
            "<saml:Issuer>idp</saml:Issuer><samlp:Status/></samlp:Response>",
        );
        let out = insert_signature_after_issuer(
            xml,
            namespace::SAML_PROTOCOL_NS,
            "Response",
            "_r1",
            "<SIG/>",
        )
        .unwrap();
        assert!(out.contains("<saml:Issuer>idp</saml:Issuer><SIG/><samlp:Status/>"));
    }

    #[test]
    fn test_insert_signature_missing_element_errors() {
        let xml = concat!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" "#,
            r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1">"#,
            "<saml:Issuer>idp</saml:Issuer></samlp:Response>",
        );
        let err = insert_signature_after_issuer(
            xml,
            namespace::SAML_ASSERTION_NS,
            "Assertion",
            "_a1",
            "<SIG/>",
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot find <Assertion>"));
    }
}

#[cfg(test)]
mod request_signature_tests {
    use super::*;
    use crate::bindings::redirect::{
        redirect_decode, redirect_encode, RedirectDecoded, RedirectEncodeParams,
    };
    use crate::bindings::traits::HttpRequest;
    use crate::crypto::{keys::loader, KeyUsage, KeysManager, SamlSigner, SamlVerifier};

    const CERT: &str = include_str!("../../../tests/fixtures/enc-cert.pem");
    const KEY: &str = include_str!("../../../tests/fixtures/enc-key.pem");
    const REQUEST_ID: &str = "_req1";
    const SIG_ALG: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    fn signer() -> SamlSigner {
        let mut key = loader::load_pem_auto(KEY.as_bytes(), None).unwrap();
        key.usage = KeyUsage::Sign;
        let mut keys = KeysManager::new();
        keys.add_key(key);
        SamlSigner::new(keys)
    }

    fn verifier_for(cert_pem: &str) -> SamlVerifier {
        let mut key = loader::load_pem_auto(cert_pem.as_bytes(), None).unwrap();
        key.usage = KeyUsage::Verify;
        let mut keys = KeysManager::new();
        keys.add_key(key);
        let mut verifier = SamlVerifier::new(keys);
        verifier.set_skip_time_checks(true);
        verifier
    }

    fn cert_b64() -> String {
        CERT.lines()
            .filter(|line| !line.starts_with("-----"))
            .collect()
    }

    fn unsigned_request(extra: &str) -> String {
        format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{REQUEST_ID}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://sp.example.test</saml:Issuer>{extra}</samlp:AuthnRequest>"#
        )
    }

    /// An AuthnRequest with an enveloped signature over `reference_id`.
    fn signed_request(reference_id: &str, extra_after: &str) -> String {
        let sig = signature_template(reference_id, &cert_b64(), SIG_ALG);
        let xml = unsigned_request(&format!("{sig}{extra_after}"));
        signer().sign_enveloped(&xml).unwrap()
    }

    struct RedirectRequest(String);

    impl HttpRequest for RedirectRequest {
        fn method(&self) -> &str {
            "GET"
        }
        fn url(&self) -> &str {
            &self.0
        }
        fn query_param(&self, name: &str) -> Option<&str> {
            let (_, query) = self.0.split_once('?')?;
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        }
        fn form_param(&self, _name: &str) -> Option<&str> {
            None
        }
        fn header(&self, _name: &str) -> Option<&str> {
            None
        }
        fn body(&self) -> &[u8] {
            &[]
        }
        fn remote_addr(&self) -> Option<&str> {
            None
        }
    }

    fn redirect_request(xml: &str, sign: bool) -> RedirectDecoded {
        let signer = signer();
        let url = redirect_encode(&RedirectEncodeParams {
            saml_xml: xml.as_bytes(),
            is_request: true,
            destination: "https://idp.example.test/sso",
            relay_state: None,
            signer: sign.then_some((&signer, SIG_ALG)),
        })
        .unwrap();
        redirect_decode(&RedirectRequest(url)).unwrap()
    }

    #[test]
    fn unsigned_request_is_not_authenticated_but_not_an_error() {
        let xml = unsigned_request("");
        let verified = verify_request_signatures(Some(&verifier_for(CERT)), None, &xml, REQUEST_ID);
        assert!(!verified.unwrap());
    }

    #[test]
    fn enveloped_signature_over_the_request_authenticates() {
        let xml = signed_request(REQUEST_ID, "");
        let verified = verify_request_signatures(Some(&verifier_for(CERT)), None, &xml, REQUEST_ID);
        assert!(verified.unwrap());
    }

    #[test]
    fn tampered_signed_request_is_rejected() {
        let xml = signed_request(REQUEST_ID, "").replace("sp.example.test", "evil.example.test");
        assert!(
            verify_request_signatures(Some(&verifier_for(CERT)), None, &xml, REQUEST_ID).is_err()
        );
    }

    #[test]
    fn signature_by_another_key_is_rejected() {
        let other = include_str!("../../../tests/fixtures/ec256-cert.pem");
        let xml = signed_request(REQUEST_ID, "");
        assert!(
            verify_request_signatures(Some(&verifier_for(other)), None, &xml, REQUEST_ID).is_err()
        );
    }

    #[test]
    fn valid_signature_over_a_different_id_than_the_consumed_one_is_rejected() {
        // The signature is valid and covers `_req1`, but the caller consumes a
        // request whose ID is `_other`: the binding check must refuse it.
        let xml = signed_request(REQUEST_ID, "");
        let err = verify_request_signatures(Some(&verifier_for(CERT)), None, &xml, "_other")
            .expect_err("a signature over another ID must not authenticate");
        assert!(
            err.to_string().contains("did not reference the message"),
            "rejected for the wrong reason: {err}"
        );
    }

    #[test]
    fn signature_over_a_sibling_object_is_rejected() {
        // A real signature over `_other`, a sibling of the Signature, while the
        // consumed request is `_req1`.
        let xml = signed_request("_other", r#"<x ID="_other"/>"#);
        let verified = verify_request_signatures(Some(&verifier_for(CERT)), None, &xml, REQUEST_ID);
        assert!(verified.is_err(), "unbound signature must not authenticate");
    }

    #[test]
    fn signed_redirect_authenticates() {
        let decoded = redirect_request(&unsigned_request(""), true);
        let verified = verify_request_signatures(
            Some(&verifier_for(CERT)),
            Some(&decoded),
            &unsigned_request(""),
            REQUEST_ID,
        );
        assert!(verified.unwrap());
    }

    #[test]
    fn unsigned_redirect_is_not_authenticated() {
        let decoded = redirect_request(&unsigned_request(""), false);
        let verified = verify_request_signatures(
            Some(&verifier_for(CERT)),
            Some(&decoded),
            &unsigned_request(""),
            REQUEST_ID,
        );
        assert!(!verified.unwrap());
    }

    #[test]
    fn tampered_redirect_signature_is_rejected() {
        let mut decoded = redirect_request(&unsigned_request(""), true);
        let signature = decoded.signature.as_mut().unwrap();
        signature[0] ^= 0xff;
        let verified = verify_request_signatures(
            Some(&verifier_for(CERT)),
            Some(&decoded),
            &unsigned_request(""),
            REQUEST_ID,
        );
        assert!(verified.is_err());
    }

    #[test]
    fn redirect_signature_without_sig_alg_is_rejected() {
        let mut decoded = redirect_request(&unsigned_request(""), true);
        decoded.sig_alg = None;
        let verified = verify_request_signatures(
            Some(&verifier_for(CERT)),
            Some(&decoded),
            &unsigned_request(""),
            REQUEST_ID,
        );
        assert!(verified.is_err());
    }

    #[test]
    fn valid_redirect_does_not_excuse_an_invalid_xml_signature() {
        let decoded = redirect_request(&unsigned_request(""), true);
        let tampered =
            signed_request(REQUEST_ID, "").replace("sp.example.test", "evil.example.test");
        let verified = verify_request_signatures(
            Some(&verifier_for(CERT)),
            Some(&decoded),
            &tampered,
            REQUEST_ID,
        );
        assert!(verified.is_err());
    }

    /// A request signed over its own ID *and* an external `cid:` reference, whose
    /// digest the verifier does not compute itself.
    fn signed_request_with_unverified_cid_reference() -> String {
        let sig = signature_template(REQUEST_ID, &cert_b64(), SIG_ALG).replace(
            "</ds:SignedInfo>",
            r##"<ds:Reference URI="cid:attachment"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo>"##,
        );
        signer().sign_enveloped(&unsigned_request(&sig)).unwrap()
    }

    #[test]
    fn a_signature_with_an_unverified_reference_digest_is_rejected() {
        // By default the verifier refuses such a signature itself.
        let xml = signed_request_with_unverified_cid_reference();
        assert!(
            verify_request_signatures(Some(&verifier_for(CERT)), None, &xml, REQUEST_ID).is_err()
        );

        // A caller can relax that on its verifier (other protocols need to). This
        // function must still refuse the request: first show that the relaxed
        // verifier accepts the document, so the case really reaches our own check.
        let mut relaxed = verifier_for(CERT);
        relaxed.set_require_reference_digests(false);
        // The default transform policy refuses the `cid:` URI before the digest
        // question arises, so relax that too.
        relaxed.set_transform_policy(crate::crypto::TransformPolicy::permissive());
        let results = relaxed.verify_all_enveloped(&xml).unwrap();
        assert!(results.iter().all(|r| r.is_valid()));
        assert!(results.iter().any(|r| r.has_unverified_references()));

        let err = verify_request_signatures(Some(&relaxed), None, &xml, REQUEST_ID)
            .expect_err("an unverified reference digest must not authenticate a request");
        assert!(
            err.to_string().contains("digest was not verified"),
            "rejected for the wrong reason: {err}"
        );
    }

    #[test]
    fn without_a_key_an_unsigned_request_is_not_authenticated() {
        let xml = unsigned_request("");
        assert!(!verify_request_signatures(None, None, &xml, REQUEST_ID).unwrap());
    }

    #[test]
    fn without_a_key_a_signed_request_is_refused() {
        let xml = signed_request(REQUEST_ID, "");
        assert!(verify_request_signatures(None, None, &xml, REQUEST_ID).is_err());
    }

    #[test]
    fn without_a_key_a_signed_redirect_is_refused() {
        let decoded = redirect_request(&unsigned_request(""), true);
        let verified =
            verify_request_signatures(None, Some(&decoded), &unsigned_request(""), REQUEST_ID);
        assert!(verified.is_err());
    }

    #[test]
    fn a_malformed_signature_nested_in_extensions_is_not_ignored_as_unsigned() {
        let nested = r#"<samlp:Extensions xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></samlp:Extensions>"#;
        let xml = unsigned_request(nested);
        for verifier in [Some(verifier_for(CERT)), None] {
            let verified = verify_request_signatures(verifier.as_ref(), None, &xml, REQUEST_ID);
            assert!(
                verified.is_err(),
                "a nested signature must not pass as unsigned"
            );
        }
    }

    #[test]
    fn reference_uri_covers_only_the_message_or_the_document_root() {
        // The three cases the old example-idp `request_reference_covers` test asserted
        // (finding #17 of the internal security report), plus the neighbours.
        assert!(reference_uri_covers("#_req-123", "_req-123"));
        assert!(reference_uri_covers("", "_req-123"), "the document root");
        assert!(!reference_uri_covers("#_other-object", "_req-123"));
        // A reference to an absolute URI is a detached reference, never the request.
        assert!(!reference_uri_covers(
            "https://attacker.example/signed",
            "_req-123"
        ));
        assert!(!reference_uri_covers("_req-123", "_req-123"), "no # marker");
        assert!(!reference_uri_covers("cid:attachment", "_req-123"));
        assert!(!reference_uri_covers("#", "_req-123"));
    }

    #[test]
    fn a_signature_with_an_external_reference_does_not_authenticate_the_request() {
        // The signer refuses to produce one, so use a document that was not signed
        // by us: the verifier must not authenticate it, whatever the digest setting.
        let signature = format!(
            r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{SIG_ALG}"/><ds:Reference URI="https://attacker.example/signed"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature>"##
        );
        let xml = unsigned_request(&signature);
        for require_digests in [true, false] {
            let mut verifier = verifier_for(CERT);
            verifier.set_require_reference_digests(require_digests);
            let outcome = verify_request_signatures(Some(&verifier), None, &xml, REQUEST_ID);
            assert!(
                !matches!(outcome, Ok(true)),
                "an external reference authenticated the request (digests required: {require_digests})"
            );
        }
    }

    #[test]
    fn a_redirect_with_only_a_signature_input_is_an_error_not_unsigned() {
        let mut decoded = redirect_request(&unsigned_request(""), false);
        decoded.signature = None;
        decoded.sig_alg = None;
        decoded.signature_input = Some("SAMLRequest=x&SigAlg=y".to_string());
        let verified = verify_request_signatures(
            Some(&verifier_for(CERT)),
            Some(&decoded),
            &unsigned_request(""),
            REQUEST_ID,
        );
        assert!(verified.is_err(), "{verified:?}");
    }
}
