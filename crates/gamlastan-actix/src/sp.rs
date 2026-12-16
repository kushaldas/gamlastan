// Ready-to-use Service Provider (SP) handlers for actix-web.
//
// Provides handlers for the standard SAML SP endpoints:
// - Login initiation (create AuthnRequest and redirect/POST to IdP)
// - Assertion Consumer Service (receive and validate Response from IdP)
// - Logout initiation (create LogoutRequest)
// - Single Logout Service (receive and process LogoutRequest/Response)
// - Metadata generation
//
// Register all routes at once with `configure_sp()`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use actix_web::{web, HttpRequest, HttpResponse};
use jiff::Timestamp;

use gamlastan::bindings::redirect::RedirectEncodeParams;
use gamlastan::bindings::relay_state::RelayState;
use gamlastan::core::assertion::name_id::NameId;
use gamlastan::core::protocol::logout::{LogoutRequest, LogoutResponse};
use gamlastan::core::protocol::response::Response as SamlResponse;
use gamlastan::crypto::keys::loader;
use gamlastan::crypto::signer::SamlSigner;
use gamlastan::crypto::{KeysManager, SamlVerifier, VerifyResult};
use gamlastan::profiles::logout;
use gamlastan::profiles::sso::sp as sp_profile;
use gamlastan::profiles::sso::web_browser::{AuthnRequestOptions, AuthnResult};
use gamlastan::xml::serialize::SamlSerialize;
use gamlastan::xml::uppsala;

use crate::config::SpConfig;
use crate::error::SamlActixError;
use crate::extractors::SamlMessage;
use crate::responders::MetadataXml;

const AUTHN_STATE_COOKIE: &str = "__Host-gamlastan_authn_state";

/// SP signing context for signing requests in HTTP-Redirect binding.
///
/// Register as `web::Data<Arc<SpSigningContext>>`. If present, the SP login
/// handler signs Redirect AuthnRequests. The ready SP logout initiation handler
/// requires this context and fails closed rather than emitting an unsigned
/// LogoutRequest.
pub struct SpSigningContext {
    /// The SAML signer (wraps bergshamra).
    pub signer: SamlSigner,
    /// The signature algorithm URI (e.g., `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`).
    pub sig_algorithm: String,
}

impl SpSigningContext {
    /// Derive or validate the Redirect method against the active signing key.
    pub fn try_new(
        signer: SamlSigner,
        method: Option<gamlastan::crypto::SignatureMethod>,
    ) -> Result<Self, gamlastan::crypto::CryptoError> {
        let sig_algorithm = signer.signature_method_uri_for(method)?.to_string();
        Ok(Self {
            signer,
            sig_algorithm,
        })
    }
}

/// Participant identity obtained from the authenticated local SP session for
/// an SP-initiated LogoutRequest.
#[derive(Debug, Clone)]
pub struct SpLogoutTarget {
    /// The full federated NameID issued for the local session.
    pub name_id: NameId,
    /// SessionIndex values belonging to that same local session.
    pub session_indexes: Vec<String>,
}

/// Future returned by [`SloInitiationCallback`].
pub type SloInitiationCallbackFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SpLogoutTarget, SamlActixError>> + 'a>>;

/// Async callback that binds SP-initiated logout to the authenticated local
/// application session.
///
/// The ready route must not sign caller-supplied NameID or SessionIndex query
/// parameters. Applications register this callback as
/// `web::Data<SloInitiationCallback>` and return the federated identity stored
/// with the currently authenticated local session. Returning an error aborts
/// logout before a request ID is reserved or a signed message is emitted.
pub type SloInitiationCallback =
    Box<dyn for<'a> Fn(&'a HttpRequest) -> SloInitiationCallbackFuture<'a> + Send + Sync + 'static>;

/// The result returned by the ACS handler after validating a SAML Response.
///
/// Applications should use a custom ACS handler callback to convert this
/// into a session or JWT.
#[derive(Debug, Clone)]
pub struct SpAuthnResult {
    /// The validated authentication result with user attributes.
    pub authn: AuthnResult,
    /// The RelayState, if present (e.g., the URL the user was trying to access).
    pub relay_state: Option<String>,
}

/// Callback type for SP applications to handle a successful authentication.
///
/// The callback receives the authentication result and returns an actix-web response
/// (e.g., set session cookies and redirect).
pub type AcsCallback =
    Box<dyn Fn(SpAuthnResult, &HttpRequest) -> HttpResponse + Send + Sync + 'static>;

/// A verified SLO event for which the application must invalidate local state.
#[derive(Debug, Clone)]
pub enum SpLogoutEvent {
    /// An IdP-initiated request targeting the supplied federated subject and
    /// optional session indexes.
    IdpInitiated {
        /// The exact NameID carried by the verified request.
        name_id: gamlastan::core::assertion::name_id::NameIdOrEncryptedId,
        /// Session indexes the IdP requested be terminated.
        session_indexes: Vec<String>,
    },
    /// A verified response completed an SP-initiated logout.
    SpInitiatedComplete {
        /// The locally issued LogoutRequest ID consumed by correlation.
        in_response_to: String,
    },
}

/// Future returned by [`SloCallback`].
pub type SloCallbackFuture<'a> = Pin<Box<dyn Future<Output = Result<(), SamlActixError>> + 'a>>;

/// Async callback that invalidates the application's local session after SLO
/// protocol validation.
///
/// Protocol replay and correlation state is consumed atomically before the
/// callback is invoked and remains consumed if the callback fails. A failure
/// therefore prevents protocol success without making the same authenticated
/// SLO message reusable.
///
/// Register the exact boxed callback type as Actix application data:
///
/// ```rust,no_run
/// use actix_web::web;
/// use gamlastan_actix::SloCallback;
///
/// let callback: SloCallback = Box::new(|event, request| Box::pin(async move {
///     let _ = (event, request);
///     // Await durable local-session invalidation and return its Result.
///     // Never return Ok(()) while the local session is still valid.
///     todo!("invalidate the local application session")
/// }));
/// let callback_data = web::Data::new(callback);
/// // Register with `App::new().app_data(callback_data.clone())` before
/// // calling `configure_sp`.
/// ```
///
/// Actix application-data extraction is type-exact: register
/// `web::Data<SloCallback>`, not `web::Data<Arc<SloCallback>>`.
pub type SloCallback = Box<
    dyn for<'a> Fn(SpLogoutEvent, &'a HttpRequest) -> SloCallbackFuture<'a> + Send + Sync + 'static,
>;

async fn invalidate_local_sp_session(
    callback: Option<&SloCallback>,
    event: SpLogoutEvent,
    request: &HttpRequest,
) -> Result<(), SamlActixError> {
    let callback = callback.ok_or_else(|| {
        SamlActixError::Configuration(
            "SloCallback is required to invalidate the local SP session".into(),
        )
    })?;
    callback(event, request).await
}

/// Register all SP routes on the given service configuration.
///
/// Routes:
/// - `GET  /saml/login`    - Initiate SSO (redirect to IdP)
/// - `POST /saml/acs`      - Assertion Consumer Service
/// - `GET  /saml/logout`   - Initiate Single Logout
/// - `POST /saml/slo`      - Single Logout Service (receive from IdP)
/// - `GET  /saml/metadata` - SP Metadata
pub fn configure_sp(cfg: &mut web::ServiceConfig) {
    cfg.service(web::resource("/saml/login").route(web::get().to(sp_login)))
        .service(web::resource("/saml/acs").route(web::post().to(sp_acs)))
        .service(
            web::resource("/saml/logout")
                .route(web::get().to(sp_logout))
                .route(web::post().to(sp_logout)),
        )
        .service(
            web::resource("/saml/slo")
                .route(web::get().to(sp_slo))
                .route(web::post().to(sp_slo)),
        )
        .service(web::resource("/saml/metadata").route(web::get().to(sp_metadata)));
}

/// SP login handler: create an AuthnRequest and send the user to the IdP.
///
/// Query parameters:
/// - `RelayState` (optional): URL to redirect to after authentication
/// - `binding` (optional): "redirect" or "post" (default: redirect)
async fn sp_login(
    req: HttpRequest,
    config: web::Data<SpConfig>,
    signing_ctx: Option<web::Data<Arc<SpSigningContext>>>,
) -> Result<HttpResponse, SamlActixError> {
    let query_string = req.query_string();
    let relay_state_value = extract_query_param(query_string, "RelayState");
    let binding_pref =
        extract_query_param(query_string, "binding").unwrap_or_else(|| "redirect".to_string());

    // Find IdP SSO endpoint
    let idp_descriptors = config.idp_metadata.idp_sso_descriptors();
    let idp_desc = idp_descriptors
        .first()
        .ok_or_else(|| SamlActixError::Configuration("no IdP SSO descriptor in metadata".into()))?;

    let binding_uri = if binding_pref == "post" {
        gamlastan::profiles::sso::web_browser::bindings::HTTP_POST
    } else {
        gamlastan::profiles::sso::web_browser::bindings::HTTP_REDIRECT
    };

    let sso_endpoint = sp_profile::find_sso_endpoint(idp_desc, binding_uri).ok_or_else(|| {
        SamlActixError::Configuration(format!(
            "no SSO endpoint for binding {binding_uri} in IdP metadata"
        ))
    })?;

    // Create AuthnRequest
    let options = AuthnRequestOptions {
        sp_entity_id: config.entity_id.clone(),
        acs_url: Some(config.acs_url.clone()),
        protocol_binding: config.protocol_binding.clone(),
        force_authn: config.force_authn,
        is_passive: config.is_passive,
        name_id_format: config.name_id_format.clone(),
        allow_create: config.allow_create,
        destination: Some(sso_endpoint.location.clone()),
        ..Default::default()
    };

    let authn_request = sp_profile::create_authn_request(&options)
        .map_err(|e| SamlActixError::Internal(format!("failed to create AuthnRequest: {e}")))?;

    let authn_request_xml = authn_request
        .to_xml_string()
        .map_err(|e| SamlActixError::Internal(format!("failed to serialize AuthnRequest: {e}")))?;

    let browser_state = browser_state_for_request(&req);
    config
        .request_id_tracker
        .store_bound(&authn_request.base.id, &browser_state);

    // Encode and send via the appropriate binding
    let relay_state = relay_state_value
        .as_deref()
        .and_then(|rs| RelayState::new(rs).ok());

    if binding_pref == "post" {
        let html = gamlastan::bindings::post::post_encode(
            authn_request_xml.as_bytes(),
            true,
            &sso_endpoint.location,
            relay_state.as_ref(),
        );
        let mut response = crate::response_adapter::post_binding_response(&html);
        set_authn_state_cookie(&mut response, &browser_state)?;
        Ok(response)
    } else {
        let signer_pair = signing_ctx
            .as_ref()
            .map(|ctx| (&ctx.signer, ctx.sig_algorithm.as_str()));
        let redirect_url = gamlastan::bindings::redirect::redirect_encode(&RedirectEncodeParams {
            saml_xml: authn_request_xml.as_bytes(),
            is_request: true,
            destination: &sso_endpoint.location,
            relay_state: relay_state.as_ref(),
            signer: signer_pair,
        })
        .map_err(|e| SamlActixError::Internal(format!("redirect encode failed: {e}")))?;

        let mut response = crate::response_adapter::redirect_binding_response(&redirect_url);
        set_authn_state_cookie(&mut response, &browser_state)?;
        Ok(response)
    }
}

/// SP Assertion Consumer Service handler: validate the SAML Response from the IdP.
///
/// After validation, responds with a simple JSON result. Applications should
/// replace this handler or use the `AcsCallback` for custom behavior.
async fn sp_acs(
    msg: SamlMessage,
    config: web::Data<SpConfig>,
    acs_callback: Option<web::Data<AcsCallback>>,
    req: HttpRequest,
) -> Result<HttpResponse, SamlActixError> {
    // Parse the SAML XML into a Response
    let xml_str = msg.saml_xml_str()?;
    let doc = gamlastan::xml::parse_secure(xml_str).map_err(|e: uppsala::XmlError| {
        SamlActixError::Xml(gamlastan::xml::error::XmlError::ParseError(e))
    })?;
    let response_ref = gamlastan::xml::deserialize::parse_saml::<
        gamlastan::core::protocol::response::ResponseRef<'_>,
    >(&doc)?;
    let response: SamlResponse = response_ref.to_owned();

    // Signature trust is established before profile validation or claim
    // extraction. Reusing the already-parsed `doc` avoids parsing the SAML
    // Response a second time on every ACS POST. The validator receives only
    // the IDs that were actually covered by a verified XML-DSig reference.
    let verified_signed_ids = verify_acs_response_signatures_in_document(&doc, &response, &config)?;
    let verified_signed_id_refs: Vec<&str> =
        verified_signed_ids.iter().map(String::as_str).collect();

    // Get the IdP entity ID from metadata
    let expected_idp_entity_id = &config.idp_metadata.entity_id;

    // Correlate InResponseTo to both an issued ID and the browser that initiated
    // it. A process-global outstanding ID is not sufficient browser state.
    let browser_state = req
        .cookie(AUTHN_STATE_COOKIE)
        .map(|cookie| cookie.value().to_string());
    let expected_request_id = response
        .base
        .in_response_to
        .as_deref()
        .filter(|id| {
            browser_state
                .as_deref()
                .is_some_and(|state| config.request_id_tracker.consume_bound(id, state))
        })
        .map(|id| id.to_string());

    // Validate the Response
    let now = Timestamp::now();
    let authn_result = sp_profile::process_response_with_verified_signatures(
        &response,
        &config.security,
        config.replay_cache.as_ref(),
        &config.entity_id,
        &config.acs_url,
        expected_request_id.as_deref(),
        expected_idp_entity_id,
        &verified_signed_id_refs,
        now,
    )
    .map_err(SamlActixError::Profile)?;

    let sp_result = SpAuthnResult {
        authn: authn_result,
        relay_state: msg.relay_state.clone(),
    };

    // If an ACS callback is registered, delegate to it
    if let Some(callback) = acs_callback {
        return Ok(callback(sp_result, &req));
    }

    // Default: return a simple success page
    let name_id = escape_html_text(&sp_result.authn.name_id);
    let body = format!(
        "<html><body><h1>Authentication Successful</h1><p>NameID: {name_id}</p></body></html>"
    );
    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(body))
}

/// Attach the short-lived, host-only browser-binding cookie to an AuthnRequest
/// response.
///
/// # Errors
///
/// Returns [`SamlActixError`] if Actix rejects the cookie header.
fn set_authn_state_cookie(response: &mut HttpResponse, state: &str) -> Result<(), SamlActixError> {
    // The `__Host-` prefix is honored only with Secure, Path=/, and no Domain.
    // Keep the lifetime aligned with the default request-tracker TTL.
    let cookie = actix_web::cookie::Cookie::build(AUTHN_STATE_COOKIE, state.to_string())
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(actix_web::cookie::SameSite::None)
        .max_age(actix_web::cookie::time::Duration::seconds(300))
        .finish();
    response
        .add_cookie(&cookie)
        .map_err(|e| SamlActixError::Internal(format!("failed to set SAML state cookie: {e}")))
}

/// Reuse a valid host-only browser nonce or create one for an outgoing SAML
/// request. The nonce is not a session identifier; it only binds correlation
/// state to the browser that initiated the request.
fn browser_state_for_request(request: &HttpRequest) -> String {
    request
        .cookie(AUTHN_STATE_COOKIE)
        .map(|cookie| cookie.value().to_string())
        .filter(|state| is_generated_browser_state(state))
        .unwrap_or_else(|| gamlastan::core::identifiers::SamlId::generate().to_string())
}

/// Return whether `state` has the exact shape generated for browser binding:
/// an underscore followed by 128 bits encoded as lowercase hexadecimal.
fn is_generated_browser_state(state: &str) -> bool {
    state.len() == 33
        && state.starts_with('_')
        && state[1..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn escape_html_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Verify the XML signatures carried by an ACS response and return the signed IDs.
///
/// This function deliberately verifies against IdP certificates from metadata
/// and never treats inline `KeyInfo` as trust. The returned IDs are later matched
/// to the parsed `Response`/`Assertion` objects, which prevents accepting claims
/// from an XML object that merely contains signature markup.
#[cfg(test)]
fn verify_acs_response_signatures(
    xml: &str,
    response: &SamlResponse,
    config: &SpConfig,
) -> Result<Vec<String>, SamlActixError> {
    let doc = gamlastan::xml::parse_secure(xml).map_err(|e: uppsala::XmlError| {
        SamlActixError::Profile(gamlastan::profiles::ProfileError::AssertionValidation(
            format!("signature verification failed: {e}"),
        ))
    })?;
    verify_acs_response_signatures_in_document(&doc, response, config)
}

/// Verify the XML signatures carried by an already-parsed ACS response
/// [`uppsala::Document`] and return the verified signed IDs.
///
/// Why this takes `&Document`: `sp_acs` has already parsed the inbound SAML
/// Response with `parse_secure` to deserialize it; reusing `doc` eliminates a
/// redundant full XML parse on every ACS request while running the exact same
/// E91, algorithm-policy, transform-policy, and XSW guards.
fn verify_acs_response_signatures_in_document(
    doc: &uppsala::Document<'_>,
    response: &SamlResponse,
    config: &SpConfig,
) -> Result<Vec<String>, SamlActixError> {
    // Step 1: Determine whether the parsed response contains any XML Signature
    // element that the deserializer recognized on the Response or Assertions.
    // This is only a routing signal; it is not evidence that the signature is
    // valid or trusted.
    let has_signature = response.base.has_signature
        || response
            .assertions
            .iter()
            .any(|assertion| assertion.has_signature);

    // Step 2: Work out whether this deployment requires a signature at all.
    // Either policy means ACS must have cryptographic proof before it can
    // accept the response.
    let signature_required =
        config.security.require_signed_assertions || config.security.require_signed_responses;

    if !has_signature {
        if signature_required {
            // Required signatures must fail here rather than relying on later
            // parsing paths to notice that verification never happened.
            return Err(SamlActixError::Profile(
                gamlastan::profiles::ProfileError::AssertionValidation(
                    "signed response or assertion required but no signature is present".into(),
                ),
            ));
        }

        // Unsigned responses are only allowed when both response and assertion
        // signature requirements are disabled. Return an empty verified-ID set
        // so later validation cannot accidentally treat anything as signed.
        return Ok(Vec::new());
    }

    // Step 3: Build a verifier from trusted IdP metadata. This fails closed if
    // no usable signing certificate is configured, because a signed SAML
    // response without a trusted verification key is not authentic.
    let verifier = trusted_idp_verifier(config)?;

    // Step 4: Verify the already-parsed ACS document before any authentication
    // result is constructed. The verifier is configured to
    // use trusted metadata keys only, so attacker-controlled inline KeyInfo does
    // not become a trust anchor.
    //
    // `verify_all_enveloped_document` validates every signature value and every
    // digest reference. This matters for SAML responses that are signed both at
    // the Response and Assertion level: the Response signature normally appears
    // first, but direct assertion-signature policy must see the Assertion ID.
    let verify_results = verifier.verify_all_enveloped_document(doc).map_err(|e| {
        SamlActixError::Profile(gamlastan::profiles::ProfileError::AssertionValidation(
            format!("signature verification failed: {e}"),
        ))
    })?;

    // Step 5: Convert verified XML-DSig references into SAML object IDs. The
    // core validator compares these IDs against the parsed Response and
    // Assertion IDs, binding cryptographic verification to the objects that
    // provide the user's identity and attributes.
    let mut ids = Vec::new();
    for verify_result in verify_results {
        let VerifyResult::Valid { references, .. } = verify_result else {
            let reason = match verify_result {
                VerifyResult::Invalid { reason } => reason,
                VerifyResult::Valid { .. } => unreachable!(),
            };
            return Err(SamlActixError::Profile(
                gamlastan::profiles::ProfileError::AssertionValidation(format!(
                    "signature verification failed: {reason}"
                )),
            ));
        };

        for reference in references {
            // Same-document references are normally "#ID". An empty URI signs
            // the document root, which in the ACS path is the SAML Response we
            // parsed.
            let id = if reference.uri.is_empty() {
                Some(response.base.id.as_str())
            } else {
                reference.uri.strip_prefix('#')
            };
            if let Some(id) = id {
                if !ids.iter().any(|existing| existing == id) {
                    ids.push(id.to_string());
                }
            }
        }
    }

    // Step 6: A valid signature that does not identify a response/assertion
    // target is not useful for SAML Web SSO. Reject it instead of falling back
    // to signature-presence checks.
    if ids.is_empty() {
        return Err(SamlActixError::Profile(
            gamlastan::profiles::ProfileError::AssertionValidation(
                "signature verified but did not reference a SAML response or assertion ID".into(),
            ),
        ));
    }

    Ok(ids)
}

/// Build a verifier from trusted IdP signing certificates in metadata.
///
/// Metadata without a usable signing certificate is a configuration error for
/// signed ACS responses: accepting the response would otherwise mean trusting
/// attacker-supplied inline keys or skipping cryptographic verification.
fn trusted_idp_verifier(config: &SpConfig) -> Result<SamlVerifier, SamlActixError> {
    let mut keys = KeysManager::new();
    for idp in config.idp_metadata.idp_sso_descriptors() {
        for cert in idp.signing_certificates_der() {
            // XML-DSig enveloped verification uses trusted certs for
            // certificate-chain trust decisions. Redirect binding verification
            // needs an actual public verification key, so add both views of the
            // same metadata certificate. If the certificate cannot be parsed
            // into a public verification key, fail here with a configuration
            // error instead of surfacing a later "No verification key found".
            let key = loader::load_x509_cert_der(&cert).map_err(|e| {
                SamlActixError::Configuration(format!(
                    "IdP signing certificate cannot be used for verification: {e}"
                ))
            })?;
            keys.add_key(key);
            keys.add_trusted_cert(cert);
        }
    }

    if !keys.has_trusted_certs() {
        return Err(SamlActixError::Configuration(
            "no IdP signing certificate in metadata".into(),
        ));
    }

    Ok(SamlVerifier::with_ds_object_rejection(
        keys,
        config.security.reject_signatures_with_ds_object,
    )
    .with_algorithm_policy(config.algorithm_policy.clone()))
}

/// Verify an incoming SLO message signature and bind it to the parsed message ID.
///
/// SLO can arrive through HTTP Redirect, where the signature covers the query
/// string, or through POST/SOAP-style XML with an enveloped XML-DSig signature.
/// This helper accepts either form but verifies every signature representation
/// that is present. A valid Redirect signature therefore cannot mask an invalid
/// XML signature on the same message.
/// Verify the Redirect and/or enveloped XML signature of an SLO message from
/// raw XML (used by unit tests that construct synthetic redirect-only stubs).
#[cfg(test)]
fn verify_slo_message_signature(
    msg: &SamlMessage,
    xml: &str,
    message_id: &str,
    has_xml_signature: bool,
    config: &SpConfig,
) -> Result<(), SamlActixError> {
    let Some(verifier) = verify_slo_presence_and_redirect(msg, has_xml_signature, config)? else {
        return Ok(());
    };
    let verify_result = verifier.verify_enveloped(xml).map_err(|e| {
        SamlActixError::Profile(gamlastan::profiles::ProfileError::AssertionValidation(
            format!("SLO XML signature verification failed: {e}"),
        ))
    })?;
    verify_slo_xml_binding(verify_result, message_id)
}

/// Verify the Redirect and/or enveloped XML signature of an already-parsed SLO
/// message without reparsing the XML document.
///
/// Why this takes `&Document`: `sp_slo` has already parsed the incoming
/// LogoutRequest/LogoutResponse with `parse_secure`; reusing `doc` eliminates
/// a redundant XML parse on every signed SLO POST while running identical
/// E91, algorithm-policy, transform-policy, and reference-binding checks.
fn verify_slo_message_signature_in_document(
    msg: &SamlMessage,
    doc: &uppsala::Document<'_>,
    message_id: &str,
    has_xml_signature: bool,
    config: &SpConfig,
) -> Result<(), SamlActixError> {
    let Some(verifier) = verify_slo_presence_and_redirect(msg, has_xml_signature, config)? else {
        return Ok(());
    };
    let verify_result = verifier.verify_enveloped_document(doc).map_err(|e| {
        SamlActixError::Profile(gamlastan::profiles::ProfileError::AssertionValidation(
            format!("SLO XML signature verification failed: {e}"),
        ))
    })?;
    verify_slo_xml_binding(verify_result, message_id)
}

/// Enforce that an SLO message carries at least one signature, verify any
/// detached HTTP-Redirect signature, and return the prepared [`SamlVerifier`]
/// if an enveloped XML signature also needs verification.
fn verify_slo_presence_and_redirect(
    msg: &SamlMessage,
    has_xml_signature: bool,
    config: &SpConfig,
) -> Result<Option<SamlVerifier>, SamlActixError> {
    if msg.redirect_signature.is_none() && !has_xml_signature {
        return Err(SamlActixError::Profile(
            gamlastan::profiles::ProfileError::AssertionValidation(
                "SLO message must be signed".into(),
            ),
        ));
    }
    let verifier = trusted_idp_verifier(config)?;

    if let Some(sig) = &msg.redirect_signature {
        let valid = verifier
            .verify_redirect_query(sig.signature_input.as_bytes(), &sig.signature, &sig.sig_alg)
            .map_err(|e| {
                SamlActixError::Profile(gamlastan::profiles::ProfileError::AssertionValidation(
                    format!("SLO redirect signature verification failed: {e}"),
                ))
            })?;
        if !valid {
            return Err(SamlActixError::Profile(
                gamlastan::profiles::ProfileError::AssertionValidation(
                    "SLO redirect signature verification failed".into(),
                ),
            ));
        }
    }

    if !has_xml_signature {
        return Ok(None);
    }
    Ok(Some(verifier))
}

/// Confirm that a verified enveloped XML signature covers `message_id` via a
/// same-document `#message_id` reference or empty whole-document URI.
fn verify_slo_xml_binding(
    verify_result: VerifyResult,
    message_id: &str,
) -> Result<(), SamlActixError> {
    match verify_result {
        VerifyResult::Valid { references, .. } => {
            if references
                .iter()
                .any(|reference| reference.uri.strip_prefix('#') == Some(message_id))
            {
                Ok(())
            } else {
                Err(SamlActixError::Profile(
                    gamlastan::profiles::ProfileError::AssertionValidation(
                        "SLO XML signature did not reference the parsed message ID".into(),
                    ),
                ))
            }
        }
        VerifyResult::Invalid { reason } => Err(SamlActixError::Profile(
            gamlastan::profiles::ProfileError::AssertionValidation(format!(
                "SLO XML signature verification failed: {reason}"
            )),
        )),
    }
}

/// Validate issuer and Destination on an IdP-originated LogoutRequest.
fn validate_slo_logout_request(
    request: &LogoutRequest,
    config: &SpConfig,
) -> Result<(), SamlActixError> {
    validate_slo_common(
        request.issuer.as_ref().map(|issuer| issuer.value.as_str()),
        request.destination.as_deref(),
        config,
    )
}

/// Validate issuer, Destination, and InResponseTo on an IdP LogoutResponse.
fn validate_slo_logout_response(
    response: &LogoutResponse,
    config: &SpConfig,
    browser_state: Option<&str>,
) -> Result<(), SamlActixError> {
    validate_slo_common(
        response.issuer.as_ref().map(|issuer| issuer.value.as_str()),
        response.destination.as_deref(),
        config,
    )?;

    if !response.status.is_success() {
        return Err(SamlActixError::Profile(
            gamlastan::profiles::ProfileError::ResponseFailure(
                response
                    .status
                    .status_message
                    .clone()
                    .unwrap_or_else(|| response.status.status_code.value.clone()),
            ),
        ));
    }

    let in_response_to = response.in_response_to.as_deref().ok_or_else(|| {
        SamlActixError::Profile(gamlastan::profiles::ProfileError::AssertionValidation(
            "LogoutResponse missing InResponseTo".into(),
        ))
    })?;
    if !browser_state.is_some_and(|state| {
        config
            .request_id_tracker
            .consume_bound(in_response_to, state)
    }) {
        return Err(SamlActixError::Profile(
            gamlastan::profiles::ProfileError::AssertionValidation(format!(
                "LogoutResponse InResponseTo {in_response_to} matches no outstanding LogoutRequest for this browser"
            )),
        ));
    }

    Ok(())
}

/// Validate common SLO trust fields before acting on the message.
fn validate_slo_common(
    issuer: Option<&str>,
    destination: Option<&str>,
    config: &SpConfig,
) -> Result<(), SamlActixError> {
    let issuer = issuer.ok_or_else(|| {
        SamlActixError::Profile(gamlastan::profiles::ProfileError::AssertionValidation(
            "SLO message missing Issuer".into(),
        ))
    })?;
    if issuer != config.idp_metadata.entity_id {
        return Err(SamlActixError::Profile(
            gamlastan::profiles::ProfileError::AssertionValidation(format!(
                "SLO issuer {issuer} does not match IdP {}",
                config.idp_metadata.entity_id
            )),
        ));
    }

    if config.security.verify_destination {
        match destination {
            Some(dest) if dest == config.slo_url => {}
            Some(dest) => {
                return Err(SamlActixError::Profile(
                    gamlastan::profiles::ProfileError::AssertionValidation(format!(
                        "SLO Destination {dest} does not match {}",
                        config.slo_url
                    )),
                ));
            }
            None => {
                return Err(SamlActixError::Profile(
                    gamlastan::profiles::ProfileError::AssertionValidation(
                        "SLO message missing Destination".into(),
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// SP logout initiation handler: create a LogoutRequest and send to IdP.
async fn sp_logout(
    req: HttpRequest,
    config: web::Data<SpConfig>,
    signing_ctx: Option<web::Data<Arc<SpSigningContext>>>,
    initiation_callback: Option<web::Data<SloInitiationCallback>>,
) -> Result<HttpResponse, SamlActixError> {
    let signing_ctx = signing_ctx.as_ref().ok_or_else(|| {
        SamlActixError::Configuration(
            "SpSigningContext is required to sign SP-initiated LogoutRequest messages".into(),
        )
    })?;
    let initiation_callback = initiation_callback
        .as_ref()
        .map(web::Data::get_ref)
        .ok_or_else(|| {
            SamlActixError::Configuration(
                "SloInitiationCallback is required to bind logout to the local session".into(),
            )
        })?;
    let target = initiation_callback(&req).await?;

    // Find IdP SLO endpoint
    let idp_descriptors = config.idp_metadata.idp_sso_descriptors();
    let idp_desc = idp_descriptors
        .first()
        .ok_or_else(|| SamlActixError::Configuration("no IdP SSO descriptor in metadata".into()))?;

    let slo_endpoint = idp_desc
        .sso_base
        .single_logout_services
        .iter()
        .find(|endpoint| {
            endpoint.binding == gamlastan::profiles::sso::web_browser::bindings::HTTP_REDIRECT
        })
        .ok_or_else(|| {
            SamlActixError::Configuration("no HTTP-Redirect SLO endpoint in IdP metadata".into())
        })?;

    let options = logout::SpLogoutRequestOptions {
        sp_entity_id: config.entity_id.clone(),
        name_id: target.name_id,
        session_indexes: target.session_indexes,
        reason: Some(logout::reason::USER.to_string()),
        destination: Some(slo_endpoint.location.clone()),
        not_on_or_after: None,
    };

    let logout_request = logout::create_sp_logout_request(&options)
        .map_err(|e| SamlActixError::Internal(format!("failed to create LogoutRequest: {e}")))?;
    let browser_state = browser_state_for_request(&req);

    let xml = logout_request
        .to_xml_string()
        .map_err(|e| SamlActixError::Internal(format!("failed to serialize LogoutRequest: {e}")))?;

    let redirect_url = gamlastan::bindings::redirect::redirect_encode(&RedirectEncodeParams {
        saml_xml: xml.as_bytes(),
        is_request: true,
        destination: &slo_endpoint.location,
        relay_state: None,
        signer: Some((&signing_ctx.signer, signing_ctx.sig_algorithm.as_str())),
    })
    .map_err(|e| SamlActixError::Internal(format!("redirect encode failed: {e}")))?;

    let mut response = crate::response_adapter::redirect_binding_response(&redirect_url);
    set_authn_state_cookie(&mut response, &browser_state)?;
    config
        .request_id_tracker
        .store_bound(&logout_request.id, &browser_state);
    Ok(response)
}

/// SP Single Logout Service handler: process incoming LogoutRequest or LogoutResponse from IdP.
async fn sp_slo(
    req: HttpRequest,
    msg: SamlMessage,
    config: web::Data<SpConfig>,
    slo_callback: Option<web::Data<SloCallback>>,
) -> Result<HttpResponse, SamlActixError> {
    // Check the application contract before consuming replay/correlation
    // state. A missing callback is a configuration error, not a terminal
    // protocol attempt that should make a later correctly configured retry
    // impossible.
    let slo_callback = slo_callback
        .as_ref()
        .map(web::Data::get_ref)
        .ok_or_else(|| {
            SamlActixError::Configuration(
                "SloCallback is required to invalidate the local SP session".into(),
            )
        })?;
    let xml_str = msg.saml_xml_str()?;
    let doc = gamlastan::xml::parse_secure(xml_str).map_err(|e: uppsala::XmlError| {
        SamlActixError::Xml(gamlastan::xml::error::XmlError::ParseError(e))
    })?;

    let root = doc
        .document_element()
        .ok_or_else(|| SamlActixError::Internal("empty XML document".into()))?;
    let (_, _, root_local) = doc
        .element_qname_parts(root)
        .ok_or_else(|| SamlActixError::Internal("invalid root element".into()))?;

    match root_local {
        "LogoutRequest" => {
            // Validate the incoming LogoutRequest
            let req_ref = gamlastan::xml::deserialize::parse_saml::<
                gamlastan::core::protocol::logout::LogoutRequestRef<'_>,
            >(&doc)?;
            let logout_req = req_ref.to_owned();

            let now = Timestamp::now();
            verify_slo_message_signature_in_document(
                &msg,
                &doc,
                &logout_req.id,
                logout_req.has_signature,
                &config,
            )?;
            validate_slo_logout_request(&logout_req, &config)?;
            logout::validate_logout_request_with_replay(
                &logout_req,
                &config.idp_metadata.entity_id,
                true,
                now,
                config.security.clock_skew_seconds,
                config.max_logout_request_age_seconds,
                config.logout_replay_cache.as_ref(),
            )
            .map_err(SamlActixError::Profile)?;

            invalidate_local_sp_session(
                Some(slo_callback),
                SpLogoutEvent::IdpInitiated {
                    name_id: logout_req.name_id.clone(),
                    session_indexes: logout_req.session_indexes.clone(),
                },
                &req,
            )
            .await?;

            // Create success response
            let in_response_to = &logout_req.id;
            let response =
                logout::create_logout_response_success(&config.entity_id, in_response_to, None);

            let response_xml = response.to_xml_string().map_err(|e| {
                SamlActixError::Internal(format!("failed to serialize LogoutResponse: {e}"))
            })?;

            // Send via redirect binding back to IdP
            let idp_descriptors = config.idp_metadata.idp_sso_descriptors();
            if let Some(idp_desc) = idp_descriptors.first() {
                if let Some(slo_ep) = logout::find_slo_endpoint(
                    &idp_desc.sso_base,
                    gamlastan::profiles::sso::web_browser::bindings::HTTP_REDIRECT,
                ) {
                    let redirect_url =
                        gamlastan::bindings::redirect::redirect_encode(&RedirectEncodeParams {
                            saml_xml: response_xml.as_bytes(),
                            is_request: false,
                            destination: &slo_ep.location,
                            relay_state: None,
                            signer: None,
                        })
                        .map_err(|e| {
                            SamlActixError::Internal(format!("redirect encode failed: {e}"))
                        })?;

                    return Ok(crate::response_adapter::redirect_binding_response(
                        &redirect_url,
                    ));
                }
            }

            // Fallback: return simple success
            Ok(HttpResponse::Ok().body("Logout completed"))
        }
        "LogoutResponse" => {
            // A LogoutResponse completes an SP-initiated logout only if it is
            // signed by the IdP, targets this SLO endpoint, and correlates to a
            // LogoutRequest ID that this SP actually issued.
            let resp_ref = gamlastan::xml::deserialize::parse_saml::<
                gamlastan::core::protocol::logout::LogoutResponseRef<'_>,
            >(&doc)?;
            let logout_resp = resp_ref.to_owned();
            verify_slo_message_signature_in_document(
                &msg,
                &doc,
                &logout_resp.id,
                logout_resp.has_signature,
                &config,
            )?;
            let browser_state = req
                .cookie(AUTHN_STATE_COOKIE)
                .map(|cookie| cookie.value().to_string());
            validate_slo_logout_response(&logout_resp, &config, browser_state.as_deref())?;
            let in_response_to = logout_resp.in_response_to.clone().ok_or_else(|| {
                SamlActixError::Internal(
                    "validated LogoutResponse unexpectedly lacks InResponseTo".into(),
                )
            })?;
            invalidate_local_sp_session(
                Some(slo_callback),
                SpLogoutEvent::SpInitiatedComplete { in_response_to },
                &req,
            )
            .await?;
            Ok(HttpResponse::Ok().body("Logout completed"))
        }
        other => Err(SamlActixError::UnsupportedBinding(format!(
            "unexpected SAML element in SLO: {other}"
        ))),
    }
}

/// SP metadata handler: generate and return the SP's SAML metadata.
async fn sp_metadata(config: web::Data<SpConfig>) -> Result<MetadataXml, SamlActixError> {
    use gamlastan::metadata::types::endpoint::{Endpoint, IndexedEndpoint};
    use gamlastan::metadata::types::entity_descriptor::{EntityDescriptor, EntityRoles};
    use gamlastan::metadata::types::role_descriptor::{RoleDescriptorBase, SsoDescriptorBase};
    use gamlastan::metadata::types::sp::SpSsoDescriptor;

    let sp_sso = SpSsoDescriptor {
        sso_base: SsoDescriptorBase {
            base: RoleDescriptorBase::new(vec!["urn:oasis:names:tc:SAML:2.0:protocol".to_string()]),
            artifact_resolution_services: vec![],
            single_logout_services: if config.slo_url.is_empty() {
                vec![]
            } else {
                vec![
                    Endpoint::new(
                        gamlastan::profiles::sso::web_browser::bindings::HTTP_REDIRECT,
                        &config.slo_url,
                    ),
                    Endpoint::new(
                        gamlastan::profiles::sso::web_browser::bindings::HTTP_POST,
                        &config.slo_url,
                    ),
                ]
            },
            manage_name_id_services: vec![],
            name_id_formats: if let Some(ref fmt) = config.name_id_format {
                vec![fmt.clone()]
            } else {
                vec![]
            },
        },
        authn_requests_signed: Some(false),
        want_assertions_signed: Some(config.want_assertions_signed),
        assertion_consumer_services: vec![IndexedEndpoint::new_default(
            Endpoint::new(
                gamlastan::profiles::sso::web_browser::bindings::HTTP_POST,
                &config.acs_url,
            ),
            0,
        )],
        attribute_consuming_services: vec![],
    };

    let entity = EntityDescriptor {
        entity_id: config.entity_id.clone(),
        id: None,
        valid_until: None,
        cache_duration: None,
        has_signature: false,
        extensions: None,
        roles: EntityRoles::Roles {
            idp_sso: vec![],
            sp_sso: vec![sp_sso],
            authn_authority: vec![],
            attr_authority: vec![],
            pdp: vec![],
        },
        organization: None,
        contact_persons: vec![],
        additional_metadata_locations: vec![],
    };

    let xml = entity
        .to_xml_string()
        .map_err(|e| SamlActixError::Internal(format!("failed to serialize metadata: {e}")))?;

    Ok(MetadataXml(xml))
}

/// Simple query parameter extraction from a query string.
fn extract_query_param(query: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix(&prefix) {
            // URL-decode the value
            return Some(
                gamlastan::bindings::encoding::url_decode(value)
                    .unwrap_or_else(|_| value.to_string()),
            );
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extractors::{RedirectSignatureData, SamlBinding};
    use base64::Engine;
    use gamlastan::core::assertion::authn::{AuthnContext, AuthnStatement};
    use gamlastan::core::assertion::conditions::{AudienceRestriction, Conditions};
    use gamlastan::core::assertion::issuer::Issuer;
    use gamlastan::core::assertion::name_id::{NameId, NameIdOrEncryptedId};
    use gamlastan::core::assertion::subject::{
        Subject, SubjectConfirmation, SubjectConfirmationData,
    };
    use gamlastan::core::assertion::types::Assertion;
    use gamlastan::core::constants;
    use gamlastan::core::identifiers::SamlVersion;
    use gamlastan::core::protocol::status::Status;
    use gamlastan::core::protocol::{response::Response, response::ResponseBase};
    use gamlastan::crypto::{AlgorithmPolicy, KeyUsage};
    use gamlastan::metadata::types::endpoint::Endpoint;
    use gamlastan::metadata::types::entity_descriptor::{EntityDescriptor, EntityRoles};
    use gamlastan::metadata::types::idp::IdpSsoDescriptor;
    use gamlastan::metadata::types::key_descriptor::KeyDescriptor;
    use gamlastan::metadata::types::role_descriptor::{RoleDescriptorBase, SsoDescriptorBase};
    use gamlastan::profiles::sso::sp as core_sp_profile;
    use gamlastan::security::config::SecurityConfig;
    use gamlastan::security::replay::InMemoryReplayCache;
    use gamlastan::xml::deserialize::parse_saml;
    use jiff::SignedDuration;

    const SIGN_CERT_PEM: &str = include_str!("../../gamlastan-mdq/tests/fixtures/sign-cert.pem");
    const SIGN_KEY_PEM: &[u8] = include_bytes!("../../gamlastan-mdq/tests/fixtures/sign-key.pem");
    const OTHER_CERT_PEM: &str = include_str!("../tests/fixtures/other-cert.pem");

    #[test]
    fn test_escape_html_text_for_default_acs_page() {
        assert_eq!(
            escape_html_text(r#"<script>alert('xss')</script>&"name""#),
            "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;&amp;&quot;name&quot;"
        );
    }

    /// Verifies that only the generated nonce shape is accepted as state.
    #[test]
    fn browser_state_accepts_only_generated_nonce_shape() {
        assert!(is_generated_browser_state(
            "_0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_generated_browser_state("shared"));
        assert!(!is_generated_browser_state(
            "_0123456789abcdef0123456789abcdeg"
        ));
    }

    fn test_sp_config() -> SpConfig {
        let idp = IdpSsoDescriptor {
            sso_base: SsoDescriptorBase {
                base: RoleDescriptorBase::new(vec![
                    "urn:oasis:names:tc:SAML:2.0:protocol".to_string()
                ]),
                artifact_resolution_services: vec![],
                single_logout_services: vec![Endpoint::new(
                    gamlastan::profiles::sso::web_browser::bindings::HTTP_REDIRECT,
                    "https://idp.example.com/slo",
                )],
                manage_name_id_services: vec![],
                name_id_formats: vec![],
            },
            want_authn_requests_signed: None,
            single_sign_on_services: vec![],
            name_id_mapping_services: vec![],
            assertion_id_request_services: vec![],
            attribute_profiles: vec![],
            attributes: vec![],
        };
        let metadata = EntityDescriptor {
            entity_id: "https://idp.example.com".to_string(),
            id: None,
            valid_until: None,
            cache_duration: None,
            has_signature: false,
            extensions: None,
            roles: EntityRoles::Roles {
                idp_sso: vec![idp],
                sp_sso: vec![],
                authn_authority: vec![],
                attr_authority: vec![],
                pdp: vec![],
            },
            organization: None,
            contact_persons: vec![],
            additional_metadata_locations: vec![],
        };
        SpConfig::new(
            "https://sp.example.com",
            "https://sp.example.com/acs",
            metadata,
        )
        .with_slo_url("https://sp.example.com/slo")
    }

    fn cert_b64(pem: &str) -> String {
        pem.lines()
            .filter(|line| !line.contains("CERTIFICATE"))
            .collect::<String>()
    }

    fn key_info_with_cert(cert: &str) -> String {
        format!(
            r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#
        )
    }

    fn test_sp_config_with_signing_cert(cert: &str) -> SpConfig {
        let mut config = test_sp_config();
        let EntityRoles::Roles { idp_sso, .. } = &mut config.idp_metadata.roles else {
            panic!("test metadata should contain IdP SSO role");
        };
        idp_sso[0]
            .sso_base
            .base
            .key_descriptors
            .push(KeyDescriptor::signing(key_info_with_cert(cert)));
        config
    }

    fn test_signer() -> SamlSigner {
        let cert_der = base64::engine::general_purpose::STANDARD
            .decode(cert_b64(SIGN_CERT_PEM))
            .unwrap();
        let mut key = loader::load_pem_auto(SIGN_KEY_PEM, None).unwrap();
        key.usage = KeyUsage::Sign;
        key.x509_chain = vec![cert_der];

        let mut keys = KeysManager::new();
        keys.add_key(key);
        SamlSigner::new(keys)
    }

    #[test]
    fn checked_signing_context_rejects_an_incompatible_override() {
        use gamlastan::crypto::SignatureMethod;
        let context = SpSigningContext::try_new(test_signer(), None).unwrap();
        assert_eq!(context.sig_algorithm, SignatureMethod::RsaSha256.uri());
        assert!(SpSigningContext::try_new(test_signer(), Some(SignatureMethod::MlDsa44)).is_err());
    }

    fn test_sp_signing_context() -> web::Data<Arc<SpSigningContext>> {
        web::Data::new(Arc::new(SpSigningContext {
            signer: test_signer(),
            sig_algorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".to_string(),
        }))
    }

    fn test_slo_initiation_callback() -> web::Data<SloInitiationCallback> {
        let target = SpLogoutTarget {
            name_id: NameId {
                value: "user@example.com".to_string(),
                format: None,
                name_qualifier: None,
                sp_name_qualifier: None,
                sp_provided_id: None,
            },
            session_indexes: vec!["_session".to_string()],
        };
        let callback: SloInitiationCallback = Box::new(move |_request| {
            let target = target.clone();
            Box::pin(async move { Ok(target) })
        });
        web::Data::new(callback)
    }

    fn test_signature_template(reference_id: &str, cert: &str) -> String {
        format!(
            r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#{reference_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"##
        )
    }

    fn insert_response_signature_template(xml: &str, response_id: &str) -> String {
        let marker = "</saml:Issuer>";
        let pos = xml.find(marker).expect("response issuer marker") + marker.len();
        let template = test_signature_template(response_id, &cert_b64(SIGN_CERT_PEM));
        format!("{}{}{}", &xml[..pos], template, &xml[pos..])
    }

    fn insert_assertion_signature_template(
        xml: &str,
        assertion_id: &str,
        reference_id: &str,
    ) -> String {
        let id_attr = format!(r#"ID="{assertion_id}""#);
        let assertion_pos = xml.find(&id_attr).expect("assertion ID marker");
        let marker = "</saml:Issuer>";
        let issuer_end = assertion_pos
            + xml[assertion_pos..]
                .find(marker)
                .expect("assertion issuer marker")
            + marker.len();
        let template = test_signature_template(reference_id, &cert_b64(SIGN_CERT_PEM));
        format!("{}{}{}", &xml[..issuer_end], template, &xml[issuer_end..])
    }

    fn make_test_assertion(id: &str, name_id: &str, now: Timestamp) -> Assertion {
        Assertion {
            id: id.to_string(),
            version: SamlVersion::V2_0,
            issue_instant: now,
            issuer: Issuer::entity("https://idp.example.com"),
            has_signature: false,
            subject: Some(Subject {
                name_id: Some(NameIdOrEncryptedId::NameId(NameId {
                    value: name_id.to_string(),
                    format: Some(constants::NAMEID_EMAIL.to_string()),
                    name_qualifier: None,
                    sp_name_qualifier: None,
                    sp_provided_id: None,
                })),
                subject_confirmations: vec![SubjectConfirmation {
                    method: constants::CM_BEARER.to_string(),
                    name_id: None,
                    subject_confirmation_data: Some(SubjectConfirmationData {
                        not_before: None,
                        not_on_or_after: Some(now + SignedDuration::from_mins(5)),
                        recipient: Some("https://sp.example.com/acs".to_string()),
                        in_response_to: None,
                        address: None,
                        key_info_x509_certs: vec![],
                    }),
                }],
            }),
            conditions: Some(Conditions {
                not_before: Some(now - SignedDuration::from_secs(5)),
                not_on_or_after: Some(now + SignedDuration::from_mins(5)),
                audience_restrictions: vec![AudienceRestriction {
                    audiences: vec!["https://sp.example.com".to_string()],
                }],
                one_time_use: false,
                proxy_restriction: None,
            }),
            advice: None,
            authn_statements: vec![AuthnStatement {
                authn_instant: now,
                session_index: Some("_session".to_string()),
                session_not_on_or_after: Some(now + SignedDuration::from_hours(8)),
                subject_locality: None,
                authn_context: AuthnContext {
                    authn_context_class_ref: Some(constants::AUTHN_CONTEXT_PASSWORD.to_string()),
                    authn_context_decl_ref: None,
                    authenticating_authorities: vec![],
                },
            }],
            authz_decision_statements: vec![],
            attribute_statements: vec![],
        }
    }

    fn make_test_response(
        response_id: &str,
        assertions: Vec<Assertion>,
        now: Timestamp,
    ) -> Response {
        Response {
            base: ResponseBase {
                id: response_id.to_string(),
                version: SamlVersion::V2_0,
                issue_instant: now,
                destination: Some("https://sp.example.com/acs".to_string()),
                consent: None,
                issuer: Some(Issuer::entity("https://idp.example.com")),
                has_signature: false,
                in_response_to: None,
                status: Status::success(),
            },
            assertions,
            encrypted_assertions: vec![],
        }
    }

    fn parse_response_xml(xml: &str) -> Response {
        let doc = uppsala::parse(xml).unwrap();
        parse_saml::<gamlastan::core::protocol::response::ResponseRef<'_>>(&doc)
            .unwrap()
            .to_owned()
    }

    #[test]
    fn test_extract_query_param() {
        assert_eq!(
            extract_query_param("RelayState=abc&other=def", "RelayState"),
            Some("abc".to_string())
        );
        assert_eq!(
            extract_query_param("RelayState=abc&other=def", "other"),
            Some("def".to_string())
        );
        assert_eq!(
            extract_query_param("RelayState=abc&other=def", "missing"),
            None
        );
    }

    #[test]
    fn test_extract_query_param_empty() {
        assert_eq!(extract_query_param("", "RelayState"), None);
    }

    #[test]
    fn test_extract_query_param_encoded() {
        assert_eq!(
            extract_query_param("url=https%3A%2F%2Fexample.com", "url"),
            Some("https://example.com".to_string())
        );
    }

    #[test]
    fn test_sp_signing_context_fields() {
        // Verify the SpSigningContext struct has the expected fields
        // (we can't construct a real signer without keys, so just test the type exists)
        let _sig_alg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        // SpSigningContext is a public struct with signer and sig_algorithm fields
        assert!(std::mem::size_of::<SpSigningContext>() > 0);
    }

    #[actix_web::test]
    async fn slo_callback_is_required_and_receives_terminal_event() {
        let request = actix_web::test::TestRequest::default().to_http_request();
        let event = SpLogoutEvent::SpInitiatedComplete {
            in_response_to: "_logout".to_string(),
        };
        assert!(matches!(
            invalidate_local_sp_session(None, event.clone(), &request).await,
            Err(SamlActixError::Configuration(_))
        ));

        let seen = Arc::new(std::sync::Mutex::new(None));
        let callback_seen = Arc::clone(&seen);
        let callback: SloCallback = Box::new(move |event, _request| {
            let SpLogoutEvent::SpInitiatedComplete { in_response_to } = event else {
                panic!("unexpected SLO event")
            };
            *callback_seen.lock().unwrap() = Some(in_response_to);
            Box::pin(async { Ok(()) })
        });
        invalidate_local_sp_session(Some(&callback), event, &request)
            .await
            .unwrap();
        assert_eq!(seen.lock().unwrap().as_deref(), Some("_logout"));
    }

    #[actix_web::test]
    async fn slo_callback_failure_is_propagated_after_terminal_reservation() {
        let request = actix_web::test::TestRequest::default().to_http_request();
        let event = SpLogoutEvent::SpInitiatedComplete {
            in_response_to: "_logout".to_string(),
        };
        let callback: SloCallback = Box::new(|_event, _request| {
            Box::pin(async {
                Err(SamlActixError::Internal(
                    "local session invalidation failed".to_string(),
                ))
            })
        });

        let error = invalidate_local_sp_session(Some(&callback), event, &request)
            .await
            .unwrap_err();
        assert!(error
            .to_string()
            .contains("local session invalidation failed"));
    }

    #[actix_web::test]
    async fn slo_callback_failure_does_not_restore_consumed_correlation() {
        let config = test_sp_config();
        config
            .request_id_tracker
            .store_bound("_logout_req", "browser-a");
        let response = LogoutResponse {
            id: "_logout_resp".to_string(),
            version: gamlastan::core::identifiers::SamlVersion::V2_0,
            issue_instant: Timestamp::now(),
            destination: Some(config.slo_url.clone()),
            consent: None,
            issuer: Some(Issuer::entity("https://idp.example.com")),
            has_signature: false,
            in_response_to: Some("_logout_req".to_string()),
            status: Status::success(),
        };
        validate_slo_logout_response(&response, &config, Some("browser-a")).unwrap();

        let request = actix_web::test::TestRequest::default().to_http_request();
        let callback: SloCallback = Box::new(|_event, _request| {
            Box::pin(async {
                Err(SamlActixError::Internal(
                    "local session invalidation failed".to_string(),
                ))
            })
        });
        let error = invalidate_local_sp_session(
            Some(&callback),
            SpLogoutEvent::SpInitiatedComplete {
                in_response_to: "_logout_req".to_string(),
            },
            &request,
        )
        .await
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("local session invalidation failed"));

        let replay =
            validate_slo_logout_response(&response, &config, Some("browser-a")).unwrap_err();
        assert!(replay
            .to_string()
            .contains("matches no outstanding LogoutRequest"));
    }

    #[test]
    fn test_trusted_idp_verifier_rejects_unusable_signing_cert() {
        let mut config = test_sp_config();
        let EntityRoles::Roles { idp_sso, .. } = &mut config.idp_metadata.roles else {
            panic!("test metadata should contain IdP SSO role");
        };
        idp_sso[0]
            .sso_base
            .base
            .key_descriptors
            .push(KeyDescriptor::signing(
                r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#,
            ));

        let err = match trusted_idp_verifier(&config) {
            Ok(_) => panic!("invalid signing certificate should be rejected"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("cannot be used for verification"));
    }

    #[test]
    fn trusted_idp_verifier_inherits_algorithm_policy() {
        let policy = AlgorithmPolicy::allow_only(Vec::<String>::new(), Vec::<String>::new());
        let config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM))
            .with_algorithm_policy(policy.clone());

        let verifier = trusted_idp_verifier(&config).expect("fixture certificate is usable");
        assert_eq!(verifier.algorithm_policy(), &policy);
    }

    #[test]
    fn test_acs_rejects_tampered_response_signature() {
        let now = Timestamp::now();
        let response = make_test_response(
            "_response",
            vec![make_test_assertion("_assertion", "user@example.com", now)],
            now,
        );
        let unsigned_xml = response.to_xml_string().unwrap();
        let templated_xml = insert_response_signature_template(&unsigned_xml, "_response");
        let signed_xml = test_signer().sign_enveloped(&templated_xml).unwrap();
        let tampered_xml = signed_xml.replace("user@example.com", "attacker@example.com");
        let parsed_response = parse_response_xml(&tampered_xml);
        let config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM));

        let err = verify_acs_response_signatures(&tampered_xml, &parsed_response, &config)
            .expect_err("tampered signed response should be rejected");

        assert!(err.to_string().contains("signature verification failed"));
    }

    #[test]
    fn test_acs_response_signature_does_not_satisfy_assertion_signature_requirement() {
        let now = Timestamp::now();
        let response = make_test_response(
            "_response",
            vec![make_test_assertion("_assertion", "user@example.com", now)],
            now,
        );
        let unsigned_xml = response.to_xml_string().unwrap();
        let templated_xml = insert_response_signature_template(&unsigned_xml, "_response");
        let signed_xml = test_signer().sign_enveloped(&templated_xml).unwrap();
        let parsed_response = parse_response_xml(&signed_xml);
        let config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM));

        let verified_ids =
            verify_acs_response_signatures(&signed_xml, &parsed_response, &config).unwrap();
        assert_eq!(verified_ids, vec!["_response".to_string()]);
        let verified_id_refs: Vec<&str> = verified_ids.iter().map(String::as_str).collect();
        let replay_cache = InMemoryReplayCache::new();
        let security = SecurityConfig {
            allow_unsolicited_responses: true,
            ..SecurityConfig::default()
        };

        let result = core_sp_profile::process_response_with_verified_signatures(
            &parsed_response,
            &security,
            &replay_cache,
            "https://sp.example.com",
            "https://sp.example.com/acs",
            None,
            "https://idp.example.com",
            &verified_id_refs,
            now,
        );

        let err = result.expect_err("response-only signature must not satisfy assertion policy");
        assert!(err.to_string().contains(
            "Assertion signature required but no verified assertion signature was found"
        ));
    }

    #[test]
    fn test_acs_wrapping_rejects_unsigned_consumed_assertion() {
        let now = Timestamp::now();
        let response = make_test_response(
            "_response",
            vec![
                make_test_assertion("_attacker_assertion", "attacker@example.com", now),
                make_test_assertion("_signed_assertion", "user@example.com", now),
            ],
            now,
        );
        let unsigned_xml = response.to_xml_string().unwrap();
        let templated_xml = insert_assertion_signature_template(
            &unsigned_xml,
            "_signed_assertion",
            "_signed_assertion",
        );
        let signed_xml = test_signer().sign_enveloped(&templated_xml).unwrap();
        let parsed_response = parse_response_xml(&signed_xml);
        let config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM));

        let verified_ids =
            verify_acs_response_signatures(&signed_xml, &parsed_response, &config).unwrap();
        assert_eq!(verified_ids, vec!["_signed_assertion".to_string()]);
        let verified_id_refs: Vec<&str> = verified_ids.iter().map(String::as_str).collect();
        let replay_cache = InMemoryReplayCache::new();
        let security = SecurityConfig {
            allow_unsolicited_responses: true,
            ..SecurityConfig::default()
        };

        let result = core_sp_profile::process_response_with_verified_signatures(
            &parsed_response,
            &security,
            &replay_cache,
            "https://sp.example.com",
            "https://sp.example.com/acs",
            None,
            "https://idp.example.com",
            &verified_id_refs,
            now,
        );

        let err = result.expect_err("unsigned attacker assertion must not be consumable");
        assert!(err.to_string().contains(
            "Assertion signature required but no verified assertion signature was found"
        ));
    }

    #[test]
    fn test_verify_all_enveloped_collects_response_and_assertion_signatures() {
        // A SPID-style Response signed at BOTH the Response and the Assertion,
        // with the Response signature first in document order (as real IdPs and
        // the spid-sp-test conformance tool emit). verify_enveloped reports only
        // the first (Response) signature; verify_all_enveloped must report both so
        // the consumed assertion can be bound to its OWN signature.
        let now = Timestamp::now();
        let response = make_test_response(
            "_response",
            vec![make_test_assertion("_assertion", "user@example.com", now)],
            now,
        );
        let unsigned_xml = response.to_xml_string().unwrap();
        // Sign the assertion first, then insert and sign the Response signature
        // (which lands ahead of the assertion signature in document order).
        let asserted =
            insert_assertion_signature_template(&unsigned_xml, "_assertion", "_assertion");
        let assertion_signed = test_signer().sign_enveloped(&asserted).unwrap();
        let templated = insert_response_signature_template(&assertion_signed, "_response");
        let double_signed = test_signer().sign_enveloped(&templated).unwrap();

        let config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM));
        let verifier = trusted_idp_verifier(&config).unwrap();

        // Sanity: the single-signature path sees only the first (Response) signature.
        let single = verifier.verify_enveloped(&double_signed).unwrap();
        let single_ids: Vec<String> = match single {
            VerifyResult::Valid { references, .. } => references
                .iter()
                .filter_map(|r| r.uri.strip_prefix('#').map(str::to_string))
                .collect(),
            VerifyResult::Invalid { reason } => panic!("unexpected invalid: {reason}"),
        };
        assert_eq!(single_ids, vec!["_response".to_string()]);

        // verify_all_enveloped sees both signatures, so the assertion ID is bound.
        let results = verifier.verify_all_enveloped(&double_signed).unwrap();
        assert_eq!(results.len(), 2, "both signatures must be verified");
        let mut ids: Vec<String> = Vec::new();
        for r in results {
            match r {
                VerifyResult::Valid { references, .. } => {
                    for rf in references {
                        if let Some(id) = rf.uri.strip_prefix('#') {
                            ids.push(id.to_string());
                        }
                    }
                }
                VerifyResult::Invalid { reason } => {
                    panic!("unexpected invalid signature: {reason}")
                }
            }
        }
        ids.sort();
        assert_eq!(ids, vec!["_assertion".to_string(), "_response".to_string()]);

        // The ACS helper must use the all-signature path too; otherwise the
        // core direct-assertion policy only sees the Response ID.
        let parsed_response = parse_response_xml(&double_signed);
        let verified_ids =
            verify_acs_response_signatures(&double_signed, &parsed_response, &config).unwrap();
        assert_eq!(
            verified_ids,
            vec!["_response".to_string(), "_assertion".to_string()]
        );

        let verified_id_refs: Vec<&str> = verified_ids.iter().map(String::as_str).collect();
        let replay_cache = InMemoryReplayCache::new();
        let security = SecurityConfig {
            allow_unsolicited_responses: true,
            ..SecurityConfig::default()
        };
        let result = core_sp_profile::process_response_with_verified_signatures(
            &parsed_response,
            &security,
            &replay_cache,
            "https://sp.example.com",
            "https://sp.example.com/acs",
            None,
            "https://idp.example.com",
            &verified_id_refs,
            now,
        );
        assert!(
            result.is_ok(),
            "double-signed response should satisfy direct assertion policy: {result:?}"
        );
    }

    #[test]
    fn test_acs_ignores_inline_key_info_without_matching_metadata_trust() {
        let now = Timestamp::now();
        let response = make_test_response(
            "_response",
            vec![make_test_assertion("_assertion", "user@example.com", now)],
            now,
        );
        let unsigned_xml = response.to_xml_string().unwrap();
        let templated_xml = insert_response_signature_template(&unsigned_xml, "_response");
        let signed_xml = test_signer().sign_enveloped(&templated_xml).unwrap();
        let parsed_response = parse_response_xml(&signed_xml);

        let wrong_trust_config = test_sp_config_with_signing_cert(&cert_b64(OTHER_CERT_PEM));
        let err =
            verify_acs_response_signatures(&signed_xml, &parsed_response, &wrong_trust_config)
                .expect_err("inline KeyInfo must not override metadata trust");
        assert!(!err.to_string().is_empty());

        let matching_trust_config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM));
        let verified_ids =
            verify_acs_response_signatures(&signed_xml, &parsed_response, &matching_trust_config)
                .unwrap();
        assert_eq!(verified_ids, vec!["_response".to_string()]);
    }

    #[test]
    fn test_slo_unsigned_message_is_rejected_before_metadata_key_lookup() {
        let config = test_sp_config();
        let msg = SamlMessage {
            saml_xml: b"<samlp:LogoutRequest/>".to_vec(),
            relay_state: None,
            is_request: true,
            binding: SamlBinding::HttpRedirect,
            redirect_signature: None,
        };

        let err =
            verify_slo_message_signature(&msg, "<samlp:LogoutRequest/>", "_id", false, &config)
                .unwrap_err();
        assert!(err.to_string().contains("SLO message must be signed"));
    }

    /// A valid detached Redirect signature is sufficient when XML-DSig is absent.
    #[test]
    fn slo_valid_redirect_signature_is_accepted() {
        let sig_alg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        let signature_input = format!("SAMLRequest=encoded&SigAlg={sig_alg}");
        let signature = test_signer()
            .sign_redirect_query(signature_input.as_bytes(), sig_alg)
            .unwrap();
        let msg = SamlMessage {
            saml_xml: b"<samlp:LogoutRequest/>".to_vec(),
            relay_state: None,
            is_request: true,
            binding: SamlBinding::HttpRedirect,
            redirect_signature: Some(RedirectSignatureData {
                sig_alg: sig_alg.to_string(),
                signature,
                signature_input,
            }),
        };
        let config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM));

        verify_slo_message_signature(&msg, "<samlp:LogoutRequest/>", "_id", false, &config)
            .expect("valid Redirect signature should authenticate the SLO message");
    }

    /// An invalid XML signature cannot be hidden by a valid Redirect signature.
    #[test]
    fn slo_valid_redirect_with_invalid_xml_signature_is_rejected() {
        let sig_alg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        let signature_input = format!("SAMLRequest=encoded&SigAlg={sig_alg}");
        let signature = test_signer()
            .sign_redirect_query(signature_input.as_bytes(), sig_alg)
            .unwrap();
        let xml = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ID="_id" Version="2.0" IssueInstant="2026-08-03T00:00:00Z"><ds:Signature/></samlp:LogoutRequest>"#;
        let msg = SamlMessage {
            saml_xml: xml.as_bytes().to_vec(),
            relay_state: None,
            is_request: true,
            binding: SamlBinding::HttpRedirect,
            redirect_signature: Some(RedirectSignatureData {
                sig_alg: sig_alg.to_string(),
                signature,
                signature_input,
            }),
        };
        let config = test_sp_config_with_signing_cert(&cert_b64(SIGN_CERT_PEM));

        let err = verify_slo_message_signature(&msg, xml, "_id", true, &config)
            .expect_err("every signature representation must verify");
        assert!(err
            .to_string()
            .contains("SLO XML signature verification failed"));
    }

    #[test]
    fn test_slo_common_rejects_issuer_and_destination_mismatch() {
        let config = test_sp_config();

        let issuer_err = validate_slo_common(
            Some("https://evil.example.com"),
            Some(&config.slo_url),
            &config,
        )
        .unwrap_err();
        assert!(issuer_err.to_string().contains("does not match IdP"));

        let destination_err = validate_slo_common(
            Some("https://idp.example.com"),
            Some("https://sp.example.com/other"),
            &config,
        )
        .unwrap_err();
        assert!(destination_err.to_string().contains("Destination"));
    }

    #[test]
    fn test_slo_logout_response_requires_matching_in_response_to() {
        let config = test_sp_config();
        config
            .request_id_tracker
            .store_bound("_logout_req", "browser-a");
        let response = LogoutResponse {
            id: "_logout_resp".to_string(),
            version: gamlastan::core::identifiers::SamlVersion::V2_0,
            issue_instant: Timestamp::now(),
            destination: Some(config.slo_url.clone()),
            consent: None,
            issuer: Some(Issuer::entity("https://idp.example.com")),
            has_signature: false,
            in_response_to: Some("_logout_req".to_string()),
            status: Status::success(),
        };

        let wrong_browser =
            validate_slo_logout_response(&response, &config, Some("browser-b")).unwrap_err();
        assert!(wrong_browser.to_string().contains("for this browser"));

        validate_slo_logout_response(&response, &config, Some("browser-a")).unwrap();

        let replay =
            validate_slo_logout_response(&response, &config, Some("browser-a")).unwrap_err();
        assert!(replay
            .to_string()
            .contains("matches no outstanding LogoutRequest"));
    }

    #[test]
    fn browser_state_reuses_only_generated_host_cookie_values() {
        let state = "_0123456789abcdef0123456789abcdef";
        let valid_request = actix_web::test::TestRequest::default()
            .cookie(actix_web::cookie::Cookie::new(AUTHN_STATE_COOKIE, state))
            .to_http_request();
        assert_eq!(browser_state_for_request(&valid_request), state);

        let invalid_request = actix_web::test::TestRequest::default()
            .cookie(actix_web::cookie::Cookie::new(
                AUTHN_STATE_COOKIE,
                "attacker-chosen",
            ))
            .to_http_request();
        let generated = browser_state_for_request(&invalid_request);
        assert_ne!(generated, "attacker-chosen");
        assert!(is_generated_browser_state(&generated));
    }

    #[actix_web::test]
    async fn sp_logout_binds_request_id_to_emitted_browser_cookie() {
        let config = web::Data::new(test_sp_config());
        let request = actix_web::test::TestRequest::get()
            .uri("/saml/logout?NameID=attacker%40example.com&SessionIndex=_attacker")
            .to_http_request();

        let response = sp_logout(
            request,
            config.clone(),
            Some(test_sp_signing_context()),
            Some(test_slo_initiation_callback()),
        )
        .await
        .unwrap();
        let cookie_header = response
            .headers()
            .get(actix_web::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        let cookie = actix_web::cookie::Cookie::parse(cookie_header.to_string()).unwrap();
        assert_eq!(cookie.name(), AUTHN_STATE_COOKIE);
        assert!(cookie.secure().unwrap_or(false));
        assert!(cookie.http_only().unwrap_or(false));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.same_site(), Some(actix_web::cookie::SameSite::None));
        assert!(is_generated_browser_state(cookie.value()));

        let location = response
            .headers()
            .get(actix_web::http::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let redirected_request = actix_web::test::TestRequest::get()
            .uri(location)
            .to_http_request();
        let adapter = crate::request_adapter::ActixHttpRequest::new(&redirected_request, &[]);
        let decoded = gamlastan::bindings::redirect::redirect_decode(&adapter).unwrap();
        let cert_der = base64::engine::general_purpose::STANDARD
            .decode(cert_b64(SIGN_CERT_PEM))
            .unwrap();
        let mut verification_keys = KeysManager::new();
        verification_keys.add_key(loader::load_x509_cert_der(&cert_der).unwrap());
        verification_keys.add_trusted_cert(cert_der);
        let verifier = SamlVerifier::new(verification_keys);
        assert!(
            gamlastan::bindings::redirect::redirect_verify_signature(&decoded, &verifier).unwrap()
        );
        let xml = std::str::from_utf8(&decoded.saml_xml).unwrap();
        let document = gamlastan::xml::parse_secure(xml).unwrap();
        let logout_request = gamlastan::xml::deserialize::parse_saml::<
            gamlastan::core::protocol::logout::LogoutRequestRef<'_>,
        >(&document)
        .unwrap()
        .to_owned();

        let NameIdOrEncryptedId::NameId(name_id) = &logout_request.name_id else {
            panic!("SP-initiated logout should carry a plain NameID");
        };
        assert_eq!(name_id.value, "user@example.com");
        assert_eq!(logout_request.session_indexes, vec!["_session"]);

        assert!(config
            .request_id_tracker
            .consume_bound(&logout_request.id, cookie.value()));
        assert!(!config
            .request_id_tracker
            .consume_bound(&logout_request.id, cookie.value()));
    }

    #[actix_web::test]
    async fn sp_logout_requires_signing_and_authenticated_session_callbacks() {
        let config = web::Data::new(test_sp_config());
        let request = || {
            actix_web::test::TestRequest::get()
                .uri("/saml/logout")
                .to_http_request()
        };

        let missing_signer = sp_logout(
            request(),
            config.clone(),
            None,
            Some(test_slo_initiation_callback()),
        )
        .await;
        assert!(matches!(
            missing_signer,
            Err(SamlActixError::Configuration(message))
                if message.contains("SpSigningContext")
        ));

        let missing_session =
            sp_logout(request(), config, Some(test_sp_signing_context()), None).await;
        assert!(matches!(
            missing_session,
            Err(SamlActixError::Configuration(message))
                if message.contains("SloInitiationCallback")
        ));
    }

    #[actix_web::test]
    async fn sp_logout_requires_redirect_slo_metadata_endpoint() {
        let mut config = test_sp_config();
        let EntityRoles::Roles { idp_sso, .. } = &mut config.idp_metadata.roles else {
            panic!("test metadata should contain IdP SSO role");
        };
        idp_sso[0].sso_base.single_logout_services[0].binding =
            gamlastan::profiles::sso::web_browser::bindings::HTTP_POST.to_string();
        let request = actix_web::test::TestRequest::get()
            .uri("/saml/logout")
            .to_http_request();

        let result = sp_logout(
            request,
            web::Data::new(config),
            Some(test_sp_signing_context()),
            Some(test_slo_initiation_callback()),
        )
        .await;

        assert!(matches!(
            result,
            Err(SamlActixError::Configuration(message))
                if message.contains("HTTP-Redirect SLO endpoint")
        ));
    }
}
